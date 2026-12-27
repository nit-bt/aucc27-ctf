#!/usr/bin/env python3
"""
Stress test for CTFd + docker_challenges: N players competing at the same time, in phases.

One file, three commands (python3 only, no extra packages):

    stress.py record NAME              on EVERY server: write CPU / RAM / network to NAME.csv
    stress.py run --url ...            on a SEPARATE machine: play as 10, 25, 50, 75, 100, 125 players
    stress.py report RUN_DIR *.csv     anywhere: put both together into report.md

    stress.py run ... --bruteforce     N players spam flags as fast as a script would, 10 others play normally

    stress.py cleanup --url ...        only if a run was killed and left stress-* data behind

run and cleanup need an admin token:  export CTFD_TOKEN=ctfd_xxx
                  Windows PowerShell:  $env:CTFD_TOKEN="ctfd_xxx"   (and "python" instead of "python3")
(load-test.py is the short version: everyone presses Start once, no sustained play.)

What one fake player does, every 3-10 s: browse challenges, open one, submit a flag, look at the
scoreboard. With --chal every player also runs their own Docker instances (3 each), uses them, and
now and then closes one and opens another. Works in Teams mode and Users mode.
Everything it creates is called stress-*, and is deleted at the end. NEVER run it during an event.
"""
import argparse
import csv
import glob
import gzip
import http.client
import json
import os
import platform
import random
import re
import secrets
import socket
import ssl
import statistics
import subprocess
import sys
import threading
import time
import urllib.parse
from email.utils import parsedate_to_datetime

# ------------------------------------------------------------------ pass/fail limits
#              metric          tight at  overloaded at
LIMITS = {
    "cpu":     (70, 90),     # %, worst minute of the phase
    "ram":     (75, 85),     # %, worst minute (ctf-alert also fires at 85)
    "ctfd":    (70, 90),     # % of what CTFd's workers can use (1 worker = 1 core), worst minute
    "net":     (50, 80),     # % of the server's port speed, worst minute
    "errors":  (1, 1),       # % of requests that failed
    "p95":     (2, 2),       # s, 95 % of page/API requests are faster than this
    "p99":     (5, 5),       # s
    "login":   (1, 1),       # % of players who never got in
    "flag":    (1, 1),       # % of flag submissions that failed
    "refused": (1, 5),       # % of flag submissions refused by a rate limit (429), without the --bruteforce spammers
    "download": (1, 1),      # % of file downloads that failed
    "start95": (10, 20),     # s, pressing Start
    "startfail": (1, 5),     # % of Starts that did not work
    "dead": (1, 5),          # % of instances that stopped by themselves or can't be reached at the end of the phase
}
UNIT = {k: " s" if k in ("p95", "p99", "start95") else "%" for k in LIMITS}
LABEL = ["OK", "TIGHT", "SCALE"]
ICON = ["🟢 OK", "🟡 TIGHT", "🔴 SCALE"]
UNPROVEN = "⚪ NOT PROVEN"      # no limit crossed, but some measurement is missing
PREFIX = "stress-"
CHALS = 40            # temporary standard challenges the players solve (as many as the real event)
FRESH = 3             # this many accounts or fewer = a fresh CTFd: players may be visible on the scoreboard
NORMAL = 10           # --bruteforce: at least this many play normally next to the spammers (whole teams, see cmd_run)


def die(msg):
    print("ERROR:", msg)
    sys.exit(1)


def pct(values, p):
    """p-th percentile (nearest rank), None if empty."""
    if not values:
        return None
    s = sorted(values)
    return s[max(0, min(len(s) - 1, int(-(-p * len(s) // 100)) - 1))]


def grade(metric, value):
    if value is None:
        return 0
    tight, over = LIMITS[metric]
    return 2 if value >= over else 1 if value >= tight else 0


# =================================================================== record
def read(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return ""


def cpu_times():
    v = [int(x) for x in read("/proc/stat").split("\n", 1)[0].split()[1:9]]
    return sum(v), v[3] + v[4], v[7], v[4]    # total, idle + iowait, steal, iowait


def net_bytes():
    rx = tx = 0
    for line in read("/proc/net/dev").splitlines()[2:]:
        name, data = line.split(":", 1)
        if name.strip() == "lo" or name.strip().startswith(("docker", "veth", "br-")):
            continue
        f = data.split()
        rx, tx = rx + int(f[0]), tx + int(f[8])
    return rx, tx


def scopes():
    """Running containers: {id: (cgroup folder, its inode)}. A restarted container keeps its id but gets a new inode."""
    out = {}
    for d in glob.glob("/sys/fs/cgroup/system.slice/docker-*.scope") + glob.glob("/sys/fs/cgroup/docker/*/"):
        cid = re.search(r"[0-9a-f]{64}", d)
        try:
            if cid:
                out[cid.group(0)] = (d, os.stat(d).st_ino)
        except OSError:
            pass
    return out


def docker(*args):
    try:
        r = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=10)
        return r.stdout if r.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def container_names():
    """{id: compose service, or container name}"""
    out = {}
    for line in docker("ps", "--no-trunc", "--format", '{{.ID}}\t{{.Names}}\t{{.Label "com.docker.compose.service"}}').splitlines():
        cid, name, service = (line.split("\t") + ["", ""])[:3]
        out[cid] = service or name
    return out


def ctfd_workers(names):
    """WORKERS of the ctfd container. Its other settings hold passwords: they are not kept or printed."""
    for cid, name in names.items():
        if name == "ctfd":
            m = re.search(r'"WORKERS=(\d+)"', docker("inspect", "-f", "{{json .Config.Env}}", cid))
            return int(m.group(1)) if m else 1
    return None


def container_cpu(now):
    """{id: CPU microseconds used so far}"""
    out = {}
    for cid, (d, _) in now.items():
        m = re.search(r"usage_usec (\d+)", read(os.path.join(d, "cpu.stat")))
        if m:
            out[cid] = int(m.group(1))
    return out


def meminfo():
    m = {}
    for line in read("/proc/meminfo").splitlines():
        k, v = line.split(":", 1)
        m[k] = int(v.split()[0])
    return m["MemTotal"], m["MemAvailable"]


def cmd_record(a):
    model = re.search(r"model name\s*:\s*(.+)", read("/proc/cpuinfo"))
    osname = re.search(r'PRETTY_NAME="(.+)"', read("/etc/os-release"))
    st = os.statvfs("/")
    spec = {"name": a.name, "vcpu": os.cpu_count(), "cpu_model": model.group(1) if model else platform.machine(),
            "ram_gb": round(meminfo()[0] / 1048576, 1), "disk_gb": round(st.f_blocks * st.f_frsize / 1e9),
            "os": osname.group(1) if osname else platform.system(), "link_mbit": a.link}
    seen = scopes()
    first, names, names_t = set(seen), container_names(), time.time()
    spec["workers"] = ctfd_workers(names)
    out = a.name + ".csv"
    print("Recording %s to %s every %gs. Ctrl+C to stop." % (a.name, out, a.interval), flush=True)
    print("Containers running now: %s" % (", ".join(sorted(names.get(c, c[:12]) for c in first)) or "none"), flush=True)
    if not first:
        print("  !! no containers seen. On the platform that means restarts and crashes can't be detected.")
    elif not names:
        print("  !! can't ask Docker for names (run with sudo): CPU per container will show ids only.")
    if not a.link:
        print("  !! no --link: the report can't judge the network. Add e.g. --link 200 (port speed in Mbit/s).", flush=True)
    with open(out, "w", newline="", encoding="utf-8") as f:
        f.write("# " + json.dumps(spec) + "\n")
        w = csv.writer(f)
        # gone = containers that ran when the recording began and don't now; cpu_by = % of ONE core per container
        w.writerow(["t", "cpu", "steal", "load1", "ram_mb", "ram_pct", "in_mbit", "out_mbit", "containers",
                    "iowait", "disk_pct", "restarts", "gone", "cpu_by"])
        restarts = 0
        c0, n0, t0, u0 = cpu_times(), net_bytes(), time.time(), container_cpu(seen)
        try:
            while True:
                time.sleep(a.interval)
                c1, n1, t1 = cpu_times(), net_bytes(), time.time()
                d = max(1, c1[0] - c0[0])
                total, avail = meminfo()
                now, st = scopes(), os.statvfs("/")
                u1 = container_cpu(now)
                # same id, new cgroup = restarted. A new id is just a new container (a player's instance).
                restarts += sum(1 for c, v in now.items() if c in seen and seen[c][1] != v[1])
                seen.update(now)
                if t1 - names_t > 15 and any(c not in names for c in now):
                    names_t = t1
                    names.update(container_names())
                by = {}
                for c, v in u1.items():
                    k = names.get(c, c[:12])
                    if c in u0 and v >= u0[c]:
                        by[k] = round(by.get(k, 0) + (v - u0[c]) / 1e4 / (t1 - t0), 1)
                w.writerow([round(t1, 1), round(100 * (d - c1[1] + c0[1]) / d, 1), round(100 * (c1[2] - c0[2]) / d, 1),
                            read("/proc/loadavg").split()[0], (total - avail) // 1024,
                            round(100 * (total - avail) / total, 1),
                            round((n1[0] - n0[0]) * 8e-6 / (t1 - t0), 2), round((n1[1] - n0[1]) * 8e-6 / (t1 - t0), 2),
                            len(now), round(100 * (c1[3] - c0[3]) / d, 1),
                            round(100 * (1 - st.f_bavail / st.f_blocks), 1), restarts, len(first - set(now)), json.dumps(by)])
                f.flush()
                c0, n0, t0, u0 = c1, n1, t1, u1
        except KeyboardInterrupt:
            print("\nSaved", out)


# =================================================================== HTTP client
class Client:
    """One browser: keeps its connection open, has cookies, accepts gzip."""

    def __init__(self, a, token=None):
        u = urllib.parse.urlsplit(a.url)
        self.https, self.host = u.scheme == "https", u.hostname
        self.port = u.port or (443 if self.https else 80)
        self.a, self.token, self.cookies, self.nonce, self.conn = a, token, {}, None, None
        self.location = self.date = ""      # headers of the last answer

    def connect(self, timeout):
        if self.https:
            ctx = ssl.create_default_context()
            if self.a.insecure:
                ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            conn = http.client.HTTPSConnection(self.host, self.port, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(self.host, self.port, timeout=timeout)
        if self.a.connect:       # talk to this IP, but keep the site's name (skips Cloudflare)
            conn._create_connection = lambda addr, *r, **k: socket.create_connection((self.a.connect, addr[1]), *r, **k)
        return conn

    def headers(self):
        h = {"User-Agent": "ctf-stress/1", "Accept-Encoding": "gzip"}
        if self.cookies:
            h["Cookie"] = "; ".join("%s=%s" % c for c in self.cookies.items())
        if self.token:
            h["Authorization"] = "Token " + self.token
            h["Content-Type"] = "application/json"
        return h

    def req(self, method, path, form=None, body=None, raw=None, ctype=None, keep=True, timeout=30):
        """-> (status, text). Status 0 = no answer (timeout, connection refused...)."""
        h, data = self.headers(), None
        if body is not None:
            data, h["Content-Type"] = json.dumps(body).encode(), "application/json"
        elif form is not None:
            data, h["Content-Type"] = urllib.parse.urlencode(form).encode(), "application/x-www-form-urlencoded"
        elif raw is not None:
            data, h["Content-Type"] = raw, ctype
        if self.nonce and method != "GET":
            h["CSRF-Token"] = self.nonce
        for attempt in (1, 2):
            reused = self.conn is not None
            try:
                if not reused:
                    self.conn = self.connect(timeout)
                if self.conn.sock:
                    self.conn.sock.settimeout(timeout)
                self.conn.request(method, path, body=data, headers=h)
                r = self.conn.getresponse()
                self.location, self.date = r.headers.get("Location", ""), r.headers.get("Date", "")
                for c in r.headers.get_all("Set-Cookie") or []:
                    k, _, v = c.split(";", 1)[0].partition("=")
                    self.cookies[k.strip()] = v
                if not keep:                      # file download: read it, throw it away
                    while r.read(65536):
                        pass
                    return r.status, ""
                b = r.read()
                if r.headers.get("Content-Encoding") == "gzip":
                    b = gzip.decompress(b)
                return r.status, b.decode(errors="replace")
            except (OSError, http.client.HTTPException) as e:
                self.close()
                # a kept-alive connection the server just closed: normal, a browser retries too
                stale = isinstance(e, (http.client.RemoteDisconnected, ConnectionResetError, BrokenPipeError))
                if not (reused and stale and attempt == 1):
                    return 0, "%s: %s" % (type(e).__name__, e)
        return 0, "no answer"

    def close(self):
        if self.conn:
            self.conn.close()
            self.conn = None

    def json(self, method, path, body=None, timeout=30):
        s, t = self.req(method, path, body=body, timeout=timeout)
        try:
            return s, json.loads(t)
        except ValueError:
            return s, {"message": t[:150]}


# =================================================================== run
class Test:
    def __init__(self, a, admin, mode):
        self.a, self.admin, self.mode = a, admin, mode
        self.lock = threading.Lock()
        self.samples = []             # (t, kind, seconds, status)
        self.phase_over = threading.Event()
        self.stopping = threading.Event()
        self.players, self.teams = [], []
        self.password = secrets.token_urlsafe(12)
        self.std, self.real, self.docker, self.file = [], [], [], None
        self.errors = {}
        self.per_player = 0           # Docker instances each player keeps open
        self.unchecked = 0            # accepted flags we could not look up at the end
        self.offset, self.written = 0.0, 0     # server clock minus this clock; samples already in requests.csv

    def add(self, kind, secs, status, text=""):
        with self.lock:
            self.samples.append((time.time(), kind, secs, status))
            if kind != "login" and status != 429 and not 200 <= status < 300:
                k = "%s: %s %s" % (kind, status or "no answer", re.sub(r"\s+", " ", text)[:90])
                self.errors[k] = self.errors.get(k, 0) + 1

    def write_samples(self, out):
        """Append the new requests to requests.csv. t is SERVER time, so it lines up with the recorder's .csv."""
        with self.lock:
            new, self.written = self.samples[self.written:], len(self.samples)
        path = os.path.join(out, "requests.csv")
        fresh = not os.path.exists(path)
        with open(path, "a", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            if fresh:
                w.writerow(["t", "kind", "seconds", "status"])
            w.writerows([round(t + self.offset, 2), k, round(secs, 4), st] for t, k, secs, st in new)

    # ---- setup / cleanup
    def make_challenges(self):
        for i in range(1, self.a.challenges + 1):
            flag = "stress{%s}" % secrets.token_hex(6)
            s, r = self.admin.json("POST", "/api/v1/challenges", {
                "name": "%schal-%02d" % (PREFIX, i), "category": "stress", "description": "temporary",
                "value": 100, "type": "standard", "state": "visible"})
            if s != 200:
                die("cannot create a challenge: %s %s" % (s, r))
            cid = r["data"]["id"]
            self.std.append({"id": cid, "flag": flag})
            self.admin.json("POST", "/api/v1/flags", {"challenge_id": cid, "content": flag, "type": "static"})
        if self.a.file_mb > 0:        # one downloadable file, like a forensics challenge
            b = secrets.token_hex(12)
            head = ('--%s\r\nContent-Disposition: form-data; name="challenge_id"\r\n\r\n%d\r\n'
                    '--%s\r\nContent-Disposition: form-data; name="type"\r\n\r\nchallenge\r\n'
                    '--%s\r\nContent-Disposition: form-data; name="file"; filename="stress.bin"\r\n'
                    'Content-Type: application/octet-stream\r\n\r\n') % (b, self.std[0]["id"], b, b)
            raw = head.encode() + os.urandom(int(self.a.file_mb * 1e6)) + ("\r\n--%s--\r\n" % b).encode()
            s, t = self.admin.req("POST", "/api/v1/files", raw=raw, ctype="multipart/form-data; boundary=" + b, timeout=300)
            if s != 200:
                print("  !! could not upload the test file (%s), downloads are skipped" % s)

    def make_players(self, n):
        size = self.a.team_size if self.mode == "teams" else 1
        while len(self.players) < n:
            i = len(self.players) + 1
            name = "%s%03d" % (PREFIX, i)
            s, r = self.admin.json("POST", "/api/v1/users", {
                "name": name, "email": name + "@stress.invalid", "password": self.password,
                "hidden": not self.a.visible, "verified": True})
            if s != 200:
                die("cannot create %s: %s %s (old run? use: stress.py cleanup)" % (name, s, r))
            uid = r["data"]["id"]
            if (i - 1) % size == 0:
                team = {"captain": None, "solved": set(), "id": None}
                if self.mode == "teams":
                    s, r = self.admin.json("POST", "/api/v1/teams", {
                        "name": "%steam-%02d" % (PREFIX, len(self.teams) + 1), "hidden": not self.a.visible,
                        "email": "team-%s@stress.invalid" % name, "password": self.password})
                    if s != 200:
                        die("cannot create a team: %s %s" % (s, r))
                    team["id"] = r["data"]["id"]
                self.teams.append(team)
            team = self.teams[-1]
            if self.mode == "teams":
                s, r = self.admin.json("POST", "/api/v1/teams/%d/members" % team["id"], {"user_id": uid})
                if s != 200:
                    die("cannot add %s to its team: %s %s" % (name, s, r))
            p = {"name": name, "id": uid, "team": team, "client": Client(self.a), "live": False,
                 "inst": {}, "swap_at": None, "refill_at": None}      # inst: challenge id -> [host, port], oldest first
            team["captain"] = team["captain"] or p
            self.players.append(p)

    def login(self, p):
        """Log in like a browser. CTFd allows ~10 logins per 5 s per IP, so 429 = wait and retry."""
        c = p["client"]
        for _ in range(60):
            s, page = c.req("GET", "/login")
            m = re.search(r"csrfNonce['\"]?\s*:\s*\"([0-9a-f]+)\"", page)
            if m:
                t0 = time.time()
                s, _t = c.req("POST", "/login", form={"name": p["name"], "password": self.password, "nonce": m.group(1)})
                self.add("login", time.time() - t0, s)
                if s == 302:
                    s, page = c.req("GET", "/challenges")
                    m = re.search(r"csrfNonce['\"]?\s*:\s*\"([0-9a-f]+)\"", page)
                    if s == 200 and m:
                        c.nonce = m.group(1)
                        # first visit: the browser also downloads the theme (css, js, images)
                        for asset in sorted(set(re.findall(r'(?:src|href)="(/(?:themes|plugins|files)/[^"]+)"', page))):
                            c.req("GET", asset.replace("&amp;", "&"), keep=False)
                        return True
            if self.stopping.wait(random.uniform(1, 6)):
                return False
        return False

    def check_solves(self):
        """Is every flag CTFd accepted really saved? -> (accepted, saved)"""
        want = have = 0
        for t in self.teams:
            who = "teams/%d" % t["id"] if self.mode == "teams" else "users/%d" % t["captain"]["id"]
            for wait in (2, 5, 10, 20, 30, 0):       # no answer is not a lost flag: ask again
                s, r = self.admin.json("GET", "/api/v1/%s/solves" % who)
                rows = r.get("data") if s == 200 and isinstance(r, dict) and r.get("success") else None
                if isinstance(rows, list) and all(isinstance(x, dict) and "challenge_id" in x for x in rows):
                    break                            # anything else is no answer, even with status 200
                time.sleep(wait)
            else:
                self.unchecked += len(t["solved"])
                continue
            saved = {x["challenge_id"] for x in rows}
            want += len(t["solved"])
            have += len(t["solved"] & saved)
        return want, have

    # ---- instances
    def running(self, p):
        """This player's instances according to CTFd: {challenge id: (host, port)}. None = no usable answer."""
        s, r = p["client"].json("GET", "/api/v1/docker_status")
        rows = r.get("data") if s == 200 and isinstance(r, dict) else None
        if not isinstance(rows, list):
            return None
        return {int(x["challenge_id"]): (x["host"], int(x["ports"][0])) for x in rows if x.get("ports")}

    def start_instance(self, p, chal):
        for _ in range(4):
            t0 = time.time()
            s, r = p["client"].json("POST", "/api/v1/container", {"id": chal["id"]}, timeout=120)
            msg = str(r.get("message", r))
            wait = re.search(r"Please wait (\d+) seconds", msg)
            if wait:                                   # cooldown after Stop, not a failure
                if self.stopping.wait(int(wait.group(1)) + 1):
                    return
                continue
            self.add("start", time.time() - t0, s, msg)
            if s == 429:                               # add() keeps no text for rate limits, but here it matters
                with self.lock:
                    k = "start: 429 " + msg[:90]
                    self.errors[k] = self.errors.get(k, 0) + 1
            if s == 200:
                addr = (self.running(p) or {}).get(chal["id"])
                p["inst"][chal["id"]] = addr           # None = CTFd said yes, but doesn't list it: counted as dead later
            return

    def stop_instance(self, p, cid):
        p["inst"].pop(cid, None)
        t0 = time.time()
        s, r = p["client"].json("POST", "/api/v1/container", {"id": cid, "stop": True}, timeout=60)
        self.add("stop", time.time() - t0, s, str(r.get("message", r)))

    def stop_all(self, p):
        for cid in list(p["inst"]):
            self.stop_instance(p, cid)

    def fill(self, p, over):
        """Open instances until the player has all of theirs, at random moments within `over` seconds."""
        free = [c for c in self.docker if c["id"] not in p["inst"]]
        chals = random.sample(free, max(0, min(len(free), self.per_player - len(p["inst"]))))
        t0 = time.time()
        for chal, at in zip(chals, sorted(random.uniform(0, over) for _ in chals)):
            if self.stopping.wait(max(0, t0 + at - time.time())):
                return
            self.start_instance(p, chal)

    def reach(self, addr):
        """Open an instance. Web answers HTTP; for nc challenges a connection is enough."""
        with socket.create_connection((self.a.ipmap.get(addr[0], addr[0]), addr[1]), timeout=10) as s:
            s.settimeout(3)
            s.sendall(b"GET / HTTP/1.0\r\nHost: x\r\n\r\n")
            try:
                s.recv(65536)
            except OSError:
                pass

    def use_instance(self, p):
        addr = random.choice([x for x in p["inst"].values() if x] or [None])
        if addr:
            t0 = time.time()
            try:
                self.reach(addr)
                self.add("instance", time.time() - t0, 200)
            except OSError as e:
                self.add("instance", time.time() - t0, 0, str(e))

    def check_instances(self, players):
        """End of a phase: does every instance that was started still run, and can it be reached?"""
        res = {"open": 0, "gone": 0, "unreachable": 0, "unknown": 0, "per_host": {}}

        def one(p):
            now, had = self.running(p), dict(p["inst"])
            got = {"open": 0, "gone": 0, "unreachable": 0, "unknown": 0}
            hosts = []
            for cid in had:
                if now is None:
                    got["unknown"] += 1
                elif cid not in now:
                    got["gone"] += 1
                    p["inst"].pop(cid)                 # opened again in the next phase
                else:
                    got["open"] += 1
                    hosts.append(now[cid][0])
                    try:
                        self.reach(now[cid])
                    except OSError:
                        got["unreachable"] += 1
            with self.lock:
                for k, v in got.items():
                    res[k] += v
                for h in hosts:
                    res["per_host"][h] = res["per_host"].get(h, 0) + 1
        run_all(one, players)
        res["want"] = len(players) * self.per_player
        res["swapping"] = sum(1 for p in players if p["refill_at"])      # closed one, the next was not opened yet
        seen = res["open"] + res["gone"]
        res["dead"] = round(100 * (res["gone"] + res["unreachable"]) / seen, 2) if seen else None
        return res

    # ---- one player
    def timed(self, c, kind, method, path, body=None, **kw):
        t0 = time.time()
        s, t = c.req(method, path, body=body, **kw)
        if 300 <= s < 400:           # nothing a player opens should redirect: usually "you are logged out"
            t = "sent to " + c.location.split("?")[0]
        self.add(kind, time.time() - t0, s, t)
        return s, t

    def play(self, p, end, hold):
        c, team = p["client"], p["team"]
        every = min(300, hold)          # one file download per player every 5 min
        download_at = time.time() + random.uniform(0, 0.9) * every if self.file else None
        if p["inst"] and not p["swap_at"]:
            p["swap_at"] = time.time() + random.uniform(0.2, 1) * self.a.swap
        while not self.phase_over.wait(random.uniform(*self.a.think)) and time.time() < end:
            if download_at and time.time() > download_at:
                download_at += every
                self.timed(c, "download", "GET", self.file, keep=False, timeout=120)
                continue
            if p["swap_at"] and time.time() > p["swap_at"] and p["inst"]:      # done with one: close it, open another
                p["swap_at"] = time.time() + self.a.swap
                old = next(iter(p["inst"]))
                other = any(c["id"] != old and c["id"] not in p["inst"] for c in self.docker)
                self.stop_instance(p, old)
                p["refill_at"] = time.time() + (0 if other else self.a.cooldown + 1)      # the same one again: wait for its cooldown
                p["avoid"] = old
                continue
            if p["refill_at"] and time.time() > p["refill_at"]:
                p["refill_at"] = None
                free = [c for c in self.docker if c["id"] not in p["inst"]]
                self.start_instance(p, random.choice([c for c in free if c["id"] != p["avoid"]] or free))
                continue
            x = random.random()
            if x < 0.30:
                self.timed(c, "page", "GET", "/challenges")
                self.timed(c, "page", "GET", "/api/v1/challenges")
            elif x < 0.60:
                ch = random.choice(self.std + self.real + self.docker)
                self.timed(c, "page", "GET", "/api/v1/challenges/%d" % ch["id"])
                if ch in self.docker:
                    self.timed(c, "page", "GET", "/api/v1/docker_status")
            elif x < 0.75:
                todo = [s for s in self.std if s["id"] not in team["solved"]]
                right = todo and random.random() < 0.2
                ch = random.choice(todo or self.std)
                t0 = time.time()
                s, r = c.json("POST", "/api/v1/challenges/attempt",
                              {"challenge_id": ch["id"], "submission": ch["flag"] if right else "stress{wrong}"})
                got = (r.get("data") or {}).get("status") if isinstance(r.get("data"), dict) else None
                if right and s == 200 and got not in ("correct", "already_solved"):
                    s = 0                              # a correct flag that CTFd didn't accept
                self.add("flag", time.time() - t0, s, "%s %s" % (got, r.get("message", "")))
                if right and s == 200:
                    team["solved"].add(ch["id"])
            elif x < 0.87:
                self.timed(c, "page", "GET", "/scoreboard")
                self.timed(c, "page", "GET", "/api/v1/scoreboard/top/10")
            else:
                self.use_instance(p)

    def spam(self, p, end):
        """Guess flags non-stop, up to --spam-rate per second. Every 20th guess is the RIGHT flag: a rate limit must block that too."""
        c, i = p["client"], 0
        ch = self.std[p["id"] % len(self.std)]
        self.stopping.wait(random.uniform(0, 1 / self.a.spam_rate))       # not all in the same instant
        while time.time() < end and not self.stopping.is_set():
            i += 1
            right = i % 20 == 0
            t0 = time.time()
            s, r = c.json("POST", "/api/v1/challenges/attempt",
                          {"challenge_id": ch["id"], "submission": ch["flag"] if right else "stress{%s}" % secrets.token_hex(6)})
            got = r["data"].get("status") if isinstance(r.get("data"), dict) else None
            self.add("spam-hit" if right and got in ("correct", "already_solved") else "spam", time.time() - t0, s, str(r.get("message", got)))
            self.stopping.wait(max(0.0, 1 / self.a.spam_rate - (time.time() - t0)))

    def listen(self, p):
        """Every open CTFd tab keeps one /events connection for notifications: hold it open too."""
        while not self.stopping.is_set():
            conn, t0, opened = None, time.time(), False
            try:
                conn = p["client"].connect(timeout=30)
                conn.request("GET", "/events", headers=p["client"].headers())
                r = conn.getresponse()
                opened = r.status == 200
                self.add("events", time.time() - t0, r.status, "sent to " + r.headers.get("Location", "") if r.status < 400 else "")
                while opened and not self.stopping.is_set():
                    if not r.read1(4096):
                        raise ConnectionError("closed by the server")
            except (OSError, http.client.HTTPException, ValueError) as e:
                if not self.stopping.is_set():
                    self.add("events", time.time() - t0, 0, "%s: %s" % ("connection lost" if opened else type(e).__name__, e))
            finally:
                if conn:
                    conn.close()
            self.stopping.wait(random.uniform(3, 10))

    # ---- one phase
    def phase(self, n, hold):
        a = self.a
        print("\n== %d players ==" % n)
        t_ramp = time.time()
        brute = a.bruteforce
        self.make_players(n + a.normal if brute else n)
        new = [p for p in self.players if not p["live"]]
        print("  logging in %d new players (CTFd limits logins per IP, this takes a bit)..." % len(new), flush=True)
        run_all(self.login, new)
        if new and not new[0]["client"].nonce:
            die("players cannot log in / open /challenges. CTF not started, or already ended?")
        for p in new:
            p["live"] = bool(p["client"].nonce)
            if p["live"]:
                threading.Thread(target=self.listen, args=(p,), daemon=True).start()
        live = [p for p in self.players if p["live"]]
        if live:      # leave out real challenges that are locked behind another one
            _, r = live[0]["client"].json("GET", "/api/v1/challenges")
            can = {c["id"] for c in r.get("data") or [] if c.get("type") != "hidden"}
            self.real = [c for c in self.real if c["id"] in can]

        users = self.players[:a.normal] if brute else self.players       # spammers don't use instances
        users = [p for p in users if p["live"]] if self.docker else []
        if users:
            missing = len(users) * self.per_player - sum(len(p["inst"]) for p in users)
            print("  opening %d instances %s (%d in total)..." % (
                missing, "over %d s" % a.start_over if a.start_over else "at the same moment", len(users) * self.per_player), flush=True)
            for p in users:
                p["refill_at"] = None
            run_all(lambda p: self.fill(p, a.start_over), users)

        print("  playing for %d s..." % hold, flush=True)
        t0, cpu0 = time.time(), time.process_time()
        end = t0 + hold
        self.phase_over.clear()
        timer = threading.Timer(hold, self.phase_over.set)
        timer.daemon = True
        timer.start()
        if brute:
            normal = {p["id"] for p in self.players[:a.normal]}
            run_all(lambda p: self.play(p, end, hold) if p["id"] in normal else self.spam(p, end), live)
        else:
            run_all(lambda p: self.play(p, end, hold), live)
        t1 = time.time()
        cpu = (time.process_time() - cpu0) / (t1 - t0)
        inst = self.check_instances(users) if users else None
        return self.summary(n, len(live), inst, t_ramp, t0, min(t1, end), cpu)

    def summary(self, n, live, inst, t_ramp, t0, t1, cpu):
        with self.lock:
            hold = [s for s in self.samples if s[0] >= t0]
            ramp = [s for s in self.samples if t_ramp <= s[0]]
            errors, self.errors = self.errors, {}
        web = [s for s in hold if s[1] in ("page", "flag")]
        ok = [s[2] for s in web if 200 <= s[3] < 300]

        def failed(kind):
            """% of these requests that failed; None if there were none. Rate limits (429) don't count."""
            xs = [s for s in hold if s[1] == kind and s[3] != 429]
            return round(100 * sum(1 for s in xs if not 200 <= s[3] < 300) / len(xs), 2) if xs else None
        flags = [s for s in hold if s[1] == "flag"]
        starts = [s for s in ramp if s[1] == "start"]
        counted = hold + [s for s in ramp if s[0] < t0 and s[1] == "start"]
        counted = [s for s in counted if not s[1].startswith("spam") and s[1] not in ("login", "events")]
        events = [s for s in ramp if s[1] == "events"]
        spam = [s for s in hold if s[1].startswith("spam")]
        total = len(self.players)
        bad = [s for s in counted if s[3] != 429 and not 200 <= s[3] < 300]
        ph = {
            "players": n, "live": live, "t0": t0, "t1": t1,
            "requests": len(counted), "rps": round(len(web) / (t1 - t0), 1),
            "median": round(statistics.median(ok), 3) if ok else None,
            "p95": round(pct(ok, 95), 3) if ok else None,
            "p99": round(pct(ok, 99), 3) if ok else None,
            "login": round(100 * (total - live) / total, 2), "flag": failed("flag"),
            "refused": round(100 * sum(1 for s in flags if s[3] == 429) / len(flags), 2) if flags else None, "download": failed("download"),
            "downloads": sum(1 for s in hold if s[1] == "download"),
            "failed": len(bad), "errors": round(100 * len(bad) / max(1, len(counted)), 2),
            "limited": sum(1 for s in hold if s[3] == 429 and s[1] != "events"),
            "events_ok": sum(1 for s in events if s[3] == 200), "events_429": sum(1 for s in events if s[3] == 429),
            "events_bad": sum(1 for s in events if s[3] not in (200, 429)),
            "solved_out": sum(1 for t in self.teams if len(t["solved"]) >= len(self.std)),
            "login_429": sum(1 for s in ramp if s[1] == "login" and s[3] == 429),
            "starts": len(starts), "starts_ok": sum(1 for s in starts if s[3] == 200),
            "start95": round(pct([s[2] for s in starts], 95), 1) if starts else None,
            "startfail": round(100 * sum(1 for s in starts if s[3] != 200) / len(starts), 2) if starts else None,
            "inst": inst, "dead": inst["dead"] if inst else None,
            "flags": sum(1 for s in hold if s[1] == "flag" and s[3] == 200),
            "top_errors": sorted(errors.items(), key=lambda e: -e[1])[:5], "gen_cpu": round(100 * cpu),
        }
        if spam:
            judged = [s for s in spam if 200 <= s[3] < 300]
            ph["spam"] = {
                "per_s": round(len(spam) / (t1 - t0), 1), "tries": len(spam),
                "blocked": round(100 * sum(1 for s in spam if s[3] in (403, 429)) / len(spam), 1),
                "judged_min": round(len(judged) / max(1, live - self.a.normal) / ((t1 - t0) / 60), 1),
                "broken": sum(1 for s in spam if s[3] == 0 or s[3] >= 500),
                "hits": sum(1 for s in spam if s[1] == "spam-hit"),
                "p95": round(pct([s[2] for s in spam], 95), 2)}
            print("  spam: %(per_s)s tries/s, %(blocked)s %% blocked, %(judged_min)s guesses per player per min got checked, "
                  "%(broken)d server errors, right flag accepted while spamming: %(hits)d" % ph["spam"])
            print("  the %d normal players:" % self.a.normal)
        print("  -> %s req/s, median %s s, p95 %s s, p99 %s s, errors %s %%, %d flags, %d downloads" % (
            ph["rps"], ph["median"], ph["p95"], ph["p99"], ph["errors"], ph["flags"], ph["downloads"]), flush=True)
        if ph["refused"]:
            print("     %s %% of the flags were refused by a rate limit" % ph["refused"])
        if ph["starts"]:
            print("     instances: %d of %d starts worked (p95 %s s)" % (ph["starts_ok"], ph["starts"], ph["start95"]))
        if inst:
            print("     at the end: %d of %d open, %d just being swapped, %d stopped by themselves, %d can't be reached%s. Per server: %s" % (
                inst["open"], inst["want"], inst["swapping"], inst["gone"], inst["unreachable"],
                ", %d unknown" % inst["unknown"] if inst["unknown"] else "",
                ", ".join("%s %d" % x for x in sorted(inst["per_host"].items())) or "-"))
        if ph["events_429"] or ph["events_bad"]:
            print("     notifications (/events): %d opened, %d refused by the per-IP limit, %d failed or dropped" % (
                ph["events_ok"], ph["events_429"], ph["events_bad"]))
        if ph["solved_out"]:
            print("     !! %d of %d teams/players solved everything: fewer flags get saved now (use more --challenges)" % (
                ph["solved_out"], len(self.teams)))
        for e, c in ph["top_errors"]:
            print("     %dx %s" % (c, e))
        if ph["gen_cpu"] > 80:
            print("     !! this machine is the bottleneck (%d %% of a core): results are too pessimistic" % ph["gen_cpu"])
        return ph


def run_all(fn, items):
    ts = [threading.Thread(target=fn, args=(x,), daemon=True) for x in items]
    for t in ts:
        t.start()
    for t in ts:
        while t.is_alive():       # short joins keep Ctrl+C working
            t.join(0.5)


def cleanup(admin):
    """Delete every stress-* challenge, team and user (their solves and submissions go with them)."""
    n = 0
    _, r = admin.json("GET", "/api/v1/challenges?view=admin")
    for c in r.get("data") or []:
        if c["name"].startswith(PREFIX + "chal-"):
            n += admin.json("DELETE", "/api/v1/challenges/%d" % c["id"], {})[0] == 200
    # users first: a CTFd team with members can't always be deleted
    for kind, field in (("users", "name"), ("teams", "name")):
        while True:
            _, r = admin.json("GET", "/api/v1/%s?view=admin&field=%s&q=%s" % (kind, field, PREFIX))
            mine = [x for x in r.get("data") or [] if re.fullmatch(PREFIX + r"(team-)?\d+", x["name"])]
            done = sum(admin.json("DELETE", "/api/v1/%s/%d" % (kind, x["id"]), {})[0] == 200 for x in mine)
            n += done
            if not done:
                break
    print("Deleted %d stress-* items." % n)


def get_admin(a):
    token = os.environ.get("CTFD_TOKEN")
    if not token:
        die("set CTFD_TOKEN first (CTFd -> Settings -> Access Tokens -> Generate, as admin)")
    admin = Client(a, token)
    s, r = admin.json("GET", "/api/v1/configs/user_mode")
    if s != 200:
        die("can't use the admin API at %s: %s %s" % (a.url, s or "no answer", r.get("message", "")))
    return admin, r["data"]["value"]


def clock_offset(a):
    """Server clock minus this computer's clock, in seconds. None if the site sends no Date header.
    Date only has whole seconds, so ask for up to 2.5 s and keep what fits every answer."""
    c, low, high, end = Client(a), -1e12, 1e12, time.time() + 2.5
    while time.time() < end:
        t0 = time.time()
        s, _ = c.req("GET", "/login", timeout=10)
        t1 = time.time()
        try:
            d = parsedate_to_datetime(c.date).timestamp()
        except (TypeError, ValueError):
            return None
        if s:
            low, high = max(low, d - t1), min(high, d + 1 - t0)
        time.sleep(0.1)
    return round((low + high) / 2, 2)


def cmd_cleanup(a):
    cleanup(get_admin(a)[0])
    print("Docker instances of the deleted players keep running until their time is up. To remove them now:\n"
          "  Admin -> Docker Status -> Nuke All (this removes EVERY instance, also real ones)")


def cmd_run(a):
    plan = [(int(n), int(s or a.hold)) for n, _, s in (x.partition(":") for x in a.phases.split(","))]
    phases = [n for n, _ in plan]
    if a.spam_rate <= 0:
        die("--spam-rate must be more than 0")
    if phases != sorted(set(phases)):
        die("--phases must go up, e.g. 50,75,100,125")
    a.think = [float(x) for x in a.think.split("-")]
    a.ipmap = dict(m.split("=", 1) for m in a.map)
    admin, mode = get_admin(a)
    t = Test(a, admin, mode)
    conf = {k: (admin.json("GET", "/api/v1/configs/" + k)[1].get("data") or {}).get("value") for k in ("start", "end", "paused")}
    now = time.time()
    need = 2 * a.baseline + sum(h + 60 + a.start_over for _, h in plan) + phases[-1] * 0.8 + 600       # the whole run + 10 min
    if (conf["start"] and float(conf["start"]) > now) or (conf["end"] and float(conf["end"]) < now + need):
        die("the CTF is not open now (or ends before this run would), players can't submit flags.\n"
            "       Admin -> Config -> Start and End Time: note the old times, set the end to tomorrow, put them back after.")
    if str(conf["paused"]).lower() in ("1", "true"):
        die("the CTF is paused. Admin -> Config -> unpause it for the test.")

    _, r = admin.json("GET", "/api/v1/challenges?view=admin")
    chals = r.get("data") or []
    if any(c["name"].startswith(PREFIX) for c in chals):
        die("stress-* leftovers from an old run. First: stress.py cleanup --url ...")
    if a.chal != "none":
        want = a.chal.split(",") if a.chal not in ("", "all") else None
        t.docker = [{"id": c["id"], "name": c["name"]} for c in chals if c["type"] == "docker"
                    and (str(c["id"]) in want if want else c.get("state", "visible") == "visible")]
        if not t.docker:
            die("no visible docker challenge. Add one, or use --chal none to test only the website")
        _, r = admin.json("GET", "/api/v1/docker_status")
        limit = r.get("limit") if isinstance(r, dict) else None
        if not limit:
            die("this site has an older plugin (instances per team). Install the one from aucc27-ctf first.")
        t.per_player = min(a.per_player, limit, len(t.docker))
        if t.per_player < 1:
            die("--per-player must be at least 1")
        if t.per_player < a.per_player:
            print("  !! only %d instances per player: %s" % (t.per_player, "that is the limit on the Docker Config page" if limit <= len(t.docker)
                                                             else "there are only %d docker challenges" % len(t.docker)))
    _, r = admin.json("GET", "/api/v1/users?view=admin")
    real = r.get("meta", {}).get("pagination", {}).get("total", len(r.get("data") or []))
    a.visible = real <= FRESH and not a.hidden
    offset = clock_offset(a)
    t.offset = offset or 0.0
    # whole teams only: a normal player who shares a team with a spammer is blocked by the team's flag limit
    a.normal = -(-NORMAL // a.team_size) * a.team_size if mode == "teams" else NORMAL
    if a.bruteforce:
        print("Mode       : BRUTE FORCE, the players below each send %g flags/s (%g/s in total at most), %d more play normally" % (
            a.spam_rate, a.spam_rate * phases[-1], a.normal))
    owners = a.normal if a.bruteforce else phases[-1]
    secs = 2 * a.baseline + sum(h + 30 + (a.start_over if t.docker else 0) for _, h in plan) + phases[-1] * 0.8
    print("Site       : %s (%s mode, %d accounts exist)" % (a.url, mode, real))
    print("Phases     : " + ", ".join("%d players %.3g min" % (n, h / 60) for n, h in plan))
    print("Instances  : %s" % ("none" if not t.docker else "up to %d at once (%d per player), from %s" % (
        owners * t.per_player, t.per_player, ", ".join(c["name"] for c in t.docker))))
    print("Players    : %s" % ("visible, so the scoreboard is really tested" if a.visible else
                             "HIDDEN (%s): the scoreboard stays almost empty, its load is NOT tested" % (
                                 "--hidden" if a.hidden else "real accounts exist here")))
    print("Clock      : " + ("!! the site sends no time, make sure this clock is right" if offset is None else
                             "server is %+.1f s from this computer, the report corrects it" % offset))
    print("Takes about: %d min. Temporary challenges are VISIBLE meanwhile: never during an event." % (secs // 60 + 1), flush=True)
    if not a.yes and input("Type RUN to start: ").strip() != "RUN":
        die("cancelled")

    out = a.out or time.strftime("stress-%Y%m%d-%H%M")
    os.makedirs(out, exist_ok=True)
    result = {"url": a.url, "mode": mode, "team_size": a.team_size, "hold": a.hold, "think": a.think,
              "file_mb": a.file_mb, "normal": a.normal, "spam_rate": a.spam_rate, "clock_offset": offset, "visible": a.visible, "challenges": a.challenges, "docker": [c["name"] for c in t.docker], "per_player": t.per_player, "started": time.time(), "phases": []}

    def save():
        with open(os.path.join(out, "run.json"), "w", encoding="utf-8") as f:
            json.dump(result, f, indent=1)

    try:
        print("\n== baseline: nobody playing, %d s ==" % a.baseline, flush=True)
        t0 = time.time()
        time.sleep(a.baseline)
        result["baseline"] = {"t0": t0, "t1": time.time()}
        t.make_challenges()
        t.real = [{"id": c["id"]} for c in chals if c["type"] != "docker" and c.get("state", "visible") == "visible"]
        _, r = admin.json("GET", "/api/v1/challenges/%d" % t.std[0]["id"])
        files = (r.get("data") or {}).get("files") or []
        t.file = files[0] if files else None
        for n, h in plan:
            ph = t.phase(n, h)
            ph["hold"] = h
            result["phases"].append(ph)
            save()
            t.write_samples(out)
            if ph["errors"] > 25:
                print("\nMore than 25 % errors: stopping here, the next phase would tell us nothing new.")
                break
        t.stopping.set()
        run_all(t.stop_all, t.players)
        result["solves"] = t.check_solves()
        print("\nAccepted flags really saved: %d of %d" % result["solves"][::-1])
        if result["solves"][1] < result["solves"][0]:
            print("  !! CRITICAL: %d accepted flags are not in the database" % (result["solves"][0] - result["solves"][1]))
        result["unchecked"] = t.unchecked
        if t.unchecked:
            print("  !! %d more could not be checked (site not reachable from here)" % t.unchecked)
        print("\n== recovery: everyone gone, %d s ==" % a.baseline, flush=True)
        t0 = time.time()
        time.sleep(a.baseline)
        result["recovery"] = {"t0": t0, "t1": time.time()}
    except KeyboardInterrupt:
        print("\nStopped early, cleaning up...")
        t.phase_over.set()
        t.stopping.set()
        run_all(t.stop_all, t.players)
    finally:
        t.phase_over.set()
        t.stopping.set()
        run_all(t.stop_all, t.players)          # nothing to do unless the run broke off
        save()
        t.write_samples(out)
        cleanup(admin)
    print("\nSaved %s/run.json and requests.csv (every single request)\nNow stop the recorders (Ctrl+C), copy their .csv files here, then:" % out)
    print("  python3 %s report %s platform.csv" % (sys.argv[0], out))


# =================================================================== report
def load_csv(path):
    with open(path, encoding="utf-8") as f:
        first = f.readline()
        if not first.startswith("# {"):
            die("%s was not made by stress.py record" % path)
        spec = json.loads(first[2:])
        rows = [{k: json.loads(v) if k == "cpu_by" else float(v) for k, v in r.items()}
                for r in csv.DictReader(f) if None not in r.values()]
    return spec, rows


def cut(rows, w, off=0.0):
    """The rows of one step. off: w is in the clock of the computer that ran the test, rows in the server's."""
    return [r for r in rows if w["t0"] <= r["t"] - off <= w["t1"]]


def worst_minute(rows, key):
    """Highest 60 s average: a 2 s spike doesn't count, a minute over the limit does."""
    best, start, total = 0, 0, 0
    for i, r in enumerate(rows):
        total += key(r)
        while r["t"] - rows[start]["t"] > 60:
            total -= key(rows[start])
            start += 1
        if r["t"] - rows[start]["t"] >= 50 or i == len(rows) - 1 and not best:
            best = max(best, total / (i - start + 1))
    return best


def server_stats(spec, rows, since):
    """rows: the step itself. since: everything after the previous step, so nothing between steps is missed."""
    if not rows:
        return None
    mean = lambda k, rs=rows: sum(r[k] for r in rs) / len(rs)      # noqa: E731
    s = {"cpu": worst_minute(rows, lambda r: r["cpu"]), "cpu_avg": mean("cpu"), "cpu_max": max(r["cpu"] for r in rows),
         "steal": mean("steal"), "iowait": mean("iowait"), "disk": rows[-1]["disk_pct"],
         "ram": worst_minute(rows, lambda r: r["ram_pct"]), "ram_mb": max(r["ram_mb"] for r in rows),
         "in": worst_minute(rows, lambda r: r["in_mbit"]), "out": worst_minute(rows, lambda r: r["out_mbit"]),
         "restarts": int(since[-1]["restarts"] - since[0]["restarts"]),
         "gone": int(max(r.get("gone", 0) for r in since)), "gone_end": int(since[-1].get("gone", 0))}
    names = {k for r in rows for k in r.get("cpu_by", {})}
    by = {n: worst_minute(rows, lambda r, n=n: r.get("cpu_by", {}).get(n, 0)) for n in names}
    s["top"] = sorted(by.items(), key=lambda x: -x[1])[:4]
    room = 100 * min(spec["workers"], spec["vcpu"]) if spec.get("workers") else None
    s["ctfd"] = 100 * by["ctfd"] / room if room and "ctfd" in by else None
    s["net"] = 100 * max(s["in"], s["out"]) / spec["link_mbit"] if spec.get("link_mbit") else None
    q = max(1, len(rows) // 5)                                     # RAM: last fifth against the second fifth
    s["ram_drift"] = mean("ram_mb", rows[-q:]) - mean("ram_mb", rows[q:2 * q] or rows) if rows[-1]["t"] - rows[0]["t"] >= 600 else None
    s["grade"] = max([grade(k, s[k]) for k in ("cpu", "ctfd", "ram", "net")] + [2 if s["restarts"] or s["gone"] else 0])
    return s


def cmd_report(a):
    with open(os.path.join(a.run_dir, "run.json"), encoding="utf-8") as f:
        run = json.load(f)
    if not run["phases"]:
        die("this run finished no phase")
    paths = []
    for p in a.csv:              # Windows doesn't expand *.csv by itself
        found = sorted(glob.glob(p)) if any(c in p for c in "*?[") else [p]
        if not found:
            die("no file matches %s" % p)
        paths += found
    servers = [load_csv(p) for p in paths if os.path.basename(p) != "requests.csv"]
    if len({sp["name"] for sp, _ in servers}) < len(servers):
        die("two of these files are from a server with the same name: %s. Give only the ones from this run." % ", ".join(paths))
    for sp, _ in servers:
        sp["link_mbit"] = a.link or sp.get("link_mbit")
    off = run.get("clock_offset") or 0.0
    windows = ([("Idle (before)", run["baseline"])] if run.get("baseline") else []) + \
              [("%d players" % p["players"], p) for p in run["phases"]] + \
              ([("Idle (after)", run["recovery"])] if run.get("recovery") else [])
    table = {}
    for sp, rows in servers:
        table[sp["name"]], prev = [], None
        for lab, w in windows:
            since = [r for r in rows if r["t"] - off <= w["t1"] and (r["t"] - off >= (prev if prev is not None else w["t0"]))]
            table[sp["name"]].append((lab, server_stats(sp, cut(rows, w, off), since)))
            prev = max([r["t"] - off for r in since] or [w["t1"]])       # last row seen: the next step starts from it
    # what we could not measure: such a step is never called OK
    gaps = {}
    for lab, w in windows:
        g = [] if servers else ["no server data at all"]
        for sp, rows in servers:
            n, here = sp["name"], cut(rows, w, off)
            if not here:
                g.append("no data from %s" % n)
                continue
            if max(here[0]["t"] - off - w["t0"], w["t1"] - here[-1]["t"] + off,
                   *(y["t"] - x["t"] for x, y in zip(here, here[1:]))) > 30:
                g.append("%s has a hole in its data" % n)
            if not sp.get("link_mbit"):
                g.append("%s network not judged (report --link MBIT)" % n)
            if not any(r["containers"] for r in rows):
                g.append("%s containers not visible" % n)
        gaps[lab] = g
    # older runs have no "refused": work it out, unless spammers are mixed in
    for p in run["phases"]:
        if "refused" not in p:
            tried = p["flags"] + p["limited"]
            p["refused"] = None if p.get("spam") or not tried else round(100 * p["limited"] / tried, 2)
    # were all accepted flags really saved?
    accepted, saved = run.get("solves") or (None, None)
    lost = accepted - saved if accepted is not None else 0
    unsure = "accepted flags were not checked (run stopped early)" if accepted is None else \
             "%d accepted flags could not be checked" % run["unchecked"] if run.get("unchecked") else ""
    missing = ["%s (%s)" % (n, lab) for n, rows in table.items() for lab, s in rows if s is None]

    # verdict per phase + every limit that was crossed
    verdicts, reasons, icons = [], [], []
    for p in run["phases"]:
        lab, why, worst = "%d players" % p["players"], [], 0
        checks = [("players", k, p.get(k)) for k in ("errors", "p95", "p99", "login", "flag", "refused", "download", "start95", "startfail", "dead")]
        for n, rows in table.items():
            s = dict(rows)[lab]
            checks += [(n, k, s[k]) for k in ("cpu", "ctfd", "ram", "net")] if s else []
            if s and s["restarts"]:
                worst = 2
                why.append("%s: %d container restart(s)" % (n, s["restarts"]))
            if s and s["gone"]:
                worst = 2
                why.append("%s: %d container(s) went down%s" % (n, s["gone"], ", still down at the end" if s["gone_end"] else ""))
        for who, k, v in checks:
            g = grade(k, v)
            worst = max(worst, g)
            if g:
                title = {"cpu": "CPU", "ctfd": "CTFd workers busy (try more WORKERS first)", "ram": "RAM", "net": "network", "errors": "failed requests",
                         "p95": "page p95", "p99": "page p99", "login": "players who couldn't log in",
                         "flag": "failed flag submissions", "refused": "flags refused by a rate limit", "download": "failed downloads", "start95": "instance start p95",
                         "startfail": "instance starts that failed", "dead": "instances that stopped or can't be reached"}[k]
                why.append("%s %.3g%s (%s)" % (title if who == "players" else who + " " + title, v, UNIT[k], LABEL[g].lower()))
        verdicts.append(worst)
        icons.append(UNPROVEN if gaps[lab] and not worst else ICON[worst])
        reasons.append("; ".join(why + gaps[lab]) or "all within limits")

    day = time.strftime("%d %b %Y", time.localtime(run["started"]))
    first_bad = next(((p["players"], r) for p, v, r in zip(run["phases"], verdicts, reasons) if v), None)
    L = ["# Stress test · %s" % day, ""]
    contiguous = 0
    for p, v in zip(run["phases"], verdicts):
        if v:
            break
        contiguous = p["players"]
    # One verdict for the whole run. A problem that was measured counts more than something that was not measured.
    worst, last = max(verdicts), run["phases"][-1]["players"]
    unknown = [unsure] if unsure else []
    if UNPROVEN in icons or any(gaps.values()):
        unknown.append("some server measurements are missing")
    speed = "At %d players: %s." % first_bad if first_bad else ""
    if contiguous and first_bad:
        speed = "No limit crossed up to **%d players**. " % contiguous + speed
    if lost:
        L.append("**Overall: 🔴 CRITICAL.** %d of %d accepted flags are **not in the database**. Find out why before anything else." % (lost, accepted))
        speed = speed or "Speed and load crossed no limit up to %d players." % last
    elif worst == 2:
        L.append("**Overall: 🔴 SCALE.**")
        n, why = next((p["players"], r) for p, v, r in zip(run["phases"], verdicts, reasons) if v == 2)
        if n != first_bad[0]:
            speed += " Too much at **%d players**: %s." % (n, why)
    elif unknown:
        L.append("**Overall: ⚪ NOT PROVEN.** This run does not show that the server is healthy.")
        speed = speed or "What was measured crossed no limit up to %d players." % last
    elif worst == 1:
        L.append("**Overall: 🟡 TIGHT.**")
    else:
        L.append("**Overall: 🟢 HEALTHY** at every step, up to **%d players** at the same time." % last)
    if speed:
        L[-1] += " " + speed
    if unknown:
        L += ["", "Not known: %s." % "; ".join(unknown)]
    if missing or not servers:
        L += ["", "> ⚠️ **Incomplete:** no server data for: %s. Those verdicts only cover what players saw." % (", ".join(missing) or "any server")]

    L += ["", "## Verdict per phase", "", "| Phase | Verdict | Why |", "|---|---|---|"]
    L += ["| %d players | %s | %s |" % (p["players"], i, r) for p, i, r in zip(run["phases"], icons, reasons)]

    L += ["", "## Server specs", "", "| Server | vCPU | RAM | Disk | Port | CPU model | OS |", "|---|---|---|---|---|---|---|"]
    L += ["| %s | %s | %s GB | %s GB | %s | %s | %s |" % (
        s["name"], s["vcpu"], s["ram_gb"], s["disk_gb"], "%g Mbit/s" % s["link_mbit"] if s.get("link_mbit") else "not given",
        s["cpu_model"], s["os"]) for s, _ in servers]

    L += ["", "## Server health", ""]
    for spec, _ in servers:
        L += ["### %s" % spec["name"], "",
              "| Phase | CPU worst min | CPU avg | Steal | I/O wait | RAM | Net in | Net out | Disk | Restarts | |",
              "|---|---|---|---|---|---|---|---|---|---|---|"]
        for lab, s in table[spec["name"]]:
            L.append("| %s | no data | | | | | | | | | |" % lab if s is None else
                     "| %s | %.0f %% | %.0f %% | %.1f %% | %.1f %% | %.0f %% (%.1f GB) | %.1f Mbit/s | %.1f Mbit/s | %.0f %% | %d | %s |" % (
                         lab, s["cpu"], s["cpu_avg"], s["steal"], s["iowait"], s["ram"], s["ram_mb"] / 1024, s["in"], s["out"],
                         s["disk"], s["restarts"], UNPROVEN if gaps[lab] and not s["grade"] else ICON[s["grade"]]))
        if any(s and s["top"] for _, s in table[spec["name"]]):
            L += ["", "Busiest containers, worst minute (100 %% = one full core%s):" % (
                "; CTFd has %d workers, so at most %d %%" % (spec["workers"], 100 * min(spec["workers"], spec["vcpu"])) if spec.get("workers") else ""), ""]
            L += ["- %s: %s" % (lab, ", ".join("%s %.0f %%" % x for x in s["top"])) for lab, s in table[spec["name"]] if s and s["top"]]
        for lab, s in table[spec["name"]]:
            if s and s["ram_drift"] is not None:
                L += ["", "RAM during the long phase (%s): %+.0f MB from start to end." % (lab, s["ram_drift"])]
        L.append("")

    f3 = lambda v: "-" if v is None else "%.2f s" % v          # noqa: E731
    L += ["## What players felt", "",
          "| Phase | Requests/s | Median | p95 | p99 | Failed | Login OK | Flags OK | Flags refused (rate limit) | Downloads OK |",
          "|---|---|---|---|---|---|---|---|---|---|"]
    okp = lambda v: "-" if v is None else "%g %%" % round(100 - v, 2)      # noqa: E731
    for p in run["phases"]:
        L.append("| %d players | %.1f | %s | %s | %s | %s %% (%d of %d) | %s | %s | %s | %s |" % (
            p["players"], p["rps"], f3(p["median"]), f3(p["p95"]), f3(p["p99"]), p["errors"], p["failed"], p["requests"],
            okp(p["login"]), okp(p["flag"]), "-" if p["refused"] is None else "%g %%" % p["refused"], okp(p["download"])))
    if any(p["starts"] for p in run["phases"]):
        L += ["", "## Docker instances", "", "Every player keeps %s open, and now and then closes one and opens another." % (
                  "%d of their own" % run["per_player"] if run.get("per_player") else "one per team"), "",
              "| Phase | Starts that worked | Start p95 | Open at the end | Just being swapped | Stopped by themselves | Can't be reached | Per server |",
              "|---|---|---|---|---|---|---|---|"]
        for p in run["phases"]:
            i = p.get("inst")
            L.append("| %d players | %d of %d | %s s | %s |" % (
                p["players"], p["starts_ok"], p["starts"], p["start95"], "- | - | - | - | -" if not i else "%d of %d%s | %d | %d | %d | %s" % (
                    i["open"], i["want"], " (%d unknown)" % i["unknown"] if i["unknown"] else "", i["swapping"], i["gone"], i["unreachable"],
                    ", ".join("%s: %d" % x for x in sorted(i["per_host"].items())) or "-")))
        L += ["", "For the RAM of the challenge servers, run `record` on each of them too."]
    if run.get("solves"):
        L += ["", "Data check: %d correct flags accepted, **%d saved** in the database.%s" % (
            *run["solves"], " %d more could not be checked." % run["unchecked"] if run.get("unchecked") else "")]
    errs = [(p["players"], e, c) for p in run["phases"] for e, c in p["top_errors"]]
    sp = [p for p in run["phases"] if p.get("spam")]
    if sp:
        L += ["", "## Flag brute force", "",
              "Up to %g guesses per second from each spammer, next to %d players who play normally "
              "(\"What players felt\" above is only about those %d)." % (run.get("spam_rate", 5), run.get("normal", NORMAL), run.get("normal", NORMAL)), "",
              "| Spammers | Guesses/s | Blocked | Checked per player per min | Server errors | Right flag accepted while spamming |",
              "|---|---|---|---|---|---|"]
        L += ["| %d | %s | %s %% | %s | %d of %d | %d |" % (
            p["players"], p["spam"]["per_s"], p["spam"]["blocked"], p["spam"]["judged_min"], p["spam"]["broken"], p["spam"]["tries"],
            p["spam"]["hits"]) for p in sp]
    if errs:
        L += ["", "Errors seen:", ""] + ["- %d players: %d× `%s`" % (n, c, e.replace("`", "'")) for n, e, c in errs]
    blocked = sum(p["login_429"] for p in run["phases"])
    if blocked:
        L += ["", "CTFd's per-IP login limit answered \"too many requests\" %d times while players logged in. "
                  "On one shared Wi-Fi address real players hit the same limit." % blocked]
    ev = [p for p in run["phases"] if p.get("events_429") or p.get("events_bad")]
    if ev:
        L += ["", "Live notifications (`/events`), not counted as failed requests: " + "; ".join(
            "%d players: %d opened, %d refused by the per-IP limit, %d failed or dropped" % (
                p["players"], p["events_ok"], p["events_429"], p["events_bad"]) for p in ev) + "."]
    so = [p for p in run["phases"] if p.get("solved_out")]
    if so:
        L += ["", "⚠️ From %d players on, some teams had solved every test challenge, so fewer flags were saved than in a real event." % so[0]["players"]]
    if run.get("visible") is False:
        L += ["", "⚠️ Test players were hidden, so the scoreboard was almost empty: its load was not tested."]
    slow = [p["players"] for p in run["phases"] if p["gen_cpu"] > 80]
    if slow:
        L += ["", "⚠️ The machine playing the players was itself too slow at %s players, so the times above are too pessimistic." % slow]

    L += ["", "## Method", "",
          "- %s mode%s; each phase adds players, then holds: **%s**. Only the hold is measured." % (
              run["mode"].capitalize(), ", teams of %d" % run["team_size"] if run["mode"] == "teams" else "",
              ", ".join("%d players %.3g min" % (p["players"], p["hold"] / 60) for p in run["phases"])),
          "- Each player acts every %g-%g s: browse, open a challenge, submit flags, scoreboard. "
          "One open notification connection each%s." % (*run["think"], ", one %g MB file download every 5 min" % run["file_mb"] if run["file_mb"] else ""),
          "- Instances: %s." % ("not tested" if not run["docker"] else "one per %s, all started at the same moment, from: %s" % (
              "team" if run["mode"] == "teams" else "player", ", ".join(run["docker"]))),
          "- Clock: server %s from the computer that ran the test%s." % (
              ("%+.1f s" % off, ", corrected") if run.get("clock_offset") is not None else ("not compared", "")),
          "- Tool: `tools/stress.py` (plugin repo).", "",
          "Limits (tight / scale): CPU and CTFd workers %g / %g %%, RAM %g / %g %%, network %g / %g %% of the port, all as the worst full minute. "
          "Scale also if: failed requests >= %g %%, p95 >= %g s, p99 >= %g s, any container restart or crash, any accepted flag that is not saved. Refusals by a rate limit (429) are not failures; 1 %% is tight, 5 %% scale." % (
              *LIMITS["cpu"], *LIMITS["ram"], *LIMITS["net"], LIMITS["errors"][1], LIMITS["p95"][1], LIMITS["p99"][1]), ""]
    path = os.path.join(a.run_dir, "report.md")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(L))
    print("\n".join(L[:L.index("## Server specs")]))
    print("\nSaved", path)


def main():
    ap = argparse.ArgumentParser(description="CTFd stress test in phases (see the top of this file)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("record", help="on every server: log CPU / RAM / network")
    p.add_argument("name", help="e.g. platform, chal-1 (becomes <name>.csv)")
    p.add_argument("--link", type=float, default=0, help="port speed in Mbit/s from the provider, for the network verdict")
    p.add_argument("--interval", type=float, default=2)
    p.set_defaults(fn=cmd_record)

    def site(p):
        p.add_argument("--url", required=True, help="the site, e.g. https://atc.ctfc.live")
        p.add_argument("--connect", help="platform IP: go straight to it instead of through Cloudflare")
        p.add_argument("--insecure", action="store_true", help="accept the Cloudflare origin certificate (with --connect)")

    p = sub.add_parser("run", help="on a separate machine: be the players")
    site(p)
    p.add_argument("--phases", default="10,25,50,75,100,125:1200", help="players, or players:seconds")
    p.add_argument("--hold", type=int, default=300, help="seconds of play per phase (default 300)")
    p.add_argument("--bruteforce", action="store_true", help="the players spam flags instead of playing; 10 others play normally")
    p.add_argument("--spam-rate", type=float, default=5, help="--bruteforce: flags per second from each spammer (default 5)")
    p.add_argument("--baseline", type=int, default=60, help="seconds idle before and after (default 60)")
    p.add_argument("--challenges", type=int, default=CHALS, help="temporary challenges to solve (default %d)" % CHALS)
    p.add_argument("--hidden", action="store_true", help="hide the players from the scoreboard (always so if real accounts exist)")
    p.add_argument("--team-size", type=int, default=4)
    p.add_argument("--chal", default="none", help="also start Docker instances: all, or challenge IDs like 3,7,9 (default: none)")
    p.add_argument("--per-player", type=int, default=3, help="instances each player keeps open (default 3, at most the plugin's limit)")
    p.add_argument("--start-over", type=int, default=60, help="open new instances over this many seconds (default 60, 0 = all at the same moment)")
    p.add_argument("--swap", type=int, default=600, help="each player swaps one instance for another every so many seconds (default 600)")
    p.add_argument("--think", default="3-10", help="seconds between actions of one player")
    p.add_argument("--file-mb", type=float, default=5, help="size of the test download, 0 = off")
    p.add_argument("--cooldown", type=int, default=30, help="the plugin's cooldown after Stop")
    p.add_argument("--map", action="append", default=[], help="PUBLIC=PRIVATE, reach instances via another IP; repeatable")
    p.add_argument("--out", help="result folder")
    p.add_argument("--yes", action="store_true", help="don't ask before starting")
    p.set_defaults(fn=cmd_run)

    p = sub.add_parser("report", help="make report.md")
    p.add_argument("run_dir")
    p.add_argument("csv", nargs="*", help="the .csv file of every server")
    p.add_argument("--link", type=float, default=0, help="port speed in Mbit/s, if record was started without --link")
    p.set_defaults(fn=cmd_report)

    p = sub.add_parser("cleanup", help="delete stress-* leftovers")
    site(p)
    p.set_defaults(fn=cmd_cleanup)

    a = ap.parse_args()
    for stream in (sys.stdout, sys.stderr):        # Windows consoles: don't crash on symbols
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    a.fn(a)


if __name__ == "__main__":
    main()
