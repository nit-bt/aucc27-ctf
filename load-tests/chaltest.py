#!/usr/bin/env python3
"""
Capacity test for ONE challenge server: how many team instances fit? Runs on the server itself.

    sudo python3 chaltest.py plan                # everything: 10, 20, 50, 100, 256 MB a mix and traffic, about 60 min
    sudo python3 chaltest.py run                                 # stand-in web challenge: 10, 25, 50, 75, 100, 125 instances, 5 min each
    sudo python3 chaltest.py run --images ctf/web-a,ctf/pwn-b    # your REAL challenge images (already built here)
    sudo python3 chaltest.py run --mix usual                     # AUCC27 plan: 18 stand-ins, 8 heavy + 10 normal
    sudo python3 chaltest.py run --mix full                      # the same 18, all using nearly their whole limit
    sudo python3 chaltest.py run --challenges web-login=60,web-bot=300/500   # your own list: name=MB or name=MB/LIMIT
    sudo python3 chaltest.py clean                               # only if a run was killed

Instances get limits like in CTFd (256 MB unless you say otherwise, 0.5 CPU, 256 processes, no-new-privileges). Their ports are
open on 127.0.0.1 only, so nothing is reachable from the internet. Everything it starts is labelled
ctf-capacity and removed again. Other containers are never touched. Only python3 and Docker are needed.
"""
import argparse
import csv
import http.client
import json
import os
import random
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

LABEL = "ctf-capacity"
STAND_IN = "ctf-capacity/app:latest"
SCENARIOS = {   # MB held, burn CPU, ms of work per request, requests/s per instance, what it means
    "small": (14, 0, 2, 0.3, "small nc challenge, like most pwn and rev"),
    "web": (60, 0, 5, 0.6, "normal web challenge, players clicking around"),
    "scan": (60, 0, 5, 10, "web challenge while EVERY instance is scanned by a tool (10 requests/s)"),
    "worst": (230, 1, 0, 0.6, "every instance uses all the memory and CPU it is allowed"),
}
# --mix: (heavy MB, normal MB) really used. Limits: heavy 500 MB, normal 256 MB
MIXES = {"usual": (300, 60), "full": (480, 240)}
DOCKERFILE = 'FROM python:3.12-alpine\nCOPY app.py /app.py\nUSER nobody\nEXPOSE 8080\nCMD ["python", "-u", "/app.py"]\n'
APP = '''import os, socket, threading, time
buf = bytearray(max(0, int(os.environ["MEM_MB"]) - 8) << 20)       # Python itself takes about 8 MB
for i in range(0, len(buf), 4096): buf[i] = 1
ms = int(os.environ["WORK_MS"]) / 1000
def burn():
    while True: pass
if os.environ["BURN"] == "1": threading.Thread(target=burn, daemon=True).start()
page = b"HTTP/1.0 200 OK\\r\\n\\r\\n" + b"x" * 50000           # a normal page: 50 KB
def serve(c):
    try:
        c.recv(4096)
        if os.urandom(1)[0] < 51:                              # 1 request in 5 saves something, like a login or a comment
            f = os.open("/tmp/data", os.O_WRONLY | os.O_CREAT | os.O_APPEND)
            os.write(f, b"x" * 8192); os.fsync(f); os.close(f)
        end = time.thread_time() + ms
        while time.thread_time() < end: pass
        c.sendall(page)
    except OSError: pass
    finally: c.close()
s = socket.create_server(("", 8080), backlog=128)
while True: threading.Thread(target=serve, args=(s.accept()[0],), daemon=True).start()
'''


def die(msg):
    print("ERROR:", msg)
    sys.exit(1)


def pct(v, p):
    s = sorted(v)
    return s[max(0, min(len(s) - 1, int(-(-p * len(s) // 100)) - 1))] if s else None


class Unix(http.client.HTTPConnection):
    def __init__(self):
        super().__init__("localhost", timeout=120)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect("/var/run/docker.sock")


def api(method, path, body=None):
    c = Unix()
    try:
        c.request(method, "/v1.44" + path, json.dumps(body) if body is not None else None, {"Content-Type": "application/json"})
        r = c.getresponse()
        t = r.read()
        return r.status, json.loads(t) if t[:1] in (b"{", b"[") else {}
    finally:
        c.close()


def mine():
    return [c["Id"] for c in api("GET", '/containers/json?all=1&filters={"label":["%s"]}' % LABEL)[1]]


def every(fn, items):
    ts = [threading.Thread(target=fn, args=(i,), daemon=True) for i in items]
    for t in ts:
        t.start()
    for t in ts:
        while t.is_alive():          # short joins keep Ctrl+C working
            t.join(0.5)


def clean():
    ids = mine()
    every(lambda i: api("DELETE", "/containers/%s?force=1&v=1" % i), ids)
    return len(ids)


def usage(cid):
    """(MB in use, CPU seconds used so far) of one container, None if it is gone. MB as in docker stats: without file cache."""
    s, r = api("GET", "/containers/%s/stats?stream=false&one-shot=true" % cid)
    m = r.get("memory_stats") or {}
    if s != 200 or not m.get("usage"):
        return None
    d = m.get("stats") or {}
    return (m["usage"] - d.get("inactive_file", d.get("total_inactive_file", 0))) / 1048576, r["cpu_stats"]["cpu_usage"]["total_usage"] / 1e9


def mem():
    m = {k: int(v.split()[0]) for k, v in (x.split(":", 1) for x in open("/proc/meminfo"))}
    return 100 * (1 - m["MemAvailable"] / m["MemTotal"]), m["MemAvailable"] // 1024


def disk_net():
    """Bytes so far: (disk read, disk written, sent by containers, received by containers)."""
    rd = wr = out = got = 0
    for line in open("/proc/diskstats"):
        f = line.split()
        if os.path.exists("/sys/block/%s/device" % f[2]) or f[2].startswith("vd") and f[2].isalpha():     # whole disks only
            rd, wr = rd + int(f[5]) * 512, wr + int(f[9]) * 512
    for line in open("/proc/net/dev"):
        if line.strip().startswith("docker0:"):
            f = line.split(":")[1].split()
            out, got = int(f[0]), int(f[8])                 # what docker0 receives is what containers send
    return rd, wr, out, got


def cpu():
    v = [int(x) for x in open("/proc/stat").readline().split()[1:9]]
    return sum(v), v[3] + v[4], v[4]


def oom():
    for line in open("/proc/vmstat"):
        if line.startswith("oom_kill "):
            return int(line.split()[1])
    return 0


def step(sc, n, a, images, rows, inst):
    """Add instances one by one until n run (the earlier ones keep running), then let the players play."""
    memmb, burn, work, rps, _ = SCENARIOS.get(sc, (0, 0, 0, a.rps, ""))
    rps = getattr(a, "busy", 0) or rps
    new = range(len(inst), n)
    inst += [None] * len(new)
    lock, stop = threading.Lock(), threading.Event()
    starts, answers, fails, errors, low, slow = [], [], [0], {}, threading.Event(), [0.0]

    def err(e):
        with lock:
            fails[0] += 1
            errors[str(e)[:100]] = errors.get(str(e)[:100], 0) + 1

    def ask(port):
        """One request. Web answers with bytes; for nc challenges an open connection is enough."""
        t0 = time.time()
        with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
            s.sendall(b"GET / HTTP/1.0\r\nHost: x\r\n\r\n")
            s.settimeout(10)
            try:
                if not s.recv(65536):
                    raise OSError("closed without an answer")
                while sc != "real" and s.recv(65536):       # the whole page
                    pass
            except socket.timeout:
                if sc != "real":
                    raise
        return time.time() - t0

    def call(*x):              # CTFd gives up when one Docker call takes longer than 10 s
        t = time.time()
        out = api(*x)
        slow[0] = max(slow[0], time.time() - t)
        return out

    def start(i):
        time.sleep((i - new[0]) * a.every)
        if low.is_set():               # memory is nearly full: start no more
            return
        t0 = time.time()
        img, mb, limit = images[i % len(images)][1:]
        try:
            ports = list((api("GET", "/images/%s/json" % img)[1].get("Config") or {}).get("ExposedPorts") or {})
            if not ports:
                raise OSError("%s has no EXPOSE port" % img)
            s, r = call("POST", "/containers/create", {
                "Image": img, "Labels": {LABEL: "1"}, "Env": ["MEM_MB=%d" % (mb or memmb), "BURN=%d" % burn, "WORK_MS=%d" % work] if sc != "real" else [],
                "ExposedPorts": {p: {} for p in ports},
                "HostConfig": {"Memory": limit << 20, "NanoCpus": int(a.cpus * 1e9), "PidsLimit": 256, "SecurityOpt": ["no-new-privileges"],
                               "PortBindings": {p: [{"HostIp": "127.0.0.1", "HostPort": ""}] for p in ports}}})
            if s != 201:
                raise OSError(r.get("message", s))
            s, m = call("POST", "/containers/%s/start" % r["Id"])
            if s != 204:
                raise OSError(m.get("message", s))
            net = api("GET", "/containers/%s/json" % r["Id"])[1]["NetworkSettings"]["Ports"]
            port = int(net[ports[0]][0]["HostPort"])
            while time.time() - t0 < 60 and not low.is_set():     # ready = it really answers
                try:
                    ask(port)
                    break
                except OSError:
                    time.sleep(0.2)
            else:
                raise OSError("did not answer within 60 s")
            inst[i] = (r["Id"], port, [0, 0])
            with lock:
                starts.append(time.time() - t0)
        except (OSError, KeyError, IndexError, TypeError, http.client.HTTPException) as e:
            err("start: %s" % e)

    def play(i):
        if not inst[i]:
            return
        while not stop.wait(random.expovariate(rps)):
            try:
                d = ask(inst[i][1])
                with lock:
                    answers.append(d)
            except OSError as e:
                if not stop.is_set():
                    err("answer: %s" % e)

    def watch():
        c0, d0, t0 = cpu(), disk_net(), time.time()
        while not done.wait(1):
            c1, d1, t1, (used, free) = cpu(), disk_net(), time.time(), mem()
            d = max(1, c1[0] - c0[0])
            load = 100 * (d - c1[1] + c0[1]) / d
            io = [(y - x) / (t1 - t0) / 1e6 for x, y in zip(d0, d1)]            # MB/s
            now.append((round(t1, 1), sc, n, phase[0], round(load, 1), round(used, 1), free, round(100 * (c1[2] - c0[2]) / d, 1),
                        round(io[0], 2), round(io[1], 2), round(io[2] * 8, 2), round(io[3] * 8, 2)))
            c0, d0, t0 = c1, d1, t1
            if free < a.reserve:           # never let the whole server run out of memory
                low.set()
                stop.set()

    now, phase, done = [], ["start"], threading.Event()
    total = int(open("/proc/meminfo").readline().split()[1]) // 1024
    kills = oom()
    w = threading.Thread(target=watch, daemon=True)
    w.start()
    t0 = time.time()
    try:
        every(start, new)
        burst = time.time() - t0
        phase[0] = "play"
        for x in inst:
            if x:
                x[2][:] = [(usage(x[0]) or (0, 0))[1], time.time()]
        if not low.is_set():
            timer = threading.Timer(a.hold, stop.set)
            timer.daemon = True
            timer.start()
            every(play, range(n))
            timer.cancel()
        phase[0] = "stop"
        per = {}
        for i, x in enumerate(inst):
            u = usage(x[0]) if x else None
            if u:
                before = x[2]
                per.setdefault(images[i % len(images)][0], []).append((u[0], 100 * (u[1] - before[0]) / max(1, time.time() - before[1])))
        alive = sum(1 for x in inst if x and api("GET", "/containers/%s/json" % x[0])[1].get("State", {}).get("Running"))
    finally:
        done.set()
        w.join()
    rows += now
    held = [x for x in now if x[3] == "play"] or now
    r = {"scenario": sc, "instances": n, "started": sum(1 for x in inst if x), "alive": alive, "start_p95": round(pct(starts, 95) or 0, 1), "burst": round(burst, 1), "docker_slowest": round(slow[0], 1), "ram_mb": round(max(total - x[6] for x in held)),
         "cpu": round(sum(x[4] for x in held) / len(held)), "cpu_start": round(max(x[4] for x in now)),
         "iowait": round(sum(x[7] for x in held) / len(held), 1), "read_mb_s": round(sum(x[8] for x in held) / len(held), 2), "write_mb_s": round(sum(x[9] for x in held) / len(held), 2),
         "net_mbit": round(sum(x[10] for x in held) / len(held), 1), "net_peak": round(max(x[10] for x in held), 1), "ram": round(max(x[5] for x in now)),
         "p95": round(pct(answers, 95), 2) if answers else None, "answers": len(answers), "failed": fails[0], "oom": oom() - kills, "low_memory": low.is_set(), "errors": errors,
         "per": {k: {"n": len(v), "mb": round(sum(m for m, _ in v) / len(v)), "mb_max": round(max(m for m, _ in v)), "cpu": round(sum(c for _, c in v) / len(v), 1)} for k, v in per.items()}}
    bad = []
    if r["low_memory"]:
        bad.append("stopped: server almost out of memory")
    if r["started"] < n:
        bad.append("%d did not start" % (n - r["started"]))
    if r["alive"] < r["started"]:
        bad.append("%d died" % (r["started"] - r["alive"]))
    if r["docker_slowest"] >= 10:
        bad.append("Docker took %s s for one call, CTFd gives up after 10" % r["docker_slowest"])
    if r["oom"]:
        bad.append("%d killed for memory" % r["oom"])
    if r["ram"] >= a.full:
        bad.append("RAM %d %%" % r["ram"])
    if r["p95"] is None or r["p95"] >= 2:
        bad.append("answers p95 %s s" % r["p95"])
    if r["failed"] > 0.01 * max(1, r["answers"] + r["failed"]) and r["started"] == n:
        bad.append("%d failed answers" % r["failed"])
    if r["cpu"] >= 90 and sc != "worst":
        bad.append("CPU %d %%" % r["cpu"])
    if r["iowait"] >= 25:
        bad.append("disk too slow: CPU waits %s %% of the time" % r["iowait"])
    if r["net_mbit"] >= 0.8 * a.link:
        bad.append("network %s of %g Mbit/s" % (r["net_mbit"], a.link))
    watchit = [] if bad else ["RAM %d %%" % r["ram"]] * (r["ram"] >= a.full - 10) + ["CPU %d %%" % r["cpu"]] * (r["cpu"] >= 70 and sc != "worst") + ["slow start"] * (r["start_p95"] >= 10) + ["disk wait %s %%" % r["iowait"]] * (r["iowait"] >= 10) + ["network %s Mbit/s" % r["net_mbit"]] * (r["net_mbit"] >= 0.5 * a.link)
    r["verdict"], r["why"] = ("CRITICAL" if bad else "WATCH" if watchit else "FINE"), "; ".join(bad or watchit) or "all within limits"
    return r


def build():
    with tempfile.TemporaryDirectory() as d:
        for name, text in (("Dockerfile", DOCKERFILE), ("app.py", APP)):
            with open(os.path.join(d, name), "w") as f:
                f.write(text)
        print("Building the stand-in challenge...", flush=True)
        if subprocess.run(["docker", "build", "-q", "-t", STAND_IN, d], stdout=subprocess.DEVNULL).returncode:
            die("could not build it")


SIZES = [(10, 25), (20, 25), (50, 15), (100, 8), (256, 4)]      # MB, how many are added each time


def plan(a):
    """How many instances of each size fit? Then a mix of all sizes, up to the number one server must carry."""
    if os.geteuid():
        die("run with sudo")
    if mine():
        die("leftovers from an old run. First: sudo python3 chaltest.py clean")
    build()
    total = int(open("/proc/meminfo").readline().split()[1]) // 1024
    others = [c["Names"][0].strip("/") for c in api("GET", "/containers/json")[1]]
    print("Server  : %d CPU, %.1f GB RAM, %d %% used now" % (os.cpu_count(), total / 1024, mem()[0]))
    print("Also on : %s" % (", ".join(others) + "   <- stop CTFd first for a clean result" if others else "nothing else"))
    print("Goal    : %d instances on one server. Every instance has a limit of 256 MB and 0.5 CPU." % a.goal)
    print("Test    : one size after another until RAM reaches %d %% or %d run, then the mix, then traffic. About 60 min." % (a.full, a.cap), flush=True)
    if not a.yes and input("Type RUN to start: ").strip() != "RUN":
        die("cancelled")

    def killed(*_):
        raise KeyboardInterrupt
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, killed)
    # a 256 MB challenge is one that sits just under its limit: 246 MB really used
    image = lambda mb: ("%d MB" % mb, STAND_IN, min(mb, 246), 256)      # noqa: E731
    mix = sorted({n for n in (10, 25, 50, 75, a.goal) if n <= a.goal})
    groups = [("%d MB" % mb, [image(mb)], list(range(add, a.cap, add)) + [a.cap], a.short) for mb, add in SIZES]
    groups.append(("mix", [image(mb) for mb, _ in SIZES], mix, a.hold))
    results, rows, table, traffic = [], [], [], []
    try:
        for name, images, steps, hold in groups:
            clean()
            time.sleep(4)
            print("\n== %s%s ==" % (name, " of 10, 20, 50, 100 and 256 MB, %d s per step" % hold if name == "mix" else " each"), flush=True)
            base, inst, good, last = total - mem()[1], [], 0, None
            opt = argparse.Namespace(**{**vars(a), "hold": hold})
            for n in steps:
                r = step("web", n, opt, images, rows, inst)
                r["group"] = name
                results.append(r)
                print("  %3d instances: %-8s RAM %2d %%, CPU %2d %%, disk wait %s %% (%s MB/s written), network %s Mbit/s, answers p95 %s s | %s" % (
                    n, r["verdict"], r["ram"], r["cpu"], r["iowait"], r["write_mb_s"], r["net_mbit"], r["p95"], r["why"]), flush=True)
                for e, c in r["errors"].items():
                    print("       %dx %s" % (c, e))
                if r["alive"] == n:
                    last = r
                if r["verdict"] == "CRITICAL":
                    break
                good = n
            if last:
                each = max(1.0, (last["ram_mb"] - base) / last["instances"])
                table.append({"name": name, "good": good, "to_the_end": good == steps[-1], "each_mb": round(each, 1), "base_mb": base,
                              "fits": {str(g): int(max(0, (a.full / 100 * g * 1024 * 0.963 - base) / each)) for g in (8, 12, 16, 24)}})
        # traffic: the full number of small instances, players get busier until the port would be full
        clean()
        time.sleep(4)
        print("\n== traffic: %d instances of 20 MB, 50 KB pages, players get busier, %d s per step ==" % (a.goal, 2 * a.short), flush=True)
        inst = []
        for share in (0.1, 0.25, 0.5, 0.75, 1.0):
            opt = argparse.Namespace(**{**vars(a), "hold": 2 * a.short, "busy": share * a.link / 0.4 / a.goal})
            r = step("web", a.goal, opt, [image(20)], rows, inst)
            r["group"], r["target_mbit"] = "traffic", round(share * a.link)
            results.append(r)
            traffic.append(r)
            print("  aiming for %3d Mbit/s: got %s (peak %s), CPU %2d %%, answers p95 %s s, %d failed of %d" % (
                share * a.link, r["net_mbit"], r["net_peak"], r["cpu"], r["p95"], r["failed"], r["answers"] + r["failed"]), flush=True)
            for e, c in r["errors"].items():
                print("       %dx %s" % (c, e))
            if r["low_memory"] or r["alive"] < a.goal:
                print("  not all instances are running, stopping the traffic test")
                break
    except KeyboardInterrupt:
        print("\nStopped early.")
    finally:
        clean()
        with open(a.out + ".json", "w") as f:
            json.dump({"spec": {"cpus": os.cpu_count(), "ram_mb": total, "others": others, "goal": a.goal, "full": a.full}, "ended": time.time(), "table": table, "results": results}, f, indent=1)
        with open(a.out + ".csv", "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["t", "scenario", "instances", "phase", "cpu", "ram_pct", "free_mb", "iowait", "disk_read_mb_s", "disk_write_mb_s", "net_out_mbit", "net_in_mbit"])
            w.writerows(rows)
    print("\n================ RESULT ================")
    print("%-8s %-14s %-12s | calculated for a server with" % ("", "tested here", "RAM each"))
    print("%-8s %-14s %-12s | %5s %6s %6s %6s" % ("size", "fits", "in reality", "8 GB", "12 GB", "16 GB", "24 GB"))
    for t in table:
        print("%-8s %-14s %-12s | %5d %6d %6d %6d" % (t["name"], "%d%s" % (t["good"], " or more" if t["to_the_end"] else ""), "%.0f MB" % t["each_mb"], *t["fits"].values()))
    print("\nYou need %d per server. Sizes that reach it: " % a.goal + "; ".join(
        "%s GB: %s" % (g, ", ".join(t["name"] for t in table if t["fits"][g] >= a.goal) or "none") for g in ("8", "12", "16", "24")))
    ok = [t for t in traffic if t["p95"] is not None and t["p95"] < 2 and t["cpu"] < 90 and t["failed"] <= 0.01 * (t["answers"] + t["failed"]) and t["alive"] == a.goal]
    if ok:
        print("Traffic: the server handled %s Mbit/s of page traffic with %d instances (port: %g Mbit/s). The fake players use CPU here too." % (max(t["net_mbit"] for t in ok), a.goal, a.link))
    print("All test instances removed. Saved %s.json and %s.csv" % (a.out, a.out))


def run(a):
    if os.geteuid():
        die("run with sudo")
    if mine():
        die("leftovers from an old run. First: sudo python3 chaltest.py clean")
    steps = [int(x) for x in a.steps.split(",")]
    if steps != sorted(set(steps)):
        die("--steps must go up, e.g. 10,25,50")
    if a.images:
        images, scen = [(i.split("/")[-1].split(":")[0], i, 0, a.mem) for i in a.images.split(",")], ["real"]
        for _, i, _, _ in images:
            if api("GET", "/images/%s/json" % i)[0] != 200:
                die("image %s is not on this server. Build it first, see: docker images" % i)
    else:
        images, scen = [("stand-in", STAND_IN, 0, a.mem)], a.scenarios.split(",")
        if a.mix:
            h, m = MIXES[a.mix]           # mixed order, so every step has both kinds
            kinds = "HNNHNHNHNNHNHNHNHN"
            images = [("%s-%d" % ("heavy" if k == "H" else "normal", kinds[:i + 1].count(k)), STAND_IN, h if k == "H" else m, 500 if k == "H" else 256)
                      for i, k in enumerate(kinds)]
        elif a.challenges:
            try:
                images = [(k.strip(), STAND_IN, int(v.split("/")[0]), int(v.split("/")[1]) if "/" in v else a.mem) for k, v in (x.split("=") for x in a.challenges.split(","))]
            except ValueError:
                die("--challenges looks like web-login=60,pwn-bof=15 (name=MB)")
            for k, _, m, lim in images:
                if not 10 <= m <= lim - 10:
                    die("%s: MB must be between 10 and its limit minus 10 (%d)" % (k, lim - 10))
        if [s for s in scen if s not in SCENARIOS]:
            die("scenarios are: " + ", ".join(SCENARIOS))
        build()
    others = [c["Names"][0].strip("/") for c in api("GET", "/containers/json")[1]]
    used, free = mem()
    spec = {"cpus": os.cpu_count(), "ram_mb": int(open("/proc/meminfo").readline().split()[1]) // 1024, "others": others, "images": images, "limits": [a.mem, a.cpus], "hold": a.hold, "idle_ram": round(used)}
    print("Server  : %d CPU, %.1f GB RAM, %d %% used now" % (spec["cpus"], spec["ram_mb"] / 1024, used))
    print("Also on : %s" % (", ".join(others) or "nothing else") + ("   <- stop CTFd first for a clean result" if others else ""))
    print("Test    : %s, with %s instances, %d s each" % (", ".join(scen), a.steps, a.hold), flush=True)
    if not a.yes and input("Type RUN to start: ").strip() != "RUN":
        die("cancelled")
    results, rows = [], []

    def killed(*_):
        raise KeyboardInterrupt
    for sig in (signal.SIGTERM, signal.SIGHUP):      # killed or SSH dropped: still clean up and save
        signal.signal(sig, killed)
    minutes = len(scen) * (len(steps) * a.hold + steps[-1] * a.every + 30) / 60
    print("Takes   : about %d min. Instances are added one by one and keep running until the end." % (minutes + 1), flush=True)
    try:
        for sc in scen:
            print("\n== %s%s ==" % (sc, ": " + SCENARIOS[sc][4] if sc in SCENARIOS else ": " + ", ".join(i[0] for i in images)), flush=True)
            base, last = mem()[0], None
            inst = []
            for n in steps:
                r = step(sc, n, a, images, rows, inst)
                results.append(r)
                print("  %3d instances: %-8s running %d (start p95 %s s), CPU %d %%, RAM %d %%, disk wait %s %% (%s MB/s written), network %s Mbit/s, answers p95 %s s | %s" % (
                    n, r["verdict"], r["alive"], r["start_p95"], r["cpu"], r["ram"], r["iowait"], r["write_mb_s"], r["net_mbit"], r["p95"], r["why"]), flush=True)
                for e, c in r["errors"].items():
                    print("       %dx %s" % (c, e))
                if r["low_memory"] or r["alive"] < n * 0.75:
                    print("  limit reached, skipping bigger steps")
                    break
            clean()
            time.sleep(5)
    except KeyboardInterrupt:
        print("\nStopped early.")
    finally:
        clean()
        if results:                       # per challenge, from the biggest step that ran
            print("\nPer challenge%s:\n  %-26s %9s %9s %9s" % (" (stand-ins, not your real ones)" if not a.images else "", "name", "MB each", "limit", "CPU %"))
            lim = {i[0]: i[3] for i in images}
            for k, v in sorted(results[-1]["per"].items(), key=lambda x: -x[1]["mb"]):
                print("  %-26s %9d %9d %9.1f" % (k[:26], v["mb"], lim[k], v["cpu"]))
        with open(a.out + ".json", "w") as f:
            json.dump({"spec": spec, "started": time.time(), "results": results}, f, indent=1)
        with open(a.out + ".csv", "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["t", "scenario", "instances", "phase", "cpu", "ram_pct", "free_mb", "iowait", "disk_read_mb_s", "disk_write_mb_s", "net_out_mbit", "net_in_mbit"])
            w.writerows(rows)
    print("\nAll test instances removed. Saved %s.json and %s.csv" % (a.out, a.out))


def main():
    ap = argparse.ArgumentParser(description="How many challenge instances fit on this server?")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("run")
    p.add_argument("--steps", default="10,25,50,75,100,125", help="instances at the same time (default 10,25,50,75,100,125)")
    p.add_argument("--hold", type=int, default=300, help="seconds to play per step (default 300 = 5 minutes)")
    p.add_argument("--scenarios", default="web", help="stand-ins to test, one after another: " + ", ".join(SCENARIOS) + " (default web)")
    p.add_argument("--every", type=float, default=1, help="seconds between two new instances (default 1, 0 = all at the same moment)")
    p.add_argument("--images", help="your real challenge images, comma separated; shared out over the instances")
    p.add_argument("--mix", choices=sorted(MIXES), help="AUCC27 plan: 8 heavy (500 MB limit) + 10 normal (256 MB limit) stand-ins")
    p.add_argument("--challenges", help="challenges that are not built yet, as name=MB or name=MB/LIMIT, comma separated: uses stand-ins of that size")
    p.add_argument("--rps", type=float, default=0.6, help="requests per second to each real instance (default 0.6)")
    p.add_argument("--mem", type=int, default=256, help="MB per instance, as in Docker Config")
    p.add_argument("--cpus", type=float, default=0.5, help="CPUs per instance, as in Docker Config")
    p.add_argument("--full", type=int, default=85, help="RAM %% that counts as full (default 85)")
    p.add_argument("--link", type=float, default=200, help="port speed in Mbit/s (default 200)")
    p.add_argument("--reserve", type=int, default=600, help="stop a step when less than this many MB are free")
    p.add_argument("--out", default="chaltest")
    p.add_argument("--yes", action="store_true")
    p = sub.add_parser("plan", help="how many instances of each size fit, and a mix")
    p.add_argument("--goal", type=int, default=100, help="instances one server must carry (default 100)")
    p.add_argument("--cap", type=int, default=150, help="stop a size here even if more would fit (default 150)")
    p.add_argument("--short", type=int, default=30, help="seconds to play per step for the single sizes (default 30)")
    p.add_argument("--hold", type=int, default=300, help="seconds to play per step for the mix (default 300)")
    p.add_argument("--every", type=float, default=1)
    p.add_argument("--full", type=int, default=85, help="RAM %% that counts as full (default 85)")
    p.add_argument("--link", type=float, default=200, help="port speed in Mbit/s (default 200)")
    p.add_argument("--reserve", type=int, default=600)
    p.add_argument("--cpus", type=float, default=0.5)
    p.add_argument("--rps", type=float, default=0.6)
    p.add_argument("--out", default="capacity")
    p.add_argument("--yes", action="store_true")
    sub.add_parser("clean")
    a = ap.parse_args()
    if a.cmd == "clean":
        print("Removed %d test instances." % clean())
    elif a.cmd == "plan":
        plan(a)
    else:
        run(a)


if __name__ == "__main__":
    main()
