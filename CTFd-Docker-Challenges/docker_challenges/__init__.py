"""
CTFd Docker Challenges - multi-host fork.

Based on offsecginger/CTFd-Docker-Challenges (CTFd 3.7.x version).

Changes vs upstream:
  - Multiple Docker hosts. Each docker challenge is pinned to one host.
  - Each host has a separate API address (private) and public address (shown to players).
  - Per-host port range for player instances (default 30000-31000).
  - Per-host container limits (memory, CPU, pids).
  - Every player has their own instances, up to a limit set on the Docker Config page (default 3),
    in Users and Teams mode.
  - Timeouts on Docker API calls, so one dead host can't hang CTFd.
  - Container names include the full image name (no clashes between images with the same tag).
"""
import hashlib
import json
import os
import random
import re
import tempfile
import threading
import time
import traceback
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

import requests
from flask import Blueprint, abort, redirect, render_template, request, url_for
from flask_restx import Namespace, Resource
from markupsafe import escape
from sqlalchemy.exc import OperationalError, ProgrammingError

from CTFd.api import CTFd_API_v1
from CTFd.cache import cache
from CTFd.forms import BaseForm
from CTFd.models import (
    ChallengeFiles,
    Challenges,
    Fails,
    Flags,
    Hints,
    Solves,
    Tags,
    Teams,
    Users,
    db,
)
from CTFd.plugins import register_plugin_assets_directory
from CTFd.plugins.challenges import CHALLENGE_CLASSES, BaseChallenge
from CTFd.plugins.flags import get_flag_class
from CTFd.utils import get_config, set_config
from CTFd.utils.config import is_teams_mode
from CTFd.utils.dates import unix_time
from CTFd.utils.decorators import admins_only, authed_only
from CTFd.utils.uploads import delete_file
from CTFd.utils.user import get_current_team, get_current_user, get_ip, is_admin

API_TIMEOUT = 10          # seconds for any Docker API call
# Defaults for new hosts; each host can override them on the Docker Config page.
DEFAULT_LIFETIME_MIN = 120  # instance removed after this long (0 = no limit)
DEFAULT_REVERT_MIN = 5      # Revert unlocks after this long
DEFAULT_COOLDOWN_SEC = 30   # wait after pressing Stop before starting that challenge again
LEGACY_LIFETIME_SEC = 7200  # for instances created before lifetimes were stored
PORT_HOLD = 120           # a picked port stays reserved this long, so parallel starts can't pick it too
START_TIMEOUT = 30        # starting a container can take a while on a busy host
START_ATTEMPTS = 3        # retries with fresh ports if Docker says a port is taken
SWEEP_EVERY = 60          # global stale-container sweep runs at most once per this many seconds
SWEEP_BATCH = 50          # max containers removed per sweep (keeps one request from taking long)
RETRY_FIRST = 60          # a removal that failed is tried again after 1, 2, 4, 8, then every 10 minutes
RETRY_MAX = 600
SWEEP_TIMEOUT = 3         # Docker API timeout used by the sweep
NUKE_TIMEOUT = 8          # per container when an admin removes everything (done in parallel)
NUKE_PARALLEL = 16
DEFAULT_MAX_INSTANCES = 3 # instances one player may run at the same time
MAX_INSTANCES_KEY = "docker_max_instances"   # CTFd config key, set on the Docker Config page
START_MAX = 300           # a player's request can't take longer than this, even with a very slow Docker host
LOCK_TTL = 30             # a player's lock ends this long after CTFd stopped renewing it (crashed worker)
LOCK_RENEW = 10           # it is renewed this often while the request runs
MIN_PENDING = 2           # removals a player may have waiting per host before Start is refused (or the limit, if higher)
STARTING, REMOVING = 2, 1  # values of DockerChallengeTracker.removing; 0 = running
ALIVE_TIMEOUT = 3         # Docker API timeout when checking a player's container is still running


# --------------------------------------------------------------------------- #
# Models
# --------------------------------------------------------------------------- #
class DockerConfig(db.Model):
    """One row per Docker host."""

    __tablename__ = "docker_hosts"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(64), unique=True)
    hostname = db.Column(db.String(128))       # API address, e.g. <chal-server-ip>:2376
    public_host = db.Column(db.String(128))    # what players connect to, e.g. chal1.example.com
    tls_enabled = db.Column(db.Boolean, default=False)
    ca_cert = db.Column(db.Text)
    client_cert = db.Column(db.Text)
    client_key = db.Column(db.Text)
    repositories = db.Column(db.Text)          # comma-separated repo names allowed for challenges
    port_min = db.Column(db.Integer, default=30000)
    port_max = db.Column(db.Integer, default=31000)
    mem_limit_mb = db.Column(db.Integer, default=256)
    cpu_limit = db.Column(db.Float, default=0.5)
    pids_limit = db.Column(db.Integer, default=256)
    lifetime_min = db.Column(db.Integer, default=DEFAULT_LIFETIME_MIN)
    revert_min = db.Column(db.Integer, default=DEFAULT_REVERT_MIN)
    cooldown_sec = db.Column(db.Integer, default=DEFAULT_COOLDOWN_SEC)

    @property
    def lifetime_seconds(self):
        """None = no limit."""
        m = DEFAULT_LIFETIME_MIN if self.lifetime_min is None else int(self.lifetime_min)
        return None if m <= 0 else m * 60

    @property
    def revert_seconds(self):
        m = DEFAULT_REVERT_MIN if self.revert_min is None else int(self.revert_min)
        return max(0, m) * 60

    @property
    def cooldown_seconds(self):
        c = DEFAULT_COOLDOWN_SEC if self.cooldown_sec is None else int(self.cooldown_sec)
        return max(0, c)

    @property
    def display_host(self):
        if self.public_host:
            return self.public_host
        return str(self.hostname or "").split(":")[0]


class DockerChallengeTracker(db.Model):
    """Active player containers."""

    __tablename__ = "docker_host_tracker"
    id = db.Column(db.Integer, primary_key=True)
    team_id = db.Column(db.String(64), index=True)
    user_id = db.Column(db.String(64), index=True)
    docker_image = db.Column(db.String(128), index=True)
    timestamp = db.Column(db.Integer, index=True)
    revert_time = db.Column(db.Integer, index=True)
    expires = db.Column(db.Integer, index=True)  # unix time; NULL = no limit
    instance_id = db.Column(db.String(128), index=True)
    ports = db.Column(db.String(128))
    host = db.Column(db.String(128))           # public host shown to the player
    host_id = db.Column(db.Integer, index=True)
    challenge_id = db.Column(db.Integer, index=True)
    challenge = db.Column(db.String(256))
    # REMOVING = the player is done with it, but Docker did not confirm the removal yet. Retried by the sweep.
    # STARTING = written before Docker is asked to create it, so it is known even if the answer never comes.
    # Both are hidden from players and don't count for the limit, but too many of them block Start (see too_many_pending).
    removing = db.Column(db.Integer, default=0)
    tries = db.Column(db.Integer, default=0)          # removals that failed
    retry_at = db.Column(db.Integer)                  # don't try again before this time


class DockerChallenge(Challenges):
    __tablename__ = "docker_host_challenge"
    __mapper_args__ = {"polymorphic_identity": "docker"}
    id = db.Column(None, db.ForeignKey("challenges.id", ondelete="CASCADE"), primary_key=True)
    docker_image = db.Column(db.String(128), index=True)
    docker_host_id = db.Column(db.Integer, index=True)


class DockerConfigForm(BaseForm):
    """Only used for the CSRF nonce."""


# --------------------------------------------------------------------------- #
# Docker API helpers
# --------------------------------------------------------------------------- #
class DockerError(Exception):
    pass


def get_host(host_id):
    try:
        host_id = int(host_id)
    except (TypeError, ValueError):
        return None
    return DockerConfig.query.filter_by(id=host_id).first()


def _write_tmp(content):
    f = tempfile.NamedTemporaryFile(delete=False)
    f.write(content.encode() if isinstance(content, str) else content)
    f.close()
    return f.name


def _to_text(value):
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def do_request(docker, path, method="GET", data=None, headers=None, timeout=API_TIMEOUT):
    """Call the Docker API on one host. Returns a requests.Response or raises DockerError."""
    if docker is None or not docker.hostname:
        raise DockerError("Docker host not configured")
    prefix = "https" if docker.tls_enabled else "http"
    url = "%s://%s%s" % (prefix, docker.hostname, path)
    kwargs = {"headers": headers, "timeout": timeout}
    if data is not None:
        kwargs["data"] = data
    tmp_files = []
    try:
        if docker.tls_enabled:
            ca = _write_tmp(docker.ca_cert or "")
            crt = _write_tmp(docker.client_cert or "")
            key = _write_tmp(docker.client_key or "")
            tmp_files = [ca, crt, key]
            kwargs["cert"] = (crt, key)
            kwargs["verify"] = ca
        return requests.request(method, url, **kwargs)
    except requests.RequestException as e:
        raise DockerError("Cannot reach Docker host '%s': %s" % (docker.name, e))
    finally:
        for p in tmp_files:
            Path(p).unlink(missing_ok=True)


def get_json(docker, path, timeout=API_TIMEOUT):
    """GET a Docker API path and return parsed JSON.

    Read-only, so one retry on a server error or garbled answer (Docker can
    hiccup under heavy load). Anything still wrong becomes a DockerError, which
    callers turn into a clean message for the player instead of a crash.
    """
    last = None
    for _ in range(2):
        r = do_request(docker, path, timeout=timeout)
        if r.status_code == 200:
            try:
                return r.json()
            except ValueError:
                last = "unreadable answer"
        else:
            last = "HTTP %s: %s" % (r.status_code, r.text[:120])
            if r.status_code < 500:
                break
    raise DockerError("Docker on %s returned an error for %s (%s)" % (docker.name, path.split("?")[0], last))


def get_repositories(docker, tags=False, repos=None):
    images = get_json(docker, "/images/json?all=1")
    allowed = None
    if repos:
        allowed = set(x for x in repos.split(",") if x) if isinstance(repos, str) else set(repos)
    result = set()
    for img in images:
        for tag in img.get("RepoTags") or []:
            repo = tag.rsplit(":", 1)[0]
            if repo == "<none>":
                continue
            if allowed is not None and repo not in allowed:
                continue
            result.add(tag if tags else repo)
    return sorted(result)


def get_unavailable_ports(docker):
    used = set()
    for c in get_json(docker, "/containers/json?all=1"):
        for p in c.get("Ports") or []:
            if p.get("PublicPort"):
                used.add(int(p["PublicPort"]))
    return used


def get_required_ports(docker, image):
    r = do_request(docker, "/images/%s/json" % requests.utils.quote(image, safe=""))
    if r.status_code != 200:
        raise DockerError("Image %s not found on host %s" % (image, docker.name))
    try:
        info = r.json()
    except ValueError:
        raise DockerError("Unreadable image info for %s on %s" % (image, docker.name))
    exposed = (info.get("Config") or {}).get("ExposedPorts") or {}
    return list(exposed.keys())


PORT_CLASH_HINTS = ("port is already allocated", "address already in use", "external connectivity", "networking")


def reserve_ports(docker, count, exclude):
    """Pick `count` free ports and reserve them in the shared cache.

    take_lock is atomic (one step in Redis), so two starts running at the same time
    on any worker can never be handed the same port.
    """
    used = get_unavailable_ports(docker) | exclude
    pmin, pmax = int(docker.port_min or 30000), int(docker.port_max or 31000)
    free = [p for p in range(pmin, pmax + 1) if p not in used]
    random.shuffle(free)
    chosen = []
    for p in free:
        if take_lock("docker_port_%s_%s" % (docker.id, p), 1, PORT_HOLD):
            chosen.append(p)
            if len(chosen) == count:
                return chosen
    raise DockerError("No free ports left on host %s" % docker.name)


def create_container(docker, image, owner, fields):
    """Create and start a container, and keep its tracker row in step. Returns the row id or raises DockerError.

    owner: player + challenge, only used for the name.
    fields: columns of the tracker row.
    The row exists before Docker is asked for anything. If an answer never comes, the container may
    or may not run: the row then stays as "removing" and the sweep cleans up.
    """
    needed = get_required_ports(docker, image)

    host_config_base = {"SecurityOpt": ["no-new-privileges"]}
    if docker.mem_limit_mb:
        host_config_base["Memory"] = int(docker.mem_limit_mb) * 1024 * 1024
    if docker.cpu_limit:
        host_config_base["NanoCpus"] = int(float(docker.cpu_limit) * 1e9)
    if docker.pids_limit:
        host_config_base["PidsLimit"] = int(docker.pids_limit)

    tag = hashlib.md5(owner.encode("utf-8")).hexdigest()[:10]
    safe_image = re.sub(r"[^a-zA-Z0-9_.-]", "_", image)[:60]
    headers = {"Content-Type": "application/json"}

    tried = set()
    last_error = None
    for attempt in range(START_ATTEMPTS):
        chosen = reserve_ports(docker, len(needed), tried)
        tried.update(chosen)
        exposed, bindings = {}, {}
        for container_port, host_port in zip(needed, chosen):
            exposed[container_port] = {}
            bindings[container_port] = [{"HostPort": str(host_port)}]
        host_config = dict(host_config_base, PortBindings=bindings)
        payload = json.dumps({"Image": image, "ExposedPorts": exposed, "HostConfig": host_config})

        # Never the same name twice: cleaning up an old one can't hit a new one
        name = "%s_%s_%s" % (safe_image, tag, uuid.uuid4().hex[:8])
        fields = dict(fields, instance_id=name, ports=",".join(str(p) for p in chosen))
        row = DockerChallengeTracker(removing=STARTING, **fields)
        db.session.add(row)
        db.session.commit()
        row_id = row.id
        try:
            r = do_request(docker, "/containers/create?name=%s" % name, method="POST", data=payload, headers=headers)
            if r.status_code not in (200, 201):
                forget(row_id)                      # Docker said no: there is no container
                raise DockerError("Create failed on %s: %s" % (docker.name, r.text[:200]))
            st = do_request(docker, "/containers/%s/start" % name, method="POST", headers=headers, timeout=START_TIMEOUT)
            try:
                cid = r.json()["Id"]
            except (ValueError, KeyError, TypeError):
                cid = name                          # the name works just as well
        except DockerError:
            remove_later(row_id, fields)
            raise
        if st.status_code in (204, 304):
            T = DockerChallengeTracker
            live = T.query.filter_by(id=row_id, removing=STARTING).update(
                {"removing": 0, "instance_id": cid}, synchronize_session=False)
            db.session.commit()
            if live:
                return row_id
            # Meanwhile an admin removed everything, or a teammate solved it
            if delete_container(docker, name):
                forget(row_id)
            else:
                remove_later(row_id, fields)
            raise DockerError("it was removed while it was starting")
        if delete_container(docker, name):
            forget(row_id)
        else:
            remove_later(row_id, fields)
        last_error = st.text[:200]
        if not any(h in st.text.lower() for h in PORT_CLASH_HINTS):
            break  # not a port problem, retrying won't help
    raise DockerError("Start failed on %s: %s" % (docker.name, last_error))


def forget(row_id):
    DockerChallengeTracker.query.filter_by(id=row_id).delete(synchronize_session=False)
    db.session.commit()


def remove_later(row_id, fields):
    """Leave a container that may exist to the sweep, also if its row was deleted in the meantime."""
    todo = {"removing": REMOVING, "tries": 1, "retry_at": unix_time(datetime.utcnow()) + RETRY_FIRST}
    if not DockerChallengeTracker.query.filter_by(id=row_id).update(todo, synchronize_session=False):
        db.session.add(DockerChallengeTracker(**dict(fields, **todo)))
    db.session.commit()


def delete_container(docker, instance_id, timeout=API_TIMEOUT):
    """Force-remove a container and its anonymous volumes. True only when Docker confirms that it is gone."""
    try:
        r = do_request(
            docker,
            "/containers/%s?force=true&v=true" % instance_id,
            method="DELETE",
            headers={"Content-Type": "application/json"},
            timeout=timeout,
        )
    except DockerError:
        traceback.print_exc()
        return False
    return r.status_code in (200, 204, 404)      # 404 = already gone


def remove_tracked(entry, timeout=API_TIMEOUT):
    """Remove one tracked container. See remove_many."""
    return remove_many([entry], timeout)[1] == 0


def remove_many(entries, timeout):
    """Remove tracked containers in parallel, so one slow or dead host can't hold up the rest.

    A row is only deleted when Docker confirms that the container is gone. Otherwise it is marked
    "removing": the player no longer sees it and it doesn't count for the limit, and the sweep
    tries again until it works. So no container is forgotten on a host.
    Returns (removed, failed).
    """
    if not entries:
        return 0, 0
    now = unix_time(datetime.utcnow())
    hosts = {}
    jobs = []
    for t in entries:
        if t.host_id not in hosts:
            hosts[t.host_id] = get_host(t.host_id)
        # Still starting: "not found" would prove nothing. Only mark it, the request that starts it cleans up.
        busy = t.removing == STARTING and (t.timestamp or 0) > now - START_MAX
        jobs.append((t.id, t.tries or 0, busy, hosts[t.host_id], t.instance_id))

    def kill(job):
        _, _, busy, host, instance_id = job
        # host None = deleted from Docker Config: nobody can confirm anything
        return not busy and host is not None and delete_container(host, instance_id, timeout=timeout)

    with ThreadPoolExecutor(max_workers=min(NUKE_PARALLEL, len(jobs))) as ex:
        results = list(ex.map(kill, jobs))
    T = DockerChallengeTracker
    gone = [job[0] for job, ok in zip(jobs, results) if ok]
    if gone:
        T.query.filter(T.id.in_(gone)).delete(synchronize_session=False)
    waits = {}                                  # failed before: wait longer each time
    for job, ok in zip(jobs, results):
        if not ok:
            waits.setdefault(job[1], []).append(job[0])
    for tries, ids in waits.items():
        T.query.filter(T.id.in_(ids)).update(
            {"removing": REMOVING, "tries": tries + 1, "retry_at": now + min(RETRY_MAX, RETRY_FIRST * 2 ** min(tries, 10))},
            synchronize_session=False,
        )
    db.session.commit()
    return len(gone), len(jobs) - len(gone)


def nuke_all():
    """Admin "Nuke All": remove every tracked container, even if a host is overloaded. Returns (removed, failed)."""
    return remove_many(DockerChallengeTracker.query.all(), NUKE_TIMEOUT)


def host_answers(host):
    try:
        return do_request(host, "/_ping", timeout=SWEEP_TIMEOUT).status_code == 200
    except DockerError:
        return False


def sweep_stale(force=False):
    """Remove EVERY player's containers whose lifetime is over, and retry removals that failed before.

    Runs as a side effect of normal traffic (players opening docker challenges,
    starting containers, admins opening Docker Status), at most once per
    SWEEP_EVERY seconds across all workers. Hosts that don't answer are left for the next sweep.
    Containers that were never tried go first, then the ones that waited longest, so a few that
    can't be removed never block the rest. force: don't wait for retry_at.
    """
    if not force and not take_lock("docker_sweep_lock", 1, SWEEP_EVERY):
        return 0
    now = unix_time(datetime.utcnow())
    T = DockerChallengeTracker
    over = db.and_(T.expires.isnot(None), T.expires <= now, db.or_(T.removing.is_(None), T.removing == 0))
    again = T.removing == REMOVING
    if not force:
        again = db.and_(again, db.or_(T.retry_at.is_(None), T.retry_at <= now))
    crashed = db.and_(T.removing == STARTING, T.timestamp <= now - START_MAX)     # CTFd stopped during the start
    due = db.or_(over, again, crashed)
    host_ids = [h for (h,) in db.session.query(T.host_id).filter(due).distinct()]
    if not host_ids:
        return 0
    up = [i for i in host_ids if get_host(i) is not None and host_answers(get_host(i))]
    down = [i for i in host_ids if i not in up]
    if down:                                    # expired there: gone for the player, removed once the host is back
        T.query.filter(over, T.host_id.in_(down)).update({"removing": REMOVING}, synchronize_session=False)
        db.session.commit()
    if not up:
        return 0
    order = (db.func.coalesce(T.retry_at, 0), T.expires)
    stale = T.query.filter(due, T.host_id.in_(up)).order_by(*order).limit(SWEEP_BATCH).all()
    return remove_many(stale, SWEEP_TIMEOUT)[0]


def container_alive(docker, instance_id):
    """True = running, False = gone/stopped (OOM-killed, crashed, removed by hand),
    None = can't tell (host unreachable)."""
    try:
        r = do_request(docker, "/containers/%s/json" % instance_id, timeout=ALIVE_TIMEOUT)
    except DockerError:
        return None
    if r.status_code == 404:
        return False
    if r.status_code != 200:
        return None
    try:
        state = r.json().get("State") or {}
    except ValueError:
        return None
    return bool(state.get("Running") or state.get("Paused"))


def still_there(query):
    """The rows of a query, one at a time, each looked up again just before its turn.

    Removing one saves to the database, and meanwhile another request may have removed the next one.
    """
    for row_id in [t.id for t in query.all()]:
        t = DockerChallengeTracker.query.filter_by(id=row_id).first()
        if t is not None:
            yield t


def prune_dead(user_id):
    """Forget this player's containers that are no longer running.

    Lets the player press Start again right away (no Stop, no cooldown) when
    their instance died. Containers on unreachable hosts are left alone.
    """
    removed = 0
    unreachable = set()
    for t in still_there(owned_by(user_id)):
        host = get_host(t.host_id)
        if host is None or t.host_id in unreachable:
            continue
        alive = container_alive(host, t.instance_id)
        if alive is None:
            unreachable.add(t.host_id)     # don't wait for the same dead host once per instance
        elif alive is False:
            remove_tracked(t, timeout=ALIVE_TIMEOUT)  # remove the stopped leftover
            removed += 1
    return removed


def _human(seconds):
    if seconds % 3600 == 0 and seconds >= 3600:
        return "%d h" % (seconds // 3600)
    if seconds % 60 == 0:
        return "%d min" % (seconds // 60)
    return "%d s" % seconds


def req_arg(name):
    """Read a parameter from the JSON body (POST) or the form."""
    data = request.get_json(silent=True) or {}
    if name in data:
        return data[name]
    return request.form.get(name)


def owned_by(user_id):
    """Instances started by this player. Teammates each have their own, also of the same challenge."""
    T = DockerChallengeTracker
    return T.query.filter(T.user_id == str(user_id), db.or_(T.removing.is_(None), T.removing == 0))


def is_solved(chal_id, user, team):
    """Solved by this player, or in Teams mode by their team."""
    who = {"team_id": team.id} if team is not None else {"user_id": user.id}
    return Solves.query.filter_by(challenge_id=chal_id, **who).first() is not None


def too_many_pending(user_id, host_id):
    """True if this player has too many containers on this host that may still run but are not confirmed as removed.

    They don't count for the limit, so without this a player could pile up containers on a host that is
    too slow to answer. Per host: a host that is down must not block challenges on the others.
    Only call this while holding the player's lock: a row that is still "starting" is then a leftover of a crash.
    """
    T = DockerChallengeTracker
    waiting = T.query.filter(T.user_id == str(user_id), T.host_id == host_id, T.removing.in_((REMOVING, STARTING))).count()
    return waiting >= max(MIN_PENDING, max_instances())


def _if_ours(backend, key, mine, ttl):
    """If the lock is still ours: delete it (ttl None) or let it live ttl more seconds. False = not ours.

    One step in Redis, so nobody can take it in between. Needs no app context, so a thread can call it.
    """
    client = getattr(backend, "_write_client", None)
    if client is None:                          # no Redis (tests, single process)
        if backend.get(key) != mine:
            return False
        if ttl is None:
            backend.delete(key)
        else:
            backend.set(key, mine, timeout=ttl)
        return True
    prefix = backend.key_prefix() if callable(backend.key_prefix) else backend.key_prefix
    then = "redis.call('del', KEYS[1])" if ttl is None else "redis.call('expire', KEYS[1], ARGV[2])"
    return bool(client.eval(
        "if redis.call('get', KEYS[1]) == ARGV[1] then return %s end return 0" % then,
        1, (prefix or "") + key, backend.serializer.dumps(mine), ttl or 0,
    ))


def take_lock(key, mine, ttl):
    """Take the lock if it is free. One step in Redis: cache.add sets the end of the lock in a second
    step, and if that one fails the lock stays forever."""
    backend = cache.cache
    client = getattr(backend, "_write_client", None)
    if client is None:                          # no Redis (tests, single process)
        return cache.add(key, mine, timeout=ttl)
    prefix = backend.key_prefix() if callable(backend.key_prefix) else backend.key_prefix
    return bool(client.set((prefix or "") + key, backend.serializer.dumps(mine), nx=True, ex=ttl))


def release_lock(key, mine):
    """Delete the lock only if it is still ours."""
    _if_ours(cache.cache, key, mine, None)


@contextmanager
def player_lock(user_id):
    """One start/stop/revert at a time per player. Yields False if another request holds the lock.

    The lock is short and renewed while the request runs. If the worker crashes, nobody renews it and
    the player can go on after LOCK_TTL seconds.
    """
    key, mine = "docker_owner_lock_user_%s" % user_id, uuid.uuid4().hex
    if not take_lock(key, mine, LOCK_TTL):
        yield False
        return
    backend, done, give_up = cache.cache, threading.Event(), time.monotonic() + START_MAX

    def renew():
        while not done.wait(LOCK_RENEW) and time.monotonic() < give_up:
            try:
                if not _if_ours(backend, key, mine, LOCK_TTL):
                    return
            except Exception:                   # Redis hiccup: there is time for another try
                traceback.print_exc()

    renewer = threading.Thread(target=renew, daemon=True)      # a greenlet with gunicorn's gevent workers
    try:
        renewer.start()
        yield True
    finally:
        done.set()
        renewer.join(1)
        release_lock(key, mine)                 # never release a lock that a newer request holds


def max_instances():
    """How many instances one player may run at the same time."""
    try:
        return max(1, int(get_config(MAX_INSTANCES_KEY) or DEFAULT_MAX_INSTANCES))
    except (TypeError, ValueError):
        return DEFAULT_MAX_INSTANCES


# --------------------------------------------------------------------------- #
# Admin pages
# --------------------------------------------------------------------------- #
def define_docker_admin(app):
    bp = Blueprint("admin_docker_config", __name__, template_folder="templates", static_folder="assets")

    @bp.route("/admin/docker_config", methods=["GET", "POST"])
    @admins_only
    def docker_config():
        form = DockerConfigForm()
        errors, stuck = [], 0
        hosts = DockerConfig.query.order_by(DockerConfig.id).all()
        edit_id = request.args.get("id")
        current = get_host(edit_id) if edit_id else None

        if request.method == "POST":
            action = request.form.get("action", "save")
            if action == "limits":
                try:
                    limit = int(request.form.get("max_instances", ""))
                except ValueError:
                    limit = 0
                if 1 <= limit <= 20:
                    set_config(MAX_INSTANCES_KEY, limit)
                    return redirect(url_for("admin_docker_config.docker_config"))
                errors.append("Instances per player must be a number from 1 to 20")
            elif action in ("delete", "delete_anyway") and current:
                in_use = DockerChallenge.query.filter_by(docker_host_id=current.id).count()
                if in_use:
                    errors.append("Host is used by %d challenge(s). Move them first." % in_use)
                else:
                    on_host = DockerChallengeTracker.query.filter_by(host_id=current.id)
                    if action == "delete":
                        stuck = remove_many(on_host.all(), NUKE_TIMEOUT)[1]
                        db.session.rollback()    # look again: a player may have started one meanwhile
                        stuck = stuck or on_host.count()
                    if stuck:
                        errors.append(
                            "Host not deleted: %d container(s) on it could not be removed. Try again when the server answers. "
                            "Only if the server is gone for good, use \"Delete anyway\"." % stuck
                        )
                    else:
                        # Without "anyway" there are no rows left. Should one appear this very moment, it stays
                        # and Docker Status shows it as "deleted host".
                        if action == "delete_anyway":
                            on_host.delete(synchronize_session=False)
                        db.session.delete(current)
                        db.session.commit()
                        return redirect(url_for("admin_docker_config.docker_config"))
            else:
                b = current or DockerConfig()
                b.name = request.form.get("name", "").strip() or "host-%d" % (len(hosts) + 1)
                b.hostname = request.form.get("hostname", "").strip()
                b.public_host = request.form.get("public_host", "").strip()
                b.tls_enabled = request.form.get("tls_enabled") == "True"
                for field in ("ca_cert", "client_cert", "client_key"):
                    f = request.files.get(field)
                    content = f.stream.read() if f else b""
                    if content:
                        setattr(b, field, _to_text(content))
                if not b.tls_enabled:
                    b.ca_cert = b.client_cert = b.client_key = None
                try:
                    b.port_min = int(request.form.get("port_min") or 30000)
                    b.port_max = int(request.form.get("port_max") or 31000)
                    b.mem_limit_mb = int(request.form.get("mem_limit_mb") or 0)
                    b.cpu_limit = float(request.form.get("cpu_limit") or 0)
                    b.pids_limit = int(request.form.get("pids_limit") or 0)
                    # blank / missing -> keep the current value (or the default), never "0 = no limit" by accident
                    for field, default in (("lifetime_min", DEFAULT_LIFETIME_MIN),
                                           ("revert_min", DEFAULT_REVERT_MIN),
                                           ("cooldown_sec", DEFAULT_COOLDOWN_SEC)):
                        raw = (request.form.get(field) or "").strip()
                        if raw == "":
                            cur = getattr(b, field)
                            setattr(b, field, default if cur is None else cur)
                        else:
                            setattr(b, field, int(raw))
                except ValueError:
                    errors.append("Ports, limits and times must be whole numbers")
                if b.port_min > b.port_max:
                    errors.append("Port min must be <= port max")
                if min(b.lifetime_min or 0, b.revert_min or 0, b.cooldown_sec or 0) < 0:
                    errors.append("Times can't be negative")
                if (b.lifetime_min or 0) > 0 and (b.revert_min or 0) >= b.lifetime_min:
                    errors.append("'Revert after' must be shorter than the instance lifetime")
                b.repositories = ",".join(request.form.getlist("repositories")) or None
                if not errors:
                    if not current:
                        db.session.add(b)
                    db.session.commit()
                    return redirect(url_for("admin_docker_config.docker_config", id=b.id))
                db.session.rollback()

        repos, selected = [], []
        if current:
            try:
                repos = get_repositories(current)
            except Exception as e:
                errors.append("Can't list images on %s: %s" % (current.name, e))
            selected = (current.repositories or "").split(",")

        status = {}
        for h in hosts:
            try:
                r = do_request(h, "/_ping")
                status[h.id] = r.status_code == 200
            except DockerError:
                status[h.id] = False

        return render_template(
            "docker_config.html",
            form=form,
            hosts=hosts,
            config=current,
            repos=repos,
            selected=selected,
            status=status,
            errors=errors,
            stuck=stuck,
            max_instances=max_instances(),
        )

    app.register_blueprint(bp)


def define_docker_status(app):
    bp = Blueprint("admin_docker_status", __name__, template_folder="templates", static_folder="assets")

    @bp.route("/admin/docker_status", methods=["GET"])
    @admins_only
    def docker_admin():
        sweep_stale(force=True)
        hosts = {h.id: h.name for h in DockerConfig.query.all()}
        rows = []
        for t in DockerChallengeTracker.query.all():
            user = Users.query.filter_by(id=t.user_id).first() if t.user_id else None
            team = Teams.query.filter_by(id=t.team_id).first() if t.team_id else None
            owner = " / ".join(x.name for x in (team, user) if x)
            rows.append(
                {
                    "id": t.id,
                    "owner": owner or "?",
                    "docker_image": t.docker_image,
                    "challenge": t.challenge + {REMOVING: " (being removed)", STARTING: " (starting)"}.get(t.removing, ""),
                    "instance_id": t.instance_id,
                    "host_name": hosts.get(t.host_id, "deleted host"),
                    "address": "%s:%s" % (t.host, t.ports),
                    "timestamp": t.timestamp,
                    "expires": t.expires,
                }
            )
        return render_template(
            "admin_docker_status.html", dockers=rows, owner_label="Team / player" if is_teams_mode() else "User"
        )

    app.register_blueprint(bp)


# --------------------------------------------------------------------------- #
# Challenge type
# --------------------------------------------------------------------------- #
class DockerChallengeType(BaseChallenge):
    id = "docker"
    name = "docker"
    templates = {
        "create": "/plugins/docker_challenges/assets/create.html",
        "update": "/plugins/docker_challenges/assets/update.html",
        "view": "/plugins/docker_challenges/assets/view.html",
    }
    scripts = {
        "create": "/plugins/docker_challenges/assets/create.js",
        "update": "/plugins/docker_challenges/assets/update.js",
        "view": "/plugins/docker_challenges/assets/view.js",
    }
    route = "/plugins/docker_challenges/assets"
    blueprint = Blueprint("docker_challenges", __name__, template_folder="templates", static_folder="assets")
    challenge_model = DockerChallenge

    @classmethod
    def read(cls, challenge):
        challenge = DockerChallenge.query.filter_by(id=challenge.id).first()
        data = super().read(challenge)
        data["docker_image"] = challenge.docker_image
        data["docker_host_id"] = challenge.docker_host_id
        return data

    @classmethod
    def update(cls, challenge, request):
        data = request.form or request.get_json()
        for attr, value in data.items():
            if attr in ("requirements", "next_id"):
                continue
            setattr(challenge, attr, value)
        db.session.commit()
        return challenge

    @classmethod
    def delete(cls, challenge):
        # All at once: one by one, a row that another request removes meanwhile would stop this halfway
        remove_many(DockerChallengeTracker.query.filter_by(challenge_id=challenge.id).all(), NUKE_TIMEOUT)
        Fails.query.filter_by(challenge_id=challenge.id).delete()
        Solves.query.filter_by(challenge_id=challenge.id).delete()
        Flags.query.filter_by(challenge_id=challenge.id).delete()
        for f in ChallengeFiles.query.filter_by(challenge_id=challenge.id).all():
            delete_file(f.id)
        ChallengeFiles.query.filter_by(challenge_id=challenge.id).delete()
        Tags.query.filter_by(challenge_id=challenge.id).delete()
        Hints.query.filter_by(challenge_id=challenge.id).delete()
        DockerChallenge.query.filter_by(id=challenge.id).delete()
        Challenges.query.filter_by(id=challenge.id).delete()
        db.session.commit()

    @classmethod
    def attempt(cls, challenge, request):
        data = request.form or request.get_json()
        submission = data["submission"].strip()
        for flag in Flags.query.filter_by(challenge_id=challenge.id).all():
            if get_flag_class(flag.type).compare(flag, submission):
                return True, "Correct"
        return False, "Incorrect"

    @classmethod
    def solve(cls, user, team, challenge, request):
        # Everyone's instance of it can go: in Teams mode a solve counts for the whole team.
        mine = {"team_id": str(team.id)} if is_teams_mode() else {"user_id": str(user.id)}
        chal_id = challenge.id
        super().solve(user, team, challenge, request)      # save the solve first, removing can be slow
        remove_many(DockerChallengeTracker.query.filter_by(challenge_id=chal_id, **mine).all(), NUKE_TIMEOUT)


# --------------------------------------------------------------------------- #
# API
# --------------------------------------------------------------------------- #
container_namespace = Namespace("container", description="Start/stop/revert player containers")


@container_namespace.route("", methods=["POST"])
class ContainerAPI(Resource):
    @authed_only
    def post(self):
        chal_id = req_arg("id")
        chal = DockerChallenge.query.filter_by(id=chal_id).first() if chal_id else None
        if chal is None:
            return abort(403, "Unknown challenge")
        if chal.state != "visible" and not is_admin():
            return abort(403, "Challenge not available")
        docker = get_host(chal.docker_host_id)
        if docker is None:
            return abort(403, "This challenge has no Docker host set. Tell an admin.")

        user, team = get_current_user(), None
        if is_teams_mode():
            team = get_current_team()
            if team is None:
                return abort(403, "You need a team first")

        # One start/stop/revert at a time per player: stops double-clicks from going over the limit.
        with player_lock(user.id) as locked:
            if not locked:
                return abort(429, "Your previous request is still running, try again in a few seconds.")
            # MariaDB shows a request the database as it was at its first read, and that was before the lock.
            # Start over, or an instance that the previous request just started is not counted.
            db.session.rollback()
            return self._handle(chal, docker, user, team)

    def _handle(self, chal, docker, user, team):
        sweep_stale()
        prune_dead(user.id)
        now = unix_time(datetime.utcnow())

        # Remove this player's expired containers
        for t in still_there(owned_by(user.id)):
            if t.expires is not None and now >= int(t.expires):
                remove_tracked(t)

        check = owned_by(user.id).filter_by(challenge_id=chal.id).first()

        cooldown_key = "docker_cooldown_user_%s_%s" % (user.id, chal.id)

        # Stop: allowed any time
        if req_arg("stop"):
            if check is None:
                return abort(403, "No running container for this challenge")
            remove_tracked(check)
            if docker.cooldown_seconds:
                cache.set(cooldown_key, now + docker.cooldown_seconds, timeout=docker.cooldown_seconds)
            return {"success": True, "result": "Container stopped"}

        # Revert: only once revert_time is reached
        if check is not None and now < int(check.revert_time or 0):
            wait = int(check.revert_time) - now
            return abort(
                403,
                "To prevent abuse, Revert unlocks %s after starting (%d:%02d left). You can Stop any time."
                % (_human(docker.revert_seconds), wait // 60, wait % 60),
            )
        if check is None:
            ready_at = cache.get(cooldown_key)
            if ready_at and int(ready_at) > now:
                return abort(403, "Please wait %d seconds before starting a new container." % (int(ready_at) - now))

        if too_many_pending(user.id, docker.id):
            return abort(429, "The challenge server is slow and still cleaning up your last instances. Try again in a minute or two.")

        limit, other = max_instances(), None
        others = owned_by(user.id).order_by(DockerChallengeTracker.timestamp).all()
        if check is None and len(others) >= limit:
            # "replace": which one to stop for this one. True = the only one that runs.
            replace = req_arg("replace")
            if replace is True and len(others) == 1:
                other = others[0]
            elif replace and not isinstance(replace, bool):
                other = next((t for t in others if str(t.challenge_id) == str(replace)), None)
            if other is None:
                # "running" lets the page ask which one to stop
                names = "<br>".join("<i><b>%s</b></i>" % escape(t.challenge) for t in others)
                return {
                    "success": False,
                    "limit": limit,
                    "running": [{"challenge_id": t.challenge_id, "name": t.challenge} for t in others],
                    "message": "You already have %d instance%s running:<br>%s<br>Please stop one first. You can only run %s at a time."
                               % (len(others), "" if len(others) == 1 else "s", names, limit),
                }, 403

        solved_before = is_solved(chal.id, user, team)
        chal_id = chal.id

        def solved_meanwhile():
            # A teammate's solve removes the team's instances, but can't see one that is not in the database yet
            return not solved_before and is_solved(chal_id, user, team)

        solved_msg = "This challenge was solved while your instance was starting, so it is not needed anymore."

        # Start the new one first. Whatever goes wrong, the player keeps what is running.
        old = check or other
        if old is not None:                      # copied now: the row can be gone once the new one runs
            old_id, old_name, old_host_id, old_chal_id = old.id, old.challenge, old.host_id, old.challenge_id
        fields = dict(
            team_id=str(team.id) if team is not None else None,
            user_id=str(user.id),
            docker_image=chal.docker_image,
            timestamp=now,
            revert_time=now + docker.revert_seconds,
            expires=(now + docker.lifetime_seconds) if docker.lifetime_seconds else None,
            host=docker.display_host,
            host_id=docker.id,
            challenge_id=chal.id,
            challenge=chal.name,
        )
        try:
            allowed = get_repositories(docker, tags=True, repos=docker.repositories)
            if chal.docker_image not in allowed:
                return abort(403, "Image for this challenge is not available. Tell an admin.")
            new_id = create_container(docker, chal.docker_image, "%s/%s" % (user.id, chal.id), fields)
        except DockerError as e:
            if solved_meanwhile():
                return abort(403, solved_msg)
            traceback.print_exc()
            hint = ""
            if old is not None and owned_by(user.id).filter_by(id=old_id).first() is not None:
                hint = " Nothing was stopped, %s is still running." % escape(old_name)
            return abort(500, "Could not start container: %s%s" % (e, hint))

        if solved_meanwhile():
            # The new one is not needed. On a revert the old one isn't either; on a replace the other challenge keeps running.
            ids = [new_id] + ([old_id] if check is not None else [])
            remove_many(DockerChallengeTracker.query.filter(DockerChallengeTracker.id.in_(ids)).all(), API_TIMEOUT)
            return abort(403, solved_msg)

        if old is not None:
            other_host = get_host(old_host_id)
            old_row = DockerChallengeTracker.query.filter_by(id=old_id).first()
            if old_row is not None:              # else: a teammate's solve, Nuke All or the sweep was faster
                remove_tracked(old_row)
            if other is not None and other_host is not None and other_host.cooldown_seconds:
                # stopped like the Stop button would: same cooldown on that challenge
                other_key = "docker_cooldown_user_%s_%s" % (user.id, old_chal_id)
                cache.set(other_key, now + other_host.cooldown_seconds, timeout=other_host.cooldown_seconds)
        return {"success": True}


active_docker_namespace = Namespace("docker_status", description="Current user's containers")


@active_docker_namespace.route("", methods=["GET"])
class DockerStatus(Resource):
    @authed_only
    def get(self):
        sweep_stale()
        user = get_current_user()
        prune_dead(user.id)
        data = []
        for t in owned_by(user.id).all():
            data.append(
                {
                    "id": t.id,
                    "challenge_id": t.challenge_id,
                    "challenge": t.challenge,
                    "docker_image": t.docker_image,
                    "timestamp": t.timestamp,
                    "revert_time": t.revert_time,
                    "instance_id": t.instance_id,
                    "ports": t.ports.split(",") if t.ports else [],
                    "host": t.host,
                }
            )
        return {"success": True, "data": data, "limit": max_instances()}


docker_namespace = Namespace("docker", description="Images for challenge creation (admin)")


@docker_namespace.route("", methods=["GET"])
class DockerAPI(Resource):
    @admins_only
    def get(self):
        docker = get_host(request.args.get("host_id"))
        if docker is None:
            return {"success": False, "data": [{"name": "Pick a Docker host first"}]}, 400
        try:
            images = get_repositories(docker, tags=True, repos=docker.repositories)
        except Exception as e:
            return {"success": False, "data": [{"name": "Error talking to %s: %s" % (docker.name, e)}]}, 400
        if not images:
            return {"success": False, "data": [{"name": "No allowed images on %s" % docker.name}]}, 400
        return {"success": True, "data": [{"name": i} for i in images]}


hosts_namespace = Namespace("docker_hosts", description="List Docker hosts (admin)")


@hosts_namespace.route("", methods=["GET"])
class DockerHostsAPI(Resource):
    @admins_only
    def get(self):
        hosts = DockerConfig.query.order_by(DockerConfig.id).all()
        return {"success": True, "data": [{"id": h.id, "name": h.name, "public_host": h.display_host} for h in hosts]}


memes_namespace = Namespace("docker_memes", description="Optional images shown in the player popups")

MEME_KEYS = ("started", "stopped", "cooldown", "one-at-a-time", "revert-wait", "busy", "error", "solved")
MEME_EXTS = ("png", "jpg", "jpeg", "webp", "gif")
MEME_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets", "memes")


@memes_namespace.route("", methods=["GET"])
class DockerMemesAPI(Resource):
    @authed_only
    def get(self):
        """{popup name: image URL} for every popup that has an image in assets/memes/."""
        found = {}
        for key in MEME_KEYS:
            for ext in MEME_EXTS:
                path = os.path.join(MEME_DIR, "%s.%s" % (key, ext))
                if os.path.isfile(path):
                    found[key] = "/plugins/docker_challenges/assets/memes/%s.%s?v=%d" % (key, ext, int(os.path.getmtime(path)))
                    break
        # Correct-flag popup: solved.png plus solved-1.png ... solved-20.png, one picked at random per solve
        solved = []
        for name in ["solved"] + ["solved-%d" % i for i in range(1, 21)]:
            for ext in MEME_EXTS:
                path = os.path.join(MEME_DIR, "%s.%s" % (name, ext))
                if os.path.isfile(path):
                    solved.append("/plugins/docker_challenges/assets/memes/%s.%s?v=%d" % (name, ext, int(os.path.getmtime(path))))
                    break
        found["solved_list"] = solved
        return {"success": True, "data": found}


kill_container = Namespace("nuke", description="Admin: kill containers")


@kill_container.route("", methods=["POST"])
class KillContainerAPI(Resource):
    @admins_only
    def post(self):
        container = req_arg("container")
        if req_arg("all") is True:
            removed, failed = nuke_all()
            return {"success": True, "removed": removed, "failed": failed}
        t = DockerChallengeTracker.query.filter_by(instance_id=container).first()
        if t is None:
            return False
        if get_host(t.host_id) is None:
            forget(t.id)                # its host was deleted: only an admin can decide to drop it
            return True
        return remove_tracked(t)


# --------------------------------------------------------------------------- #
# Plugin entry
# --------------------------------------------------------------------------- #
def migrate_columns():
    """Add columns introduced after a host/tracker table already existed.

    create_all() only creates missing TABLES, not missing columns, so an
    existing CTFd database would crash on the new fields without this.
    """
    from sqlalchemy import inspect, text

    insp = inspect(db.engine)
    tables = set(insp.get_table_names())
    wanted = {
        "docker_hosts": [
            ("lifetime_min", "INTEGER DEFAULT %d" % DEFAULT_LIFETIME_MIN),
            ("revert_min", "INTEGER DEFAULT %d" % DEFAULT_REVERT_MIN),
            ("cooldown_sec", "INTEGER DEFAULT %d" % DEFAULT_COOLDOWN_SEC),
        ],
        "docker_host_tracker": [("expires", "INTEGER"), ("removing", "INTEGER DEFAULT 0"),
                                ("tries", "INTEGER DEFAULT 0"), ("retry_at", "INTEGER")],
    }
    with db.engine.begin() as conn:
        for table, cols in wanted.items():
            if table not in tables:
                continue
            have = {c["name"] for c in insp.get_columns(table)}
            for name, ddl in cols:
                if name in have:
                    continue
                conn.execute(text("ALTER TABLE %s ADD COLUMN %s %s" % (table, name, ddl)))
                if table == "docker_host_tracker" and name == "expires":
                    # instances already running keep the old fixed 2 h lifetime
                    conn.execute(text(
                        "UPDATE docker_host_tracker SET expires = timestamp + %d WHERE expires IS NULL"
                        % LEGACY_LIFETIME_SEC
                    ))


def create_tables(app, tries=10):
    """Every gunicorn worker runs this at the same moment on the first start. The slower one gets
    "table (or column) already exists": wait a moment and look again, instead of stopping CTFd."""
    for left in range(tries - 1, -1, -1):
        try:
            app.db.create_all()
            migrate_columns()
            return
        except (OperationalError, ProgrammingError):
            db.session.rollback()
            if not left:
                raise
            time.sleep(0.5)


def load(app):
    create_tables(app)
    CHALLENGE_CLASSES["docker"] = DockerChallengeType

    @app.template_filter("datetimeformat")
    def datetimeformat(value, format="%Y-%m-%d %H:%M:%S"):
        return datetime.fromtimestamp(value).strftime(format)

    register_plugin_assets_directory(app, base_path="/plugins/docker_challenges/assets")
    define_docker_admin(app)
    define_docker_status(app)
    CTFd_API_v1.add_namespace(docker_namespace, "/docker")
    CTFd_API_v1.add_namespace(hosts_namespace, "/docker_hosts")
    CTFd_API_v1.add_namespace(container_namespace, "/container")
    CTFd_API_v1.add_namespace(active_docker_namespace, "/docker_status")
    CTFd_API_v1.add_namespace(kill_container, "/nuke")
    CTFd_API_v1.add_namespace(memes_namespace, "/docker_memes")
