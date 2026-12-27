"""End-to-end test of the multi-host docker_challenges fork against 2 fake Docker hosts.

hostA: http  127.0.0.1:2401
hostB: https 127.0.0.1:2402 (client cert required)
"""
import io
import os
import time

import requests

from CTFd.models import Challenges, Flags, db
from CTFd.config import TestingConfig

# TESTING_DATABASE_URL (read by CTFd) and TESTING_REDIS_URL: run the same tests on MariaDB and Redis
if os.getenv("TESTING_REDIS_URL"):
    TestingConfig.CACHE_TYPE = "redis"
    TestingConfig.CACHE_REDIS_URL = os.environ["TESTING_REDIS_URL"]
    import redis
    redis.from_url(os.environ["TESTING_REDIS_URL"]).flushdb()       # left over from a run that was stopped

from tests.helpers import create_ctfd, destroy_ctfd, gen_team, gen_user, login_as_user

os.environ["NO_PROXY"] = "127.0.0.1,localhost"
CERTS = os.path.join(os.path.dirname(__file__), "..", "certs")
OK, FAIL = 0, 0


def check(cond, msg):
    global OK, FAIL
    if cond:
        OK += 1
        print("  PASS", msg)
    else:
        FAIL += 1
        print("  FAIL", msg)


def fake(port, tls=False):
    if tls:
        return requests.get(
            "https://127.0.0.1:%d/_debug" % port,
            cert=(f"{CERTS}/cert.pem", f"{CERTS}/key.pem"),
            verify=f"{CERTS}/ca.pem",
        ).json()
    return requests.get("http://127.0.0.1:%d/_debug" % port).json()


def nonce(client):
    with client.session_transaction() as s:
        return s["nonce"]


def add_host(admin, data, files=None, host_id=None):
    form = dict(data)
    form["nonce"] = nonce(admin)
    form["action"] = "save"
    for k, path in (files or {}).items():
        form[k] = (open(path, "rb"), os.path.basename(path))
    url = "/admin/docker_config" + ("?id=%d" % host_id if host_id else "")
    return admin.post(url, data=form, content_type="multipart/form-data")


def age_trackers(app, seconds):
    from CTFd.plugins.docker_challenges import DockerChallengeTracker

    with app.app_context():
        for t in DockerChallengeTracker.query.all():
            t.timestamp = int(t.timestamp) - seconds
            t.revert_time = int(t.revert_time) - seconds
            if t.expires is not None:
                t.expires = int(t.expires) - seconds
        db.session.commit()


def set_limit(admin, n):
    return admin.post("/admin/docker_config", data={"nonce": nonce(admin), "action": "limits", "max_instances": str(n)})


def setup_hosts_and_chals(app, limit=1):
    admin = login_as_user(app, name="admin")
    r = set_limit(admin, limit)
    check(r.status_code == 302, "set %d instance(s) per player" % limit)
    r = admin.get("/admin/docker_config")
    check(r.status_code == 200, "docker config page loads (no hosts)")

    r = add_host(admin, {"name": "web-srv", "hostname": "127.0.0.1:2401", "public_host": "chal1.example.com",
                         "tls_enabled": "False", "port_min": "30000", "port_max": "30010",
                         "mem_limit_mb": "256", "cpu_limit": "0.5", "pids_limit": "128"})
    check(r.status_code == 302, "add host A (http)")
    r = add_host(admin, {"name": "crypto-srv", "hostname": "127.0.0.1:2402", "public_host": "chal2.example.com",
                         "tls_enabled": "True", "port_min": "30500", "port_max": "30510",
                         "mem_limit_mb": "128", "cpu_limit": "0.25", "pids_limit": "64"},
                 files={"ca_cert": f"{CERTS}/ca.pem", "client_cert": f"{CERTS}/cert.pem",
                        "client_key": f"{CERTS}/key.pem"})
    check(r.status_code == 302, "add host B (TLS + client certs)")

    r = admin.get("/admin/docker_config?id=1")
    body = r.get_data(as_text=True)
    check(body.count(">UP<") == 2, "both hosts show UP (http + TLS ping work)")
    check("ctf/web1" in body and "other/junk" in body, "host A lists its images")

    # allow only ctf/* repos
    for hid in (1, 2):
        r = admin.post("/admin/docker_config?id=%d" % hid,
                       data={"nonce": nonce(admin), "action": "save",
                             "name": ["web-srv", "crypto-srv"][hid - 1],
                             "hostname": ["127.0.0.1:2401", "127.0.0.1:2402"][hid - 1],
                             "public_host": ["chal1.example.com", "chal2.example.com"][hid - 1],
                             "tls_enabled": ["False", "True"][hid - 1],
                             "port_min": ["30000", "30500"][hid - 1], "port_max": ["30010", "30510"][hid - 1],
                             "mem_limit_mb": "256", "cpu_limit": "0.5", "pids_limit": "128",
                             "repositories": ["ctf/web1", "ctf/crypto1"]})
        check(r.status_code == 302, "save allowed repos on host %d" % hid)

    r = admin.get("/api/v1/docker_hosts")
    check(r.status_code == 200 and len(r.get_json()["data"]) == 2, "API lists 2 hosts")
    r = admin.get("/api/v1/docker?host_id=1")
    names = [d["name"] for d in r.get_json()["data"]]
    check(sorted(names) == ["ctf/crypto1:latest", "ctf/web1:latest"], "host A images filtered to allowed repos: %s" % names)
    r = admin.get("/api/v1/docker")
    check(r.status_code == 400, "image list without host_id -> 400")

    r = admin.get("/admin/challenges/new")
    check(r.status_code == 200, "challenge create page loads")
    r = admin.get("/plugins/docker_challenges/assets/create.html")
    check(r.status_code == 200 and "dockerhost_select" in r.get_data(as_text=True), "create form has host dropdown")

    ids = []
    for name, cat, host, img, flag in [("Web 1", "web", 1, "ctf/web1:latest", "flag{web}"),
                                       ("Crypto 1", "crypto", 2, "ctf/crypto1:latest", "flag{crypto}")]:
        r = admin.post("/api/v1/challenges", json={
            "name": name, "category": cat, "description": "d", "value": 100, "state": "visible",
            "type": "docker", "docker_host_id": host, "docker_image": img,
            "connection_info": "http://host:port"})
        check(r.status_code == 200, "create docker challenge %s -> %s" % (name, r.status_code))
        cid = r.get_json()["data"]["id"]
        ids.append(cid)
        admin.post("/api/v1/flags", json={"challenge": cid, "content": flag, "type": "static"})

    r = admin.get("/api/v1/challenges/%d" % ids[0])
    d = r.get_json()["data"]
    check(d.get("docker_host_id") == 1 and d.get("docker_image") == "ctf/web1:latest", "read() returns host + image")
    r = admin.get("/admin/challenges/%d" % ids[0])
    check(r.status_code == 200, "admin challenge edit page loads")

    # update: move challenge 1 to host 2 and back
    r = admin.patch("/api/v1/challenges/%d" % ids[0], json={"docker_host_id": 2})
    check(r.status_code == 200, "update challenge host")
    r = admin.patch("/api/v1/challenges/%d" % ids[0], json={"docker_host_id": 1})
    return admin, ids


def run_users_mode():
    print("\n== USERS MODE ==")
    app = create_ctfd(enable_plugins=True)
    with app.app_context():
        admin, (web, crypto) = setup_hosts_and_chals(app)
        gen_user(app.db, name="alice", email="alice@x.com")
        gen_user(app.db, name="bob", email="bob@x.com")
        alice = login_as_user(app, name="alice")
        bob = login_as_user(app, name="bob")

        r = alice.get("/api/v1/challenges/%d" % web)
        check(r.status_code == 200 and "Start Docker Instance" in r.get_json()["data"]["view"], "player sees start button")

        r = alice.get("/api/v1/container?id=%d" % web)
        check(r.status_code in (404, 405), "GET start is refused -> %s" % r.status_code)
        r = alice.post("/api/v1/container", data={"id": web})
        check(r.status_code == 403, "POST without CSRF token refused (403) -> %s" % r.status_code)
        r = alice.post("/api/v1/container", json={"id": web}, headers={"CSRF-Token": "wrong"})
        check(r.status_code == 403, "POST with WRONG CSRF token refused -> %s" % r.status_code)
        r = admin.get("/api/v1/nuke?all=true")
        check(r.status_code in (404, 405), "GET nuke is refused -> %s" % r.status_code)
        r = admin.post("/api/v1/nuke", data={"all": "true"})
        check(r.status_code == 403, "nuke without CSRF token refused (403)")
        r = alice.post("/api/v1/nuke", json={"all": True})
        check(r.status_code in (302, 403), "player cannot nuke -> %s" % r.status_code)

        before = len(fake(2401)["containers"])
        t0 = time.time()
        r = alice.post("/api/v1/container", json={"id": web})
        check(r.status_code == 200, "alice starts Web 1 -> %s %s" % (r.status_code, r.get_data(as_text=True)[:100]))
        a = fake(2401)
        check(len(a["containers"]) == before + 1, "container created on host A")
        c = a["containers"][-1]
        port = int(list(c["HostConfig"]["PortBindings"].values())[0][0]["HostPort"])
        check(30000 <= port <= 30010, "port %d within host A range 30000-30010" % port)
        check(c["HostConfig"]["Memory"] == 256 * 1024 * 1024 and c["HostConfig"]["NanoCpus"] == 500000000
              and c["HostConfig"]["PidsLimit"] == 128
              and c["HostConfig"].get("SecurityOpt") == ["no-new-privileges"], "limits + no-new-privileges applied")
        check(len(fake(2402, tls=True)["containers"]) == 0, "nothing on host B")

        r = alice.get("/api/v1/docker_status")
        s = r.get_json()["data"]
        check(len(s) == 1 and s[0]["host"] == "chal1.example.com" and s[0]["ports"] == [str(port)],
              "status shows PUBLIC host chal1.example.com:%d" % port)

        r = alice.post("/api/v1/container", json={"id": crypto})
        check(r.status_code == 403 and "only run 1" in r.get_data(as_text=True), "limit 1: second instance refused")
        check(r.get_json().get("running") == [{"challenge_id": web, "name": "Web 1"}], "refusal names the running challenge (for the swap prompt)")
        n_a, n_b = len(fake(2401)["containers"]), len(fake(2402, tls=True)["containers"])
        r = alice.post("/api/v1/container", json={"id": crypto, "replace": True})
        check(r.status_code == 200, "replace: stop Web 1 + start Crypto 1 -> %s %s" % (r.status_code, r.get_data(as_text=True)[:120]))
        check(len(fake(2401)["containers"]) == n_a - 1 and len(fake(2402, tls=True)["containers"]) == n_b + 1,
              "replace removed Web 1 from host A and started Crypto 1 on host B")
        s = alice.get("/api/v1/docker_status").get_json()["data"]
        check(len(s) == 1 and s[0]["challenge_id"] == crypto and s[0]["host"] == "chal2.example.com",
              "after replace: exactly one instance (Crypto 1 on host B)")
        r = alice.post("/api/v1/container", json={"id": web})
        check(r.status_code == 403 and "wait" in r.get_data(as_text=True),
              "swapping straight back to Web 1 hits its cooldown first (same as after Stop)")
        r = alice.post("/api/v1/container", json={"id": web, "replace": True})
        check(r.status_code == 403 and "wait" in r.get_data(as_text=True),
              "replace keeps Web 1's 30 s cooldown (no stop/start abuse) -> %s" % r.get_data(as_text=True)[:80])
        r = alice.post("/api/v1/container", json={"id": crypto, "stop": True})
        check(r.status_code == 200, "alice stops Crypto 1")
        from CTFd.cache import cache
        from CTFd.models import Users
        _aid = Users.query.filter_by(name="alice").first().id
        cache.delete("docker_cooldown_user_%s_%s" % (_aid, web)); cache.delete("docker_cooldown_user_%s_%s" % (_aid, crypto))
        r = alice.post("/api/v1/container", json={"id": web})
        check(r.status_code == 200, "alice back on Web 1 for the next checks")
        port = int(list(fake(2401)["containers"][-1]["HostConfig"]["PortBindings"].values())[0][0]["HostPort"])
        r = alice.post("/api/v1/container", json={"id": web})
        check(r.status_code == 403 and "Revert unlocks 5 min" in r.get_data(as_text=True), "revert blocked before 5 min")
        n = len(fake(2401)["containers"])
        r = alice.post("/api/v1/container", json={"id": web, "stop": True})
        check(r.status_code == 200 and len(fake(2401)["containers"]) == n - 1, "STOP works immediately (no 5 min wait)")
        r = alice.post("/api/v1/container", json={"id": web})
        check(r.status_code == 403 and "wait" in r.get_data(as_text=True), "30s cooldown after stop -> %s" % r.get_data(as_text=True)[:80])
        r = alice.post("/api/v1/container", json={"id": web, "stop": True})
        check(r.status_code == 403, "stop with nothing running -> 403")
        from CTFd.cache import cache
        from CTFd.models import Users
        cache.delete("docker_cooldown_user_%s_%s" % (Users.query.filter_by(name="alice").first().id, web))
        r = alice.post("/api/v1/container", json={"id": web})
        check(r.status_code == 200, "can start again after cooldown")

        r = bob.post("/api/v1/container", json={"id": web})
        check(r.status_code == 200, "bob can start his own Web 1")
        a = fake(2401)
        ports = sorted(int(list(c["HostConfig"]["PortBindings"].values())[0][0]["HostPort"]) for c in a["containers"])
        check(len(set(ports)) == len(ports), "alice + bob got different ports %s" % ports)

        age_trackers(app, 400)
        r = alice.post("/api/v1/container", json={"id": web})  # revert
        check(r.status_code == 200, "revert after 5 min")
        check(len(fake(2401)["containers"]) == 2, "revert replaced (still 2 containers on A)")
        age_trackers(app, 400)
        r = alice.post("/api/v1/container", json={"id": web, "stop": True})
        check(r.status_code == 200, "alice stops Web 1")
        check(len(fake(2401)["containers"]) == 1, "alice's container removed from host A")

        r = alice.post("/api/v1/container", json={"id": crypto})
        check(r.status_code == 200, "alice starts Crypto 1 -> %s %s" % (r.status_code, r.get_data(as_text=True)[:150]))
        b = fake(2402, tls=True)
        check(len(b["containers"]) == 1, "container created on host B over TLS")
        port = int(list(b["containers"][0]["HostConfig"]["PortBindings"].values())[0][0]["HostPort"])
        check(30500 <= port <= 30510, "port %d within host B range" % port)
        s = alice.get("/api/v1/docker_status").get_json()["data"]
        check(s[0]["host"] == "chal2.example.com", "status shows chal2.example.com for crypto")

        r = alice.post("/api/v1/challenges/attempt", json={"challenge_id": crypto, "submission": "flag{crypto}"})
        check(r.get_json()["data"]["status"] == "correct", "solve crypto")
        check(len(fake(2402, tls=True)["containers"]) == 0, "container killed on host B after solve")
        check(alice.get("/api/v1/docker_status").get_json()["data"] == [], "tracker cleared after solve")

        r = admin.get("/admin/docker_status")
        body = r.get_data(as_text=True)
        check(r.status_code == 200 and "bob" in body and "web-srv" in body, "admin status page shows bob on web-srv")

        r = admin.post("/api/v1/nuke", json={"all": True})
        check(r.status_code == 200 and len(fake(2401)["containers"]) == 0, "nuke all clears host A")
        j = r.get_json() or {}
        check(isinstance(j, dict) and j.get("removed", 0) >= 1 and j.get("failed") == 0, "nuke all reports removed/failed counts %s" % j)
        from CTFd.plugins.docker_challenges import DockerChallengeTracker as _T
        check(_T.query.count() == 0, "nuke all clears every tracker row")

        # host down -> fast clean error, not a hang
        admin.post("/admin/docker_config?id=1",
                   data={"nonce": nonce(admin), "action": "save", "name": "web-srv", "hostname": "127.0.0.1:2499",
                         "public_host": "chal1.example.com", "tls_enabled": "False", "port_min": "30000",
                         "port_max": "30010", "mem_limit_mb": "256", "cpu_limit": "0.5", "pids_limit": "128"})
        t0 = time.time()
        r = bob.post("/api/v1/container", json={"id": web})
        check(r.status_code == 500 and "Could not start" in r.get_data(as_text=True) and time.time() - t0 < 12,
              "dead host -> clean error in %.1fs" % (time.time() - t0))
        r = admin.get("/admin/docker_config")
        check(">DOWN<" in r.get_data(as_text=True), "config page shows host DOWN")

        # cannot delete host in use
        r = admin.post("/admin/docker_config?id=1", data={"nonce": nonce(admin), "action": "delete"})
        check("used by" in r.get_data(as_text=True), "delete blocked while challenges use host")

        # delete challenge kills its containers
        admin.post("/admin/docker_config?id=1",
                   data={"nonce": nonce(admin), "action": "save", "name": "web-srv", "hostname": "127.0.0.1:2401",
                         "public_host": "chal1.example.com", "tls_enabled": "False", "port_min": "30000",
                         "port_max": "30010", "mem_limit_mb": "256", "cpu_limit": "0.5", "pids_limit": "128",
                         "repositories": ["ctf/web1", "ctf/crypto1"]})
        r = bob.post("/api/v1/container", json={"id": web})
        check(r.status_code == 200 and len(fake(2401)["containers"]) == 1, "bob starts again after host is back")
        r = admin.delete("/api/v1/challenges/%d" % web, json={})
        check(r.status_code == 200 and len(fake(2401)["containers"]) == 0, "deleting challenge kills its containers")
    destroy_ctfd(app)


def run_teams_mode():
    print("\n== TEAMS MODE: every player has their own instances ==")
    app = create_ctfd(enable_plugins=True, user_mode="teams")
    with app.app_context():
        admin, (web, crypto) = setup_hosts_and_chals(app, limit=3)
        from CTFd.plugins import docker_challenges as dc
        team = gen_team(app.db, name="team1", email="t1@x.com", member_count=2)
        other = gen_team(app.db, name="team2", email="t2@x.com", member_count=1)
        u1, u2, u3 = team.members[0].name, team.members[1].name, other.members[0].name
        c1, c2, c3 = (login_as_user(app, name=n) for n in (u1, u2, u3))
        r = c1.post("/api/v1/container", json={"id": web})
        check(r.status_code == 200, "team member 1 starts Web 1 -> %s %s" % (r.status_code, r.get_data(as_text=True)[:150]))
        check(c2.get("/api/v1/docker_status").get_json()["data"] == [], "teammate doesn't see it as their own")
        r = c2.post("/api/v1/container", json={"id": web})
        check(r.status_code == 200 and len(fake(2401)["containers"]) == 2, "teammate starts their OWN Web 1")
        r = c2.post("/api/v1/container", json={"id": crypto})
        check(r.status_code == 200, "teammate runs a second challenge next to it")
        r = c1.post("/api/v1/container", json={"id": crypto, "stop": True})
        check(r.status_code == 403 and len(fake(2402, tls=True)["containers"]) == 1, "a player can't stop a teammate's instance")
        check(c3.post("/api/v1/container", json={"id": web}).status_code == 200, "another team starts Web 1 too")
        body = admin.get("/admin/docker_status").get_data(as_text=True)
        check("team1 / " + u1 in body and "team1 / " + u2 in body, "admin status shows team and player")
        r = c2.post("/api/v1/challenges/attempt", json={"challenge_id": web, "submission": "flag{web}"})
        check(r.get_json()["data"]["status"] == "correct", "teammate solves Web 1")
        left = dc.DockerChallengeTracker.query.filter_by(challenge_id=web).all()
        check(len(fake(2401)["containers"]) == 1 and [t.team_id for t in left] == [str(other.id)],
              "solve removes the whole team's Web 1 instances, not the other team's")
        check(len(c2.get("/api/v1/docker_status").get_json()["data"]) == 1, "their other instance keeps running")
        admin.post("/api/v1/nuke", json={"all": True})
    destroy_ctfd(app)


def run_limit():
    print("\n== INSTANCES PER PLAYER ==")
    import threading
    app = create_ctfd(enable_plugins=True)
    with app.app_context():
        admin, (web, crypto) = setup_hosts_and_chals(app, limit=3)
        from CTFd.models import Users
        from CTFd.plugins import docker_challenges as dc
        h = dc.get_host(1); h.port_min, h.port_max, h.cooldown_sec = 30000, 30500, 0; db.session.commit()
        ids = [web, crypto]
        for n in (2, 3, 4):       # Web 2-4 use the SAME image as Web 1
            r = admin.post("/api/v1/challenges", json={"name": "Web %d <b>" % n if n == 2 else "Web %d" % n, "category": "web", "description": "d", "value": 100,
                           "state": "visible", "type": "docker", "docker_host_id": 1, "docker_image": "ctf/web1:latest"})
            ids.append(r.get_json()["data"]["id"])
        web2, web3, web4 = ids[2:]
        gen_user(app.db, name="ivy", email="ivy@x.com")
        gen_user(app.db, name="jack", email="jack@x.com")
        ivy, jack = login_as_user(app, name="ivy"), login_as_user(app, name="jack")
        running = lambda c: sorted(d["challenge_id"] for d in c.get("/api/v1/docker_status").get_json()["data"])

        check(all(ivy.post("/api/v1/container", json={"id": i}).status_code == 200 for i in (web, web2, web3)), "3 instances start")
        check(len(fake(2401)["containers"]) == 3 and running(ivy) == sorted([web, web2, web3]),
              "same image 3 times: all 3 keep running (none replaces another)")
        st = ivy.get("/api/v1/docker_status").get_json()
        check(st["limit"] == 3 and {d["challenge"] for d in st["data"]} == {"Web 1", "Web 2 <b>", "Web 3"}, "status has the limit and the names")
        r = ivy.post("/api/v1/container", json={"id": crypto}); j = r.get_json()
        check(r.status_code == 403 and [t["challenge_id"] for t in j["running"]] == [web, web2, web3] and j["limit"] == 3, "4th refused, lists the 3 running")
        check("Web 2 &lt;b&gt;" in j["message"], "challenge names are escaped in the message")
        check(jack.post("/api/v1/container", json={"id": web}).status_code == 200, "another player is not affected")

        r = ivy.post("/api/v1/container", json={"id": crypto, "replace": True})
        check(r.status_code == 403 and len(running(ivy)) == 3, "replace without saying which one: refused, nothing stopped")
        r = ivy.post("/api/v1/container", json={"id": crypto, "replace": web4})
        check(r.status_code == 403 and len(running(ivy)) == 3, "replace with one that isn't running: refused, nothing stopped")
        r = ivy.post("/api/v1/container", json={"id": crypto, "replace": web2})
        check(r.status_code == 200 and running(ivy) == sorted([web, web3, crypto]), "replace Web 2 by Crypto 1: only Web 2 stopped")
        age_trackers(app, 400)
        r = ivy.post("/api/v1/container", json={"id": web})
        check(r.status_code == 200 and len(running(ivy)) == 3, "revert works while at the limit")
        ivy.post("/api/v1/container", json={"id": web3, "stop": True})
        check(running(ivy) == sorted([web, crypto]) and running(jack) == [web], "Stop removes only that one")
        check(ivy.post("/api/v1/container", json={"id": web4}).status_code == 200, "room for a new one after Stop")

        # one crashed: it no longer counts
        cid = [d for d in ivy.get("/api/v1/docker_status").get_json()["data"] if d["challenge_id"] == web4][0]["instance_id"]
        requests.get("http://127.0.0.1:2401/_kill", params={"id": cid})
        check(ivy.post("/api/v1/container", json={"id": web2}).status_code == 200, "a crashed instance doesn't take a place")

        # admin setting
        for bad in ("0", "21", "abc", ""):
            r = set_limit(admin, bad)
            check(r.status_code == 200 and "from 1 to 20" in r.get_data(as_text=True) and dc.max_instances() == 3, "limit %r rejected" % bad)
        r = set_limit(jack, 9)
        check(r.status_code in (302, 403) and dc.max_instances() == 3, "a player can't change the limit")
        set_limit(admin, 2)
        check(dc.max_instances() == 2 and len(running(ivy)) == 3, "lowering to 2 doesn't stop running instances")
        check(ivy.post("/api/v1/container", json={"id": web3}).status_code == 403, "but no new one starts")
        check('value="2"' in admin.get("/admin/docker_config").get_data(as_text=True), "admin page shows the limit")

        # 6 starts of different challenges at the same moment can't go over the limit
        admin.post("/api/v1/nuke", json={"all": True}); set_limit(admin, 3)
        codes = []
        def go(i):
            c = login_as_user(app, name="jack")
            codes.append(c.post("/api/v1/container", json={"id": i}).status_code)
        ths = [threading.Thread(target=go, args=(i,)) for i in ids]
        [t.start() for t in ths]; [t.join() for t in ths]
        jid = str(Users.query.filter_by(name="jack").first().id)
        n = dc.DockerChallengeTracker.query.filter_by(user_id=jid).count()
        check(n <= 3 and codes.count(200) == n, "parallel starts stay within the limit (%d started, answers %s)" % (n, sorted(codes)))
        admin.post("/api/v1/nuke", json={"all": True})

        # dead host: the solve is still saved
        jack.post("/api/v1/container", json={"id": web}); h = dc.get_host(1); real = h.hostname; h.hostname = "127.0.0.1:2499"; db.session.commit()
        r = jack.post("/api/v1/challenges/attempt", json={"challenge_id": web, "submission": "flag{web}"})
        check(r.get_json()["data"]["status"] == "correct" and jack.get("/api/v1/users/me/solves").get_json()["meta"]["count"] == 1,
              "flag is saved even when the challenge server is down")
        check(len(fake(2401)["containers"]) == 1 and running(jack) == [], "the instance is gone for the player, the container is still on the dead server")
        h = dc.get_host(1); h.hostname = real; db.session.commit()
        admin.get("/admin/docker_status")
        check(fake(2401)["containers"] == [] and dc.DockerChallengeTracker.query.count() == 0, "server is back: the sweep removes the container that was left")
    destroy_ctfd(app)


def run_removal():
    print("\n== FAILED REMOVALS, REPLACE ORDER, FIRST START ==")
    import threading
    app = create_ctfd(enable_plugins=True)
    with app.app_context():
        admin, (web, crypto) = setup_hosts_and_chals(app, limit=1)
        from CTFd.cache import cache
        from CTFd.models import Users
        from CTFd.plugins import docker_challenges as dc
        T = dc.DockerChallengeTracker
        for i in (1, 2):
            dc.get_host(i).cooldown_sec = 0
        db.session.commit()
        gen_user(app.db, name="kim", email="kim@x.com")
        kim = login_as_user(app, name="kim")
        A = "http://127.0.0.1:2401"
        go = lambda i, **k: kim.post("/api/v1/container", json=dict(id=i, **k))
        mine = lambda: [d["challenge_id"] for d in kim.get("/api/v1/docker_status").get_json()["data"]]

        # Docker answers the delete with an error: keep the row, retry later
        go(web)
        requests.get(A + "/_nodelete", params={"n": 1})
        check(go(web, stop=True).status_code == 200 and mine() == [], "Stop while Docker can't delete: gone for the player")
        t = T.query.all()
        check(len(t) == 1 and t[0].removing == 1 and len(fake(2401)["containers"]) == 1, "but the row stays, marked as removing")
        check("being removed" in admin.get("/admin/docker_status").get_data(as_text=True) or T.query.count() == 0, "admin sees it, or it was just cleaned up")
        cache.delete("docker_sweep_lock"); kim.get("/api/v1/docker_status")
        check(fake(2401)["containers"] == [] and T.query.count() == 0, "the next sweep removes container and row")

        # a pending removal doesn't take the player's place
        go(web); requests.get(A + "/_nodelete", params={"n": 2}); go(web, stop=True)
        check(go(crypto).status_code == 200 and mine() == [crypto], "limit 1: a pending removal doesn't block a new instance")
        requests.get(A + "/_nodelete", params={"n": 0}); admin.get("/admin/docker_status")
        check(fake(2401)["containers"] == [] and mine() == [crypto], "retry removes only the pending one")

        # Nuke All with one container that can't be deleted
        go(crypto, stop=True); go(web); requests.get(A + "/_nodelete", params={"n": 1})
        j = admin.post("/api/v1/nuke", json={"all": True}).get_json()
        check(j["removed"] == 0 and j["failed"] == 1 and T.query.count() == 1, "nuke reports the failure and keeps the row")
        j = admin.post("/api/v1/nuke", json={"all": True}).get_json()
        check(j["removed"] == 1 and T.query.count() == 0 and fake(2401)["containers"] == [], "nuke again clears it")

        # replace: the old one only stops once the new one runs
        go(crypto)
        c = Challenges.query.filter_by(id=web).first(); good = c.docker_image
        c.docker_image = "ctf/gone:latest"; db.session.commit()
        r = go(web, replace=crypto)
        check(r.status_code == 403 and "not available" in r.get_data(as_text=True) and mine() == [crypto], "replace with a missing image: the old instance keeps running")
        c = Challenges.query.filter_by(id=web).first(); c.docker_image = good; db.session.commit()
        requests.get(A + "/_fail", params={"kind": "other", "n": 1})
        r = go(web, replace=crypto)
        check(r.status_code == 500 and "Crypto 1 is still running" in r.get_data(as_text=True) and mine() == [crypto], "replace when the start fails: old one keeps running, message says so")
        check(go(web, replace=crypto).status_code == 200 and mine() == [web] and fake(2402, tls=True)["containers"] == [], "replace that works: exactly one left")
        age_trackers(app, 400)
        c = Challenges.query.filter_by(id=web).first(); c.docker_image = "ctf/gone:latest"; db.session.commit()
        check(go(web).status_code == 403 and mine() == [web], "revert with a missing image: the old instance keeps running")
        c = Challenges.query.filter_by(id=web).first(); c.docker_image = good; db.session.commit()
        requests.get(A + "/_fail", params={"kind": "other", "n": 1})
        r = go(web)
        check(r.status_code == 500 and "still running" in r.get_data(as_text=True) and mine() == [web], "revert when the start fails: the old instance keeps running")
        check(go(web).status_code == 200 and mine() == [web] and len(fake(2401)["containers"]) == 1, "revert that works: exactly one left")

        # lock: a request that took too long must not release the lock of the next one
        lock = "docker_owner_lock_user_%s" % Users.query.filter_by(name="kim").first().id
        real = dc.sweep_stale
        def slow(force=False):
            cache.set(lock, "somebody else", timeout=60)       # as if ours ran out and a new request took it
            return 0
        dc.sweep_stale = slow
        go(web, stop=True); dc.sweep_stale = real
        check(cache.get(lock) == "somebody else", "an expired request doesn't release a newer request's lock")
        cache.delete(lock)
        admin.post("/api/v1/nuke", json={"all": True})

        # first start: another worker created the tables a moment earlier
        from sqlalchemy.exc import OperationalError
        calls, create = [], app.db.create_all
        def clash():
            calls.append(1)
            if len(calls) < 3:
                raise OperationalError("CREATE TABLE docker_hosts", {}, Exception("(1050, \"Table 'docker_hosts' already exists\")"))
            return create()
        app.db.create_all = clash
        dc.create_tables(app); app.db.create_all = create
        check(len(calls) == 3, "table already exists on the first start: tries again instead of stopping CTFd")
    destroy_ctfd(app)


def run_tracking():
    print("\n== NO CONTAINER IS EVER FORGOTTEN (second review) ==")
    import threading
    app = create_ctfd(enable_plugins=True)
    with app.app_context():
        admin, (web, crypto) = setup_hosts_and_chals(app, limit=2)
        from CTFd.cache import cache
        from CTFd.plugins import docker_challenges as dc
        T = dc.DockerChallengeTracker
        for i in (1, 2):
            dc.get_host(i).cooldown_sec = 0
        db.session.commit()
        gen_user(app.db, name="lea", email="lea@x.com")
        lea = login_as_user(app, name="lea")
        A = "http://127.0.0.1:2401"
        from CTFd.models import Users as _U
        T_user = _U.query.filter_by(name="lea").one().id
        go = lambda i, **k: lea.post("/api/v1/container", json=dict(id=i, **k))
        mine = lambda: [d["challenge_id"] for d in lea.get("/api/v1/docker_status").get_json()["data"]]
        on_a = lambda: fake(2401)["containers"]
        def sweep(force=False):
            cache.delete("docker_sweep_lock")
            n = dc.sweep_stale(force=force); db.session.commit()
            return n
        def due():
            T.query.update({"retry_at": 1}); db.session.commit()

        # bug 1: Docker does the work, but the answer comes too late
        times = dc.API_TIMEOUT, getattr(dc, "START_TIMEOUT", None)
        real_request = dc.do_request
        dc.do_request = lambda d, p, method="GET", data=None, headers=None, timeout=10: real_request(
            d, p, method, data, headers, 1 if method == "POST" else timeout)
        for call in ("start", "create"):
            requests.get(A + "/_slow", params={"call": call, "s": 2})
            r = go(web)
            rows = T.query.all()
            check(r.status_code == 500 and mine() == [] and len(on_a()) == 1, "%s answers too late: error for the player, container exists" % call)
            check(len(rows) == 1 and rows[0].removing == 1, "  but it is tracked, waiting for removal")
            check(sweep() == 0 and len(on_a()) == 1, "  not removed at once: Docker may still be busy with it")
            time.sleep(1.3)
            check(go(web).status_code == 200 and mine() == [web] and len(on_a()) == 2, "  the player can start again right away")
            due(); sweep()
            check(len(on_a()) == 1 and mine() == [web] and T.query.count() == 1, "  the sweep removes the lost one, not the new one")
            go(web, stop=True)
        dc.do_request = real_request

        # CTFd was stopped in the middle of a start
        T.query.delete(); db.session.add(T(user_id="1", challenge_id=web, challenge="x", host_id=1, instance_id="gone_x", timestamp=1, removing=2)); db.session.commit()
        check(sweep() == 1 and T.query.count() == 0, "a start that never finished is cleaned up")

        # Nuke All while an instance is starting
        requests.get(A + "/_slow", params={"call": "start", "s": 1.5})
        out = []
        th = threading.Thread(target=lambda: out.append(go(web))); th.start(); time.sleep(0.9)
        db.session.rollback()                        # a new request, so it sees the row
        with app.app_context():
            dc.nuke_all()
        th.join(); db.session.commit()
        check(out[0].status_code == 500 and on_a() == [] and T.query.count() == 0, "Nuke All during a start: nothing is left behind")

        # the old instance disappears while its replacement starts
        for what, target, extra in (("Revert", web, {}), ("Replace", crypto, {"replace": web})):
            dc.set_config(dc.MAX_INSTANCES_KEY, 1)
            for h in (1, 2):
                dc.get_host(h).revert_min = 0
            db.session.commit()
            for answer in (200, 500):
                go(web)
                old_id = T.query.one().id
                def gone_meanwhile(d, p, method="GET", **k):
                    r = real_request(d, p, method, **k)
                    if p.endswith("/start"):
                        def other_request():
                            with app.app_context():
                                dc.remove_many(T.query.filter_by(id=old_id).all(), 8)
                        x = threading.Thread(target=other_request); x.start(); x.join()
                        if answer == 500:
                            raise dc.DockerError("read timed out")
                    return r
                dc.do_request = gone_meanwhile
                try:
                    r = go(target, **extra); code, body = r.status_code, r.get_data(as_text=True)
                except Exception as e:
                    code, body = type(e).__name__, ""
                dc.do_request = real_request; db.session.rollback()
                check(code == answer and (answer == 200 or "Could not start container" in body and "still running" not in body),
                      "%s, old instance gone meanwhile, start %s: clean answer (%s)" % (what, "works" if answer == 200 else "fails", code))
                check(mine() == ([target] if answer == 200 else []), "  the player sees what really runs")
                dc.nuke_all()
                for p in range(30000, 30511):        # the test hosts have few ports: don't leave them reserved
                    cache.delete("docker_port_1_%d" % p); cache.delete("docker_port_2_%d" % p)
        dc.set_config(dc.MAX_INSTANCES_KEY, 2)
        check(all(e[2] == "true" for e in fake(2401)["log"] if e[0] == "delete"), "containers are removed together with their volumes")

        # a slow Docker host: lost answers must not add up to more and more containers
        def free_ports():
            for p in range(30000, 30511):
                cache.delete("docker_port_1_%d" % p); cache.delete("docker_port_2_%d" % p)
        def lost_answer(d, p, method="GET", **k):
            r = real_request(d, p, method, **k)
            if p.endswith("/start"):
                raise dc.DockerError("read timed out")
            return r
        for limit, most in ((1, 2), (3, 3)):
            dc.set_config(dc.MAX_INSTANCES_KEY, limit); free_ports()
            dc.do_request = lost_answer
            codes = [go(web).status_code for _ in range(6)]
            dc.do_request = real_request; db.session.rollback()
            check(codes == [500] * most + [429] * (6 - most) and len(on_a()) == most, "limit %d, every answer lost: at most %d containers wait for removal %s" % (limit, most, codes))
            check(go(crypto).status_code == 200, "  a challenge on another host still starts")
            check(go(crypto, stop=True).status_code == 200, "  Stop still works")
            due(); sweep()
            check(go(web).status_code == 200 and len(on_a()) == 1, "  cleaned up: the player can start again")
            r = go(web); check(r.status_code == 200 and len(on_a()) == 1, "  and revert")
            dc.nuke_all()
        # leftovers of crashed starts count too
        for i in range(3):
            db.session.add(T(user_id=str(T_user), challenge_id=web, challenge="x", host_id=1, instance_id="dead%d" % i, timestamp=int(time.time()), removing=2))
        db.session.commit()
        check(go(web).status_code == 429, "3 starts that crashed a moment ago: wait first")
        T.query.delete(); db.session.commit()

        # the player's lock: short, but renewed while the request runs
        real_times = dc.LOCK_TTL, dc.LOCK_RENEW
        check(dc.LOCK_TTL <= 30 and dc.LOCK_RENEW * 2 < dc.LOCK_TTL, "a crashed worker blocks a player for 30 s at most")
        dc.LOCK_TTL, dc.LOCK_RENEW = 2, 0.4
        key = "docker_owner_lock_user_%s" % T_user
        requests.get(A + "/_slow", params={"call": "start", "s": 5})
        out = []
        th = threading.Thread(target=lambda: out.append(go(web))); th.start(); time.sleep(4)
        check(th.is_alive() and go(web).status_code == 429, "request takes longer than the lock lives: still locked")
        th.join(); db.session.commit()
        check(out[0].status_code == 200 and cache.get(key) is None, "  released when it is done")
        cache.set(key, "crashed worker", timeout=dc.LOCK_TTL)
        check(go(web, stop=True).status_code == 429, "lock left by a crashed worker: blocked at first")
        time.sleep(2.5)
        ran_out = cache.get(key) is None
        cache.delete(key)                            # unlike Redis, the in-memory cache keeps a key that ran out
        check(ran_out and go(web, stop=True).status_code == 200, "  free again once it ran out")
        with dc.player_lock(T_user) as ok:
            cache.set(key, "newer request", timeout=5); time.sleep(1)
            check(ok and cache.get(key) == "newer request", "never renews a lock that a newer request holds")
        check(cache.get(key) == "newer request", "  or releases it")
        cache.delete(key); dc.LOCK_TTL, dc.LOCK_RENEW = real_times
        dc.set_config(dc.MAX_INSTANCES_KEY, 2); free_ports()

        # bug 2: host deleted while a container on it can't be removed
        go(web)
        c = Challenges.query.filter_by(id=web).first(); c.docker_host_id = 2; db.session.commit()
        post = lambda a: admin.post("/admin/docker_config?id=1", data={"nonce": nonce(admin), "action": a})
        requests.get(A + "/_nodelete", params={"n": 1})
        r = post("delete"); db.session.commit()
        check("Host not deleted" in r.get_data(as_text=True) and "Delete anyway" in r.get_data(as_text=True), "host with a container that can't be removed: not deleted, admin is told")
        check(dc.get_host(1) is not None and T.query.count() == 1, "  host and row are still there")
        check(dc.get_host(1) is not None and post("delete").status_code == 302 and on_a() == [] and dc.get_host(1) is None and T.query.count() == 0, "  Docker works again: container, row and host are gone")
        t = T(user_id="1", challenge_id=web, challenge="x", host_id=99, instance_id="abc", timestamp=1); db.session.add(t); db.session.commit()
        check(dc.remove_many([t], 3) == (0, 1) and T.query.count() == 1, "host missing: reported as failed, not as removed")
        check("deleted host" in admin.get("/admin/docker_status").get_data(as_text=True), "  the admin sees it")
        check(admin.post("/api/v1/nuke", json={"container": "abc"}).get_json() is True and T.query.count() == 0, "  and can drop it")

        # bug 3: 50 containers that can't be removed must not block number 51
        for i in range(51):
            db.session.add(T(user_id="1", challenge_id=web, challenge="x", host_id=2, instance_id="c%02d" % i, timestamp=1, expires=10 + i, removing=0))
        db.session.commit()
        asked, real_delete = [], dc.delete_container
        dc.delete_container = lambda host, i, timeout=10: asked.append(i) or i == "c50"
        sweep(); check(len(asked) == 50 and T.query.count() == 51, "50 removals fail in the first sweep")
        asked.clear(); sweep()
        check("c50" in asked and T.query.filter_by(instance_id="c50").count() == 0, "the second sweep gets to number 51")
        asked.clear(); sweep(); check(asked == [], "the failed ones wait before the next try")
        due(); asked.clear(); sweep()
        t = T.query.first()
        check(len(asked) == 50 and getattr(t, "tries", 0) == 2 and t.retry_at > time.time() + 90, "then they are tried again, and wait longer")
        dc.delete_container = real_delete
        due(); sweep(); check(T.query.count() == 0, "Docker works again: all are cleaned up")
    destroy_ctfd(app)


def run_same_time():
    print("\n== TWO REQUESTS AT THE SAME TIME (third review) ==")
    import threading
    app = create_ctfd(enable_plugins=True, user_mode="teams")
    with app.app_context():
        admin, (web, crypto) = setup_hosts_and_chals(app, limit=1)
        from CTFd.cache import cache
        from CTFd.models import Solves, Teams, Users
        from CTFd.plugins import docker_challenges as dc
        T = dc.DockerChallengeTracker
        for i in (1, 2):
            dc.get_host(i).cooldown_sec = 0
            dc.get_host(i).revert_min = 0
        db.session.commit()
        for n in ("kai", "mio"):
            gen_user(app.db, name=n, email=n + "@x.com")
        team = gen_team(app.db, name="pair", email="pair@x.com", member_count=0)
        uid, mate, tid = Users.query.filter_by(name="kai").one().id, Users.query.filter_by(name="mio").one().id, team.id
        for u in (uid, mate):
            Users.query.filter_by(id=u).update({"team_id": tid})
        db.session.commit()
        one, two = login_as_user(app, name="kai"), login_as_user(app, name="kai")     # two tabs
        go = lambda c, i, **k: c.post("/api/v1/container", json=dict(id=i, **k))
        def mine():
            db.session.rollback()
            return sorted(t.challenge_id for t in T.query.filter_by(removing=0).all())
        def meanwhile(f):
            def run():
                with app.app_context():
                    f(); db.session.remove()
            t = threading.Thread(target=run); t.start(); t.join()
        def clean():
            db.session.rollback(); dc.nuke_all(); Solves.query.delete(); db.session.commit()
            for p in range(30000, 30511):
                cache.delete("docker_port_1_%d" % p); cache.delete("docker_port_2_%d" % p)

        # 1: tab two has read the database, then tab one starts an instance, then tab two gets the lock
        real_lock, out = dc.player_lock, []
        def late_lock(user_id):
            dc.player_lock = real_lock
            meanwhile(lambda: out.append(go(one, web).status_code))
            return real_lock(user_id)
        dc.player_lock = late_lock
        r = go(two, crypto)
        check(out == [200] and r.status_code == 403 and mine() == [web], "limit 1, Start in two tabs: only one runs (%s, %s)" % (out, r.status_code))
        clean()

        # 2: rows that another request removes while we go through them
        def two_rows(expires):
            clean()
            for i, c in enumerate((web, crypto)):
                db.session.add(T(user_id=str(uid), challenge_id=c, challenge="x", host_id=1, instance_id="g%d" % i, ports="1", timestamp=1, revert_time=1, expires=expires, removing=0))
            db.session.commit()
        real_delete, real_alive = dc.delete_container, dc.container_alive
        def others_go(host, i, timeout=10):
            meanwhile(lambda: (T.query.filter(T.instance_id != i).delete(), db.session.commit()))
            return True
        def ask(f):
            try:
                return f().status_code
            except Exception as e:
                return type(e).__name__
        dc.delete_container = others_go
        two_rows(2000000000)
        got = ask(lambda: one.get("/api/v1/docker_status"))
        check(got == 200 and mine() == [], "two dead instances, one removed meanwhile: clean answer (%s)" % got)
        two_rows(2); cache.set("docker_sweep_lock", 1, timeout=60); dc.container_alive = lambda h, i: True
        got = ask(lambda: go(one, web, stop=True))
        check(got == 403 and mine() == [], "two expired instances, one removed meanwhile: clean answer (%s)" % got)
        dc.delete_container, dc.container_alive = real_delete, real_alive

        # 3: Redis fails right after the lock was taken
        backend = cache.cache
        client = getattr(backend, "_write_client", None)
        if client is not None:
            real_expire = client.expire
            def broken(*a, **k):
                raise ConnectionError("Redis is gone for a moment")
            client.expire = broken
            try:
                dc.take_lock("test_lock", "me", 30) if hasattr(dc, "take_lock") else cache.add("test_lock", "me", timeout=30)
            except ConnectionError:
                pass
            client.expire = real_expire
            prefix = backend.key_prefix() if callable(backend.key_prefix) else backend.key_prefix
            check(0 < client.ttl((prefix or "") + "test_lock") <= 30, "the lock always has an end")
            check(not dc.take_lock("test_lock", "other", 30) if hasattr(dc, "take_lock") else False, "  and nobody else gets it before")
            cache.delete("test_lock")

        # 4: a teammate solves the challenge just before the new instance is in the database
        real_reserve = dc.reserve_ports
        def solve_now(*a, **k):
            dc.reserve_ports = real_reserve
            def solve():
                db.session.add(Solves(user_id=mate, team_id=tid, challenge_id=web, ip="1.1.1.1", provided="x")); db.session.commit()
                dc.remove_many(T.query.filter_by(challenge_id=web, team_id=str(tid)).all(), 8)
            meanwhile(solve)
            return real_reserve(*a, **k)
        for what, before, extra, left in (("Start", None, {}, []), ("Revert", web, {}, []), ("Replace", crypto, {"replace": crypto}, [crypto])):
            clean()
            if before:
                go(one, before)
            dc.reserve_ports = solve_now
            r = go(one, web, **extra)
            check(r.status_code == 403 and "was solved while" in r.get_data(as_text=True) and mine() == left,
                  "%s while a teammate solves: the new instance goes%s (%s)" % (what, ", the other challenge keeps running" if left else "", r.status_code))
            check(fake(2401)["containers"] == [], "  nothing left on the server")
        check(go(one, crypto, stop=True).status_code == 200 and go(one, web).status_code == 200 and mine() == [web], "a challenge that was solved before can still be started")
        clean()

        # fourth review, 1: Redis fails while the sweep or a port is locked
        if client is not None:
            ttl = lambda k: client.ttl((prefix or "") + k)
            for what, key, call in (("sweep", "docker_sweep_lock", dc.sweep_stale),
                                    ("port", "docker_port_1_30000", lambda: dc.reserve_ports(dc.get_host(1), 1, set(range(30001, 30011))))):
                cache.delete(key); client.expire = broken
                try:
                    call()
                except ConnectionError:
                    pass
                client.expire = real_expire
                check(0 < ttl(key) <= 120, "Redis fails: the %s lock still has an end (%s)" % (what, ttl(key)))
                cache.delete(key)

        # fourth review, 3: a player starts an instance while the admin deletes its host
        Challenges.query.filter_by(id=web).one().docker_host_id = 2; db.session.commit()
        real_many = dc.remove_many
        def add_row(name):
            db.session.add(T(user_id=str(uid), challenge_id=web, challenge="x", host_id=1, instance_id=name, ports="1", timestamp=int(time.time()), revert_time=1, removing=dc.STARTING)); db.session.commit()
        def start_meanwhile(entries, timeout):
            dc.remove_many = real_many
            result = real_many(entries, timeout)
            meanwhile(lambda: add_row("new"))
            return result
        drop = lambda a: admin.post("/admin/docker_config?id=1", data={"nonce": nonce(admin), "action": a})
        for had in (0, 1):
            clean()
            if had:
                add_row("gone"); T.query.update({"removing": 0}); db.session.commit()
            dc.remove_many = start_meanwhile
            r = drop("delete"); db.session.rollback()
            check(r.status_code == 200 and "Host not deleted" in r.get_data(as_text=True) and dc.get_host(1) is not None and [t.instance_id for t in T.query.all()] == ["new"],
                  "host deleted while an instance starts (%d before): refused, the new one is still known" % had)
            if dc.get_host(1) is None:
                break
        dc.remove_many = real_many
        if dc.get_host(1) is not None:
            check(drop("delete_anyway").status_code == 302 and T.query.count() == 0, "  \"Delete anyway\" still works")

        # fourth review, 2: a challenge is deleted while another request removes one of its instances
        T.query.delete(); db.session.commit()
        for i in range(2):
            db.session.add(T(user_id=str(uid), challenge_id=crypto, challenge="x", host_id=2, instance_id="d%d" % i, ports="1", timestamp=1, revert_time=1, removing=0))
        db.session.commit()
        def others_go_once(host, i, timeout=10):
            if i == "d0":
                meanwhile(lambda: (T.query.filter_by(instance_id="d1").delete(), db.session.commit()))
            return True
        dc.delete_container = others_go_once
        got = ask(lambda: admin.delete("/api/v1/challenges/%d" % crypto, json={})); db.session.rollback()
        dc.delete_container = real_delete
        check(got == 200 and Challenges.query.filter_by(id=crypto).count() == 0 and T.query.count() == 0, "challenge deleted while one of its instances disappears: works (%s)" % got)

        # 5: the picture in the popup fits the message
        js = open(os.path.join(os.path.dirname(dc.__file__), "assets", "view.js"), encoding="utf-8").read()
        f = js[js.index("function docker_meme_for"):]
        check(f.index('"could not start"') < f.index('"still running"'), "failed start: error picture, also if it says what is still running")
    destroy_ctfd(app)


def run_robustness():
    print("\n== ROBUSTNESS (port clash retry, reservations, global sweep, lock) ==")
    import threading
    app = create_ctfd(enable_plugins=True)
    with app.app_context():
        admin, (web, crypto) = setup_hosts_and_chals(app)
        from CTFd.cache import cache
        from CTFd.models import Users
        from CTFd.plugins import docker_challenges as dc
        for n in ("carol", "dave", "erin"):
            gen_user(app.db, name=n, email=n + "@x.com")
        carol, dave, erin = (login_as_user(app, name=n) for n in ("carol", "dave", "erin"))
        uid = lambda n: Users.query.filter_by(name=n).first().id
        A = "http://127.0.0.1:2401"
        def set_range(lo, hi):
            h = dc.get_host(1); h.port_min, h.port_max = lo, hi; db.session.commit()
        set_range(30000, 30500)   # realistic-ish range for these tests

        # 1. Docker says "port already allocated" twice -> plugin retries with NEW ports, 3rd works
        requests.get(A + "/_fail", params={"kind": "port", "n": 2})
        r = carol.post("/api/v1/container", json={"id": web})
        starts = requests.get(A + "/_starts").json()
        check(r.status_code == 200, "port clash x2 -> still started on 3rd try (%s)" % r.status_code)
        check(len(starts) == 3 and len(set(starts)) == 3, "3 attempts, 3 different ports %s" % starts)
        check(len(fake(2401)["containers"]) == 1, "failed attempts cleaned up, 1 container left")
        carol.post("/api/v1/container", json={"id": web, "stop": True})

        # 2. clash on every attempt -> clean error after 3 tries, nothing left behind
        cache.delete("docker_cooldown_user_%s_%s" % (uid("carol"), web))
        requests.get(A + "/_fail", params={"kind": "port", "n": 3})
        r = carol.post("/api/v1/container", json={"id": web})
        check(r.status_code == 500 and "port is already allocated" in r.get_data(as_text=True),
              "port clash x3 -> clean error (%s)" % r.status_code)
        check(len(requests.get(A + "/_starts").json()) == 3, "gave up after exactly 3 attempts")
        check(len(fake(2401)["containers"]) == 0, "no container left after giving up")

        # 3. a NON-port error is not retried
        requests.get(A + "/_fail", params={"kind": "other", "n": 1})
        r = carol.post("/api/v1/container", json={"id": web})
        check(r.status_code == 500 and len(requests.get(A + "/_starts").json()) == 1,
              "non-port error -> no retry (1 attempt)")

        # 4. port reservations: parallel picks never collide, range exhaustion is reported
        set_range(30900, 30904)   # only 5 ports
        picks, errs = [], []
        def pick():
            with app.app_context():
                try:
                    picks.extend(dc.reserve_ports(dc.get_host(1), 1, set()))
                except Exception as e:
                    errs.append(repr(e))
        ths = [threading.Thread(target=pick) for _ in range(5)]
        [t.start() for t in ths]; [t.join() for t in ths]
        check(sorted(picks) == list(range(30900, 30905)) and not errs,
              "5 parallel picks -> 5 different ports %s %s" % (sorted(picks), errs))
        try:
            dc.reserve_ports(dc.get_host(1), 1, set()); check(False, "6th pick should fail")
        except dc.DockerError as e:
            check("No free ports" in str(e), "6th pick (range full of reservations) -> 'No free ports'")
        set_range(30000, 30500)

        # 5. GLOBAL sweep: dave's 3h-old container is removed when ERIN opens a challenge
        cache.delete("docker_sweep_lock")
        r = dave.post("/api/v1/container", json={"id": web})
        check(r.status_code == 200 and len(fake(2401)["containers"]) == 1, "dave starts Web")
        age_trackers(app, 3 * 3600)
        cache.delete("docker_sweep_lock")
        erin.get("/api/v1/docker_status")
        check(len(fake(2401)["containers"]) == 0, "erin's page view swept dave's 3h-old container off the host")
        check(dave.get("/api/v1/docker_status").get_json()["data"] == [], "dave's tracker row is gone")

        # 6. sweep is rate-limited: a 2nd stale one inside the same minute waits...
        r = dave.post("/api/v1/container", json={"id": web})
        age_trackers(app, 3 * 3600)
        erin.get("/api/v1/docker_status")
        check(len(fake(2401)["containers"]) == 1, "sweep runs at most once a minute (stale one still there)")
        # ...but the admin Docker Status page always sweeps
        admin.get("/admin/docker_status")
        check(len(fake(2401)["containers"]) == 0, "admin Docker Status page forces a sweep")

        # 7. a fresh container is NOT swept
        cache.delete("docker_cooldown_user_%s_%s" % (uid("dave"), web))
        dave.post("/api/v1/container", json={"id": web})
        cache.delete("docker_sweep_lock")
        admin.get("/admin/docker_status")
        check(len(fake(2401)["containers"]) == 1, "fresh container survives the sweep")
        admin.post("/api/v1/nuke", json={"all": True})

        # 8. per-player lock: while a request is running, a 2nd one gets 429
        lock = "docker_owner_lock_user_%s" % uid("erin")
        cache.add(lock, 1, timeout=60)
        r = erin.post("/api/v1/container", json={"id": web})
        check(r.status_code == 429 and "still running" in r.get_data(as_text=True), "double click -> 429 while 1st runs")
        cache.delete(lock)
        r = erin.post("/api/v1/container", json={"id": web})
        check(r.status_code == 200, "after the 1st finishes, start works")
        check(cache.get(lock) is None, "lock released after request (also on success)")
        r = erin.post("/api/v1/container", json={"id": crypto})
        check(r.status_code == 403 and cache.get(lock) is None, "lock released after an error response too")
        admin.post("/api/v1/nuke", json={"all": True})
    destroy_ctfd(app)


def run_dead_instances():
    print("\n== DEAD INSTANCES (crashed / OOM-killed / removed by hand) ==")
    app = create_ctfd(enable_plugins=True)
    with app.app_context():
        admin, (web, crypto) = setup_hosts_and_chals(app)
        from CTFd.plugins import docker_challenges as dc
        h = dc.get_host(1); h.port_min, h.port_max = 30000, 30500; db.session.commit()
        gen_user(app.db, name="frank", email="frank@x.com")
        frank = login_as_user(app, name="frank")
        A = "http://127.0.0.1:2401"

        # 1. container gets OOM-killed -> page shows Start again, no Stop needed, no cooldown
        r = frank.post("/api/v1/container", json={"id": web})
        check(r.status_code == 200, "frank starts Web")
        cid = frank.get("/api/v1/docker_status").get_json()["data"][0]["instance_id"]
        requests.get(A + "/_kill", params={"id": cid})
        st = frank.get("/api/v1/docker_status").get_json()["data"]
        check(st == [], "after OOM kill, opening the challenge shows no instance (Start button)")
        check(cid not in [c["Id"] for c in fake(2401)["containers"]], "the dead container is removed from the host")
        r = frank.post("/api/v1/container", json={"id": web})
        check(r.status_code == 200, "frank can Start again immediately (no 5-min revert wait, no cooldown) -> %s" % r.status_code)

        # 2. dead instance doesn't block starting a DIFFERENT challenge
        cid = frank.get("/api/v1/docker_status").get_json()["data"][0]["instance_id"]
        requests.get(A + "/_kill", params={"id": cid})
        r = frank.post("/api/v1/container", json={"id": crypto})   # no page view in between
        check(r.status_code == 200, "dead Web instance doesn't block starting Crypto -> %s %s" % (r.status_code, r.get_data(as_text=True)[:80]))
        st = frank.get("/api/v1/docker_status").get_json()["data"]
        check(len(st) == 1 and st[0]["challenge_id"] == crypto, "only the live Crypto instance is listed")

        # 3. container removed by hand on the server (404) -> also cleaned up
        cid = st[0]["instance_id"]
        requests.delete("https://127.0.0.1:2402/containers/%s?force=true" % cid,
                        cert=(f"{CERTS}/cert.pem", f"{CERTS}/key.pem"), verify=f"{CERTS}/ca.pem")
        check(frank.get("/api/v1/docker_status").get_json()["data"] == [], "container deleted by hand -> instance forgotten")

        # 4. host unreachable -> we can't tell, so the instance is KEPT (not wrongly dropped)
        r = frank.post("/api/v1/container", json={"id": web})
        h = dc.get_host(1); real = h.hostname; h.hostname = "127.0.0.1:2499"; db.session.commit()
        st = frank.get("/api/v1/docker_status").get_json()["data"]
        check(len(st) == 1, "host unreachable -> instance kept (no false 'dead')")
        h = dc.get_host(1); h.hostname = real; db.session.commit()

        # 4b. Docker answers 500 once while listing containers -> retried, start still works
        frank.post("/api/v1/container", json={"id": web, "stop": True})
        from CTFd.cache import cache
        from CTFd.models import Users
        cache.delete("docker_cooldown_user_%s_%s" % (Users.query.filter_by(name="frank").first().id, web))
        requests.get(A + "/_break", params={"n": 1})
        r = frank.post("/api/v1/container", json={"id": web})
        check(r.status_code == 200, "Docker error once -> retried, start OK (%s)" % r.status_code)
        # 4c. keeps failing -> clean message, not a crash
        frank.post("/api/v1/container", json={"id": web, "stop": True})
        cache.delete("docker_cooldown_user_%s_%s" % (Users.query.filter_by(name="frank").first().id, web))
        requests.get(A + "/_break", params={"n": 5})
        r = frank.post("/api/v1/container", json={"id": web})
        body = r.get_data(as_text=True)
        check(r.status_code == 500 and "Could not start container" in body and "returned an error" in body,
              "Docker keeps failing -> clean error message, not a crash (%s)" % body[:90].replace("\n", " "))
        requests.get(A + "/_break", params={"n": 0})
        r = frank.post("/api/v1/container", json={"id": web})
        st = frank.get("/api/v1/docker_status").get_json()["data"]

        # 5. a healthy running container is never touched
        st2 = frank.get("/api/v1/docker_status").get_json()["data"]
        check(len(st2) == 1 and st2[0]["instance_id"] == st[0]["instance_id"], "healthy instance untouched")
        admin.post("/api/v1/nuke", json={"all": True})
    destroy_ctfd(app)


def run_time_settings():
    print("\n== TIME SETTINGS PER HOST (lifetime / revert / cooldown) + DB upgrade ==")
    app = create_ctfd(enable_plugins=True)
    with app.app_context():
        admin, (web, crypto) = setup_hosts_and_chals(app)
        from CTFd.cache import cache
        from CTFd.models import Users
        from CTFd.plugins import docker_challenges as dc
        from sqlalchemy import inspect, text
        gen_user(app.db, name="gina", email="gina@x.com")
        gina = login_as_user(app, name="gina")
        gid = Users.query.filter_by(name="gina").first().id

        def save_host1(**times):
            data = {"nonce": nonce(admin), "action": "save", "name": "web-srv", "hostname": "127.0.0.1:2401",
                    "public_host": "chal1.example.com", "tls_enabled": "False", "port_min": "30000",
                    "port_max": "30500", "mem_limit_mb": "256", "cpu_limit": "0.5", "pids_limit": "256",
                    "repositories": ["ctf/web1", "ctf/crypto1"]}
            data.update({k: str(v) for k, v in times.items()})
            return admin.post("/admin/docker_config?id=1", data=data)

        def host1():
            db.session.expire_all(); return dc.get_host(1)

        def tracker():
            db.session.expire_all()
            return dc.DockerChallengeTracker.query.filter_by(user_id=str(gid)).first()

        # 1. defaults when the form doesn't send the new fields (old form / API)
        h = host1()
        check((h.lifetime_min, h.revert_min, h.cooldown_sec) == (120, 5, 30),
              "hosts saved without the new fields get defaults 120 min / 5 min / 30 s (%s)" % ((h.lifetime_min, h.revert_min, h.cooldown_sec),))
        body = admin.get("/admin/docker_config?id=1").get_data(as_text=True)
        check('name="lifetime_min"' in body and 'name="revert_min"' in body and 'name="cooldown_sec"' in body,
              "Docker Config page shows the 3 new boxes")

        # 2. set by hand: 10 min lifetime, 1 min revert, no cooldown
        r = save_host1(lifetime_min=10, revert_min=1, cooldown_sec=0)
        h = host1()
        check(r.status_code == 302 and (h.lifetime_min, h.revert_min, h.cooldown_sec) == (10, 1, 0), "save 10 min / 1 min / 0 s")
        # blank box keeps the current value (not 'no limit')
        save_host1(lifetime_min="", revert_min=1, cooldown_sec=0)
        check(host1().lifetime_min == 10, "blank lifetime box keeps 10 (doesn't silently become 'no limit')")

        # 3. validation
        r = save_host1(lifetime_min=5, revert_min=5, cooldown_sec=0)
        check("must be shorter" in r.get_data(as_text=True) and host1().lifetime_min == 10, "revert >= lifetime rejected")
        r = save_host1(lifetime_min=-1, revert_min=1, cooldown_sec=0)
        check("be negative" in r.get_data(as_text=True) and host1().lifetime_min == 10, "negative time rejected")
        r = save_host1(lifetime_min="abc", revert_min=1, cooldown_sec=0)
        check("whole numbers" in r.get_data(as_text=True), "non-number rejected")

        # 4. a new instance uses the host's settings
        t0 = int(time.time())
        r = gina.post("/api/v1/container", json={"id": web})
        st = gina.get("/api/v1/docker_status").get_json()["data"][0]
        tr = tracker()
        check(r.status_code == 200 and abs(tr.expires - (t0 + 600)) <= 3, "instance expires 10 min after start (%s)" % (tr.expires - t0))
        check(abs(st["revert_time"] - (t0 + 60)) <= 3, "revert unlocks after 1 min")
        check("expires" not in st, "players do NOT get the expiry time from the API")
        page = gina.get("/plugins/docker_challenges/assets/view.js").get_data(as_text=True)
        check("expir" not in page.lower(), "player page has no expiry countdown")
        body = admin.get("/admin/docker_status").get_data(as_text=True)
        check("Expires" in body, "admin Docker Status still shows Expires")
        r = gina.post("/api/v1/container", json={"id": web})
        check(r.status_code == 403 and "Revert unlocks 1 min" in r.get_data(as_text=True), "revert blocked in the 1st minute, message says 1 min")
        age_trackers(app, 61)
        r = gina.post("/api/v1/container", json={"id": web})
        check(r.status_code == 200, "revert allowed after 1 min")
        # cooldown 0: stop then start straight away
        gina.post("/api/v1/container", json={"id": web, "stop": True})
        r = gina.post("/api/v1/container", json={"id": web})
        check(r.status_code == 200, "cooldown 0 -> Start right after Stop works")

        # 5. changing the host doesn't touch running instances
        before = tracker().expires
        save_host1(lifetime_min=60, revert_min=1, cooldown_sec=0)
        after = tracker().expires
        check(before == after, "running instance keeps its old expiry after the host setting changes")

        # 6. expiry is enforced by the sweep
        age_trackers(app, 601)
        admin.get("/admin/docker_status")
        check(gina.get("/api/v1/docker_status").get_json()["data"] == [] and len(fake(2401)["containers"]) == 0,
              "expired instance removed by the sweep")

        # 7. lifetime 0 = no limit: never swept, even after 10 h
        save_host1(lifetime_min=0, revert_min=1, cooldown_sec=0)
        cache.delete("docker_cooldown_user_%s_%s" % (gid, web))
        r = gina.post("/api/v1/container", json={"id": web})
        check(r.status_code == 200 and tracker().expires is None, "lifetime 0 -> no expiry")
        age_trackers(app, 10 * 3600)
        admin.get("/admin/docker_status")
        check(len(gina.get("/api/v1/docker_status").get_json()["data"]) == 1, "no-limit instance survives 10 h")
        body = admin.get("/admin/docker_status").get_data(as_text=True)
        check(">never<" in body, "Docker Status shows Expires = never")

        # 8. cooldown setting is used
        save_host1(lifetime_min=120, revert_min=1, cooldown_sec=45)
        gina.post("/api/v1/container", json={"id": web, "stop": True})
        r = gina.post("/api/v1/container", json={"id": web})
        check(r.status_code == 403 and ("wait 45" in r.get_data(as_text=True) or "wait 44" in r.get_data(as_text=True)),
              "cooldown 45 s after Stop")
        admin.post("/api/v1/nuke", json={"all": True})

        # 9. UPGRADE: a database from before this version (no new columns) is fixed on startup
        db.session.rollback()                        # MariaDB can't change a table that a session still reads
        with db.engine.begin() as conn:
            if db.engine.dialect.name == "sqlite":       # MariaDB drops the index with the column
                conn.execute(text("DROP INDEX IF EXISTS ix_docker_host_tracker_expires"))
            conn.execute(text("ALTER TABLE docker_host_tracker DROP COLUMN expires"))
            conn.execute(text("ALTER TABLE docker_host_tracker DROP COLUMN removing"))
            conn.execute(text("ALTER TABLE docker_host_tracker DROP COLUMN tries"))
            conn.execute(text("ALTER TABLE docker_host_tracker DROP COLUMN retry_at"))
            for c in ("lifetime_min", "revert_min", "cooldown_sec"):
                conn.execute(text("ALTER TABLE docker_hosts DROP COLUMN %s" % c))
            conn.execute(text("INSERT INTO docker_host_tracker (user_id, docker_image, timestamp, revert_time, instance_id, ports, host, host_id, challenge_id, challenge) "
                              "VALUES ('999', 'ctf/web1:latest', 1000000, 1000300, 'legacy', '30001', 'chal1', 1, 1, 'old')"))
        cols = {c["name"] for c in inspect(db.engine).get_columns("docker_hosts")}
        check("lifetime_min" not in cols, "(setup) old-style tables without the new columns")
        dc.migrate_columns()
        db.session.expire_all()
        insp = inspect(db.engine)
        hcols = {c["name"] for c in insp.get_columns("docker_hosts")}
        tcols = {c["name"] for c in insp.get_columns("docker_host_tracker")}
        check({"lifetime_min", "revert_min", "cooldown_sec"} <= hcols and {"expires", "removing", "tries", "retry_at"} <= tcols, "migration adds the missing columns")
        with db.engine.connect() as conn:
            row = conn.execute(text("SELECT expires FROM docker_host_tracker WHERE instance_id='legacy'")).fetchone()
            hv = conn.execute(text("SELECT lifetime_min, revert_min, cooldown_sec FROM docker_hosts WHERE id=1")).fetchone()
        check(row[0] == 1000000 + 7200, "already-running instances get the old 2 h lifetime")
        check(tuple(hv) == (120, 5, 30), "existing hosts get the defaults %s" % (tuple(hv),))
        dc.migrate_columns()
        check(True, "running the migration again is harmless")
        r = admin.get("/admin/docker_config?id=1")
        check(r.status_code == 200, "Docker Config page works after the upgrade")
    destroy_ctfd(app)


def run_memes():
    print("\n== POPUP IMAGES ==")
    app = create_ctfd(enable_plugins=True)
    with app.app_context():
        gen_user(app.db, name="hank", email="hank@x.com")
        hank = login_as_user(app, name="hank")
        from CTFd.plugins import docker_challenges as dc
        d = dc.MEME_DIR
        made = []
        import shutil, tempfile
        aside = tempfile.mkdtemp()          # real memes shipped with the plugin: move away during the test
        real = [f for f in os.listdir(d) if f.split(".")[-1] in dc.MEME_EXTS]
        for f in real:
            shutil.move(os.path.join(d, f), os.path.join(aside, f))
        try:
            r = hank.get("/api/v1/docker_memes")
            check(r.status_code == 200 and r.get_json()["data"] == {"solved_list": []}, "no images -> empty list (plain popups)")
            for name in ("cooldown.png", "started.webp", "evil.png", "error.txt"):
                open(os.path.join(d, name), "wb").write(b"x"); made.append(name)
            data = hank.get("/api/v1/docker_memes").get_json()["data"]
            check(set(data) == {"cooldown", "started", "solved_list"}, "only known popup names + image types are listed %s" % sorted(data))
            check(data["cooldown"].startswith("/plugins/docker_challenges/assets/memes/cooldown.png?v="), "URL with cache-buster")
            r = hank.get(data["cooldown"].split("?")[0])
            check(r.status_code == 200 and r.data == b"x", "image file is served to players")
            # correct-flag memes: solved + solved-N, random pick happens in the theme
            for name in ("solved.png", "solved-1.jpg", "solved-3.webp", "solved-21.png", "solved-x.png", "solved-2.txt"):
                open(os.path.join(d, name), "wb").write(b"x"); made.append(name)
            data = hank.get("/api/v1/docker_memes").get_json()["data"]
            names = [u.split("/")[-1].split("?")[0] for u in data["solved_list"]]
            check(names == ["solved.png", "solved-1.jpg", "solved-3.webp"], "solved_list = solved + solved-1..20 images only %s" % names)
            check(data.get("solved", "").startswith("/plugins/docker_challenges/assets/memes/solved.png?v="), "solved also listed as a single popup image")
            check(hank.get(data["solved_list"][1].split("?")[0]).status_code == 200, "solved meme file is served")
            anon = app.test_client()
            check(anon.get("/api/v1/docker_memes").status_code in (302, 403), "not logged in -> no list")
        finally:
            for name in made:
                os.remove(os.path.join(d, name))
            for f in real:
                shutil.move(os.path.join(aside, f), os.path.join(d, f))
    destroy_ctfd(app)


if __name__ == "__main__":
    run_users_mode()
    run_teams_mode()
    run_limit()
    run_removal()
    run_tracking()
    run_same_time()
    run_robustness()
    run_dead_instances()
    run_time_settings()
    run_memes()
    print("\nRESULT: %d passed, %d failed" % (OK, FAIL))
