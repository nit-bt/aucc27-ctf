# Load tests

Only on a test site, **never during an event**, and only against servers you run yourself. Python 3, no extra packages.
Results show how much the servers can take: don't publish them before the event.

## Website: `stress.py`

Fake players log in, open challenges, download, send flags and look at the scoreboard. In stages: 10, 25, 50, 75, 100, 125 players.

```bash
# on the platform server, for the whole test
sudo python3 stress.py record platform --link 200

# on another computer (Windows: python, and $env:CTFD_TOKEN="...")
export CTFD_TOKEN=ctfd_xxx
python3 stress.py run --url https://SITE --out full

# copy platform.csv over, then
python3 stress.py report full platform.csv
```

- `--connect SERVER-IP --insecure`: straight to the server instead of through Cloudflare. Allow your address in `EXTRA=` first (`harden-platform.sh`).
- `--bruteforce --phases 125:120 --spam-rate 0.2`: 125 players spam flags while 12 play normally.
- `--chal ID`: also start Docker instances. Still 1 per team, not 3 per player.
- Run was cut off? `python3 stress.py cleanup --url https://SITE`

## Challenge server: `chaltest.py`

How many instances fit on one server? Runs on the server itself, no CTFd needed. About 60 minutes.

```bash
sudo python3 chaltest.py plan                              # stand-ins of 10, 20, 50, 100, 256 MB, a mix, and traffic
sudo python3 chaltest.py run --images ctf/web-a,ctf/pwn-b  # your real challenge images
```

The instances are only reachable from the server itself and are removed at the end.
