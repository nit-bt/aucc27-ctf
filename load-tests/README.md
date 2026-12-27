# Load tests

Only on a test site, **never during an event**, and only against servers you run yourself. Python 3, no extra packages.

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
- `--chal all`: also start Docker instances, see below.
- Run was cut off? `python3 stress.py cleanup --url https://SITE`

## Website and instances together: `stress.py run --chal all`

The full rehearsal. Every player opens 3 instances of their own, uses them, and now and then closes one and opens another.
100 players = 300 instances. You need: the plugin from this repo, the real challenges, and all challenge servers.

```bash
# on the platform and on EVERY challenge server, each with its own name
sudo python3 stress.py record platform --link 200
sudo python3 stress.py record chal-1 --link 200

# on another computer. Start small:
python3 stress.py run --url https://SITE --chal all --phases 10 --out small
# then the real one: up to 100 players, the last step for 2 hours
python3 stress.py run --url https://SITE --chal all --phases 10,25,50,75,100:7200 --out rehearsal

python3 stress.py report rehearsal platform.csv chal-1.csv chal-2.csv chal-3.csv
```

After each step it checks every instance: is it still running, can it be reached, and how many are on each server?

- `--chal 3,7,9`: only these challenges
- `--per-player 3`: at most the limit on the Docker Config page
- `--start-over 60`: new instances are opened over 60 seconds. `0` = everyone presses Start at the same moment
- `--swap 600`: every player swaps one instance every 10 minutes. Keep it well below the lifetime of an instance, or old ones count as "stopped by themselves"
- `--cooldown 30`: the same as on the Docker Config page

The fake players pick challenges at random and don't solve them. Real players like some challenges more than others, so one server can get more than its share.

## Challenge server: `chaltest.py`

How many instances fit on one server? Runs on the server itself, no CTFd needed. About 60 minutes.

```bash
sudo python3 chaltest.py plan                              # stand-ins of 10, 20, 50, 100, 256 MB, a mix, and traffic
sudo python3 chaltest.py run --images ctf/web-a,ctf/pwn-b  # your real challenge images
```

The instances are only reachable from the server itself and are removed at the end.
