# AUCC27 CTF

Everything to run the on-site CTF on **21 February 2027**: 100 players, 25 teams of 4.

| Folder | What |
|---|---|
| [ctf-infra/](ctf-infra/) | Server setup, guides, backups, event-day emergencies. Start with its README |
| [CTFd-Docker-Challenges/](CTFd-Docker-Challenges/) | CTFd plugin: every player can start their own challenge instances |
| [load-tests/](load-tests/) | Tests for the website and the challenge servers |

## Plan

| | |
|---|---|
| Website | 1 server, 4 CPU / 8 GB, 4 CTFd workers |
| Challenge servers | 3 servers, 6 CPU / 12 GB each |
| Challenges | 40, of which 18 with an instance (6 per server) |
| Instances | up to 3 per player, 256 MB limit each. Challenge authors: about 80 MB or less on average |

## Install on a server

```bash
sudo mkdir -p /opt/ctf && cd /opt/ctf
sudo git clone https://github.com/nit-bt/aucc27-ctf.git
sudo /opt/ctf/aucc27-ctf/install.sh
```

Then follow [ctf-infra/README.md](ctf-infra/README.md). The guides there keep their paths (`/opt/ctf/ctf-infra`, `/opt/ctf/CTFd-Docker-Challenges`):
`install.sh` links them. Where a guide says to clone or pull one of the two old repos, use this one instead:
`sudo git -C /opt/ctf/aucc27-ctf pull`.

## Before the event

- [ ] Press Start with many players on the 3 real servers
- [ ] Measure every real challenge with `chaltest.py run --images`
- [ ] 100 players for 1 to 2 hours
- [ ] Restore a backup, restart the services
- [ ] Alerts ([ctfc-monitor](https://github.com/nit-bt/ctfc-monitor)) and a second place for backups
- [ ] Short test on the school Wi-Fi

## Rules

Never commit certificates, keys, `.env`, backups, flags or test results.

The plugin is based on [offsecginger/CTFd-Docker-Challenges](https://github.com/offsecginger/CTFd-Docker-Challenges) (GPL-3.0, see its [LICENSE](CTFd-Docker-Challenges/LICENSE)).
