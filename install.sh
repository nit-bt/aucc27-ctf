#!/usr/bin/env bash
# Run once on every server, after cloning this repo into /opt/ctf:
#   sudo /opt/ctf/aucc27-ctf/install.sh
# Links the two folders to the places all scripts and guides expect (/opt/ctf/ctf-infra, /opt/ctf/CTFd-Docker-Challenges).
# Changes nothing else. Safe to run again. After that, updating is just: sudo git -C /opt/ctf/aucc27-ctf pull
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
BASE=${BASE:-/opt/ctf}
for d in ctf-infra CTFd-Docker-Challenges; do
  if [[ -e $BASE/$d && ! -L $BASE/$d ]]; then
    echo "!! $BASE/$d is already there (the old repo). Rename it first, then run this again:"
    echo "   sudo mv $BASE/$d $BASE/$d.old"
    exit 1
  fi
done
mkdir -p "$BASE"
for d in ctf-infra CTFd-Docker-Challenges; do
  ln -sfn "$HERE/$d" "$BASE/$d"
  echo "$BASE/$d -> $HERE/$d"
done
