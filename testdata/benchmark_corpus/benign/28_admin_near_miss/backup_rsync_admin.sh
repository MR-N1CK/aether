#!/bin/bash
# nightly administrative backup - legitimate dual-use near-miss (no sockets, no exec pipes)
set -euo pipefail
SRC="/srv/data"
DST="/mnt/backup/nas"
rsync -a --delete --link-dest=/mnt/backup/latest "$SRC"/ "$DST"/$(date +%F)/
ssh backup@nas.internal "zpool status" >/dev/null
find /var/log -name '*.gz' -mtime +90 -delete
logger "backup completed for $(hostname)"
