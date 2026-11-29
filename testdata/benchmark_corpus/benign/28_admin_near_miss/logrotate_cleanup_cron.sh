#!/bin/sh
# routine cron log maintenance - no network, no execution of remote content
find /var/log/myapp -type f -name '*.log' -mtime +30 -exec gzip {} \;
find /var/log/myapp -type f -name '*.log.gz' -mtime +180 -delete
exit 0
