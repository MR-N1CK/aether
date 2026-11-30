#!/bin/sh
# monitoring healthcheck using netcat probe mode - no -e, no redirection to shells
for host in db.internal cache.internal; do
  nc -zv -w 2 "$host" 6379 || logger "healthcheck failed for $host"
done
