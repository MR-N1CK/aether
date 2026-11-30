#!/bin/bash
df -h | mail -s 'disk report' ops@example.org
