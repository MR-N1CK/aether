#!/bin/bash
find /etc -maxdepth 1 -type f -perm /o+w -print
