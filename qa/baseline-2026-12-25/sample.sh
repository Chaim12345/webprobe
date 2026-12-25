#!/bin/bash
# one line a minute: time, load, MemAvailable kB, competing compilers
while true; do echo "$(date +%T) load=$(cut -d' ' -f1 /proc/loadavg) avail=$(awk '/MemAvailable/{print $2}' /proc/meminfo) rustc=$(pgrep -c 'rustc|cargo')"; sleep 60; done
