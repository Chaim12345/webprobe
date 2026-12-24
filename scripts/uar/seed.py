#!/usr/bin/env python3
"""Send deterministic traffic through the running WebProbe listener so the
history, site map, logger and passive scanner have content."""
import subprocess
import sys
import time

PROXY = "http://127.0.0.1:6566"
BASE = "http://127.0.0.1:8008"
PATHS = ["/", "/about.html", "/app.js", "/style.css", "/logo.png",
         "/api/user?name=alice", "/admin", "/missing"]
EXTRA = ["http://example.com/"]


def get(url, method="GET", data=None):
    # --noproxy: a NO_PROXY of the shell's would send local addresses past it.
    cmd = ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-x", PROXY,
           "--noproxy", "", "--max-time", "20"]
    if method != "GET":
        cmd += ["-X", method]
    if data:
        cmd += ["-d", data]
    cmd.append(url)
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.stdout.strip()


def main():
    codes = {}
    for p in PATHS:
        codes[p] = get(BASE + p)
    codes["POST /login"] = get(BASE + "/login", "POST", "username=alice&password=secret")
    for u in EXTRA:
        codes[u] = get(u)
    time.sleep(1.5)
    for k, v in codes.items():
        print("%-4s %s" % (v, k))


if __name__ == "__main__":
    sys.exit(main())
