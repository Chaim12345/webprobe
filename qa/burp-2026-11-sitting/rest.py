#!/usr/bin/env python3
"""Submit a scan to Burp's REST API on 127.0.0.1 and wait for it.

    rest.py submit PORT BODY.json             prints the task id
    rest.py poll PORT TASK OUT.json PIDFILE   saves the latest answer to OUT

BODY is the API's scan request: {"urls": [...]}, optionally with
"application_logins" and "scan_configurations". Only loopback URLs are sent.
"""
import json, os, sys, time, urllib.parse, urllib.request

# Never go through a proxy named in the environment.
OPEN = urllib.request.build_opener(urllib.request.ProxyHandler({})).open
LIMIT = 4 * 3600      # seconds one scan may take
STALL = 20 * 60       # seconds without a new request before a warning


def base(port):
    return f"http://127.0.0.1:{int(port)}/v0.1/scan"


def submit(port, body_file):
    body = json.load(open(body_file))
    for url in body["urls"]:
        if urllib.parse.urlsplit(url).hostname != "127.0.0.1":
            raise SystemExit(f"refusing a non-loopback URL: {url}")
    req = urllib.request.Request(base(port), json.dumps(body).encode(),
                                 {"Content-Type": "application/json"})
    with OPEN(req, timeout=120) as answer:
        task = answer.headers.get("Location", "").rsplit("/", 1)[-1]
    if not task:
        raise SystemExit("Burp did not return a task id")
    print(task)


def running(pidfile):
    try:
        os.kill(int(open(pidfile).read().split()[0]), 0)
    except (OSError, ValueError, IndexError):
        return False
    return True


def poll(port, task, out, pidfile):
    started = moved = time.time()
    last = None
    while time.time() - started < LIMIT:
        try:
            with OPEN(f"{base(port)}/{int(task)}", timeout=120) as answer:
                data = json.load(answer)
        except (OSError, ValueError) as error:
            if not running(pidfile):
                raise SystemExit(f"Burp has stopped: {error}")
            time.sleep(10)
            continue
        with open(out + ".part", "w") as f:
            json.dump(data, f)
        os.replace(out + ".part", out)
        status = data.get("scan_status", "")
        m = data.get("scan_metrics", {})
        sent = (m.get("crawl_requests_made", 0), m.get("audit_requests_made", 0))
        print(time.strftime("%H:%M:%S"), status, "crawl", sent[0], "audit", sent[1],
              "items", m.get("audit_queue_items_completed"),
              "waiting", m.get("audit_queue_items_waiting"),
              "issues", len(data.get("issue_events", [])), flush=True)
        if status == "succeeded":
            return
        if status in ("failed", "cancelled"):
            raise SystemExit(f"scan ended as {status}: {data.get('message')}")
        if sent != last:
            last, moved = sent, time.time()
        elif time.time() - moved > STALL:
            print("warning: no new request for 20 minutes; look at Burp's dashboard "
                  "(paused engine, or a dialog)", flush=True)
            moved = time.time()
        time.sleep(30)
    raise SystemExit("gave up after 4 hours")


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "submit":
        submit(*sys.argv[2:])
    elif len(sys.argv) == 6 and sys.argv[1] == "poll":
        poll(*sys.argv[2:])
    else:
        raise SystemExit(__doc__)
