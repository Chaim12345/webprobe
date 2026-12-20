import json, sys, time, urllib.request
BASE = "http://127.0.0.1:18793/f28drivekey"
OUT = sys.argv[1]
def call(method, path, body=None):
    req = urllib.request.Request(BASE + path, method=method, data=None if body is None else json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.status, r.read().decode()
print("scan", call("POST", "/v0.1/scan", {"urls": ["http://127.0.0.1:18791/?q=x"]})[0])
deadline = time.time() + 400
data = {}
while time.time() < deadline:
    data = json.loads(call("GET", "/v0.1/dashboard/data")[1])
    if data.get("issues") and all(s.get("state") not in ("queued", "running", "waiting") for s in data.get("scans", [])):
        break
    time.sleep(5)
print("issues", data.get("issues_total"), [s.get("state") for s in data.get("scans", [])])
