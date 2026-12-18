"""Thread-per-connection benchmark of webprobe-headless proxy.

Opens N idle keep-alive connections (one request each, then held open) and
M slow-header connections (headers trickled), then measures the latency of
sequential and concurrent fresh requests through the proxy, plus the proxy
process's threads and RSS."""
import socket, sys, time, os, statistics, threading, json

PROXY = ("127.0.0.1", int(sys.argv[1]))
PID = int(sys.argv[2])
TARGET = sys.argv[3]  # host:port
LEVELS = [int(x) for x in sys.argv[4].split(",")]
MODE = sys.argv[5]  # idle | slow

def proc():
    st = open(f"/proc/{PID}/status").read()
    g = lambda k: int([l for l in st.splitlines() if l.startswith(k)][0].split()[1])
    return {"threads": g("Threads:"), "rss_mb": round(g("VmRSS:") / 1024, 1)}

REQ = f"GET http://{TARGET}/ HTTP/1.1\r\nHost: {TARGET}\r\nConnection: keep-alive\r\n\r\n".encode()

def one_request(close=True):
    s = socket.create_connection(PROXY, timeout=30)
    t = time.perf_counter()
    s.sendall(REQ if not close else REQ.replace(b"keep-alive", b"close"))
    buf = b""
    while b"\r\n\r\n" not in buf:
        c = s.recv(65536)
        if not c: break
        buf += c
    head, _, body = buf.partition(b"\r\n\r\n")
    n = 0
    for l in head.split(b"\r\n"):
        if l.lower().startswith(b"content-length:"): n = int(l.split(b":")[1])
    while len(body) < n:
        c = s.recv(65536)
        if not c: break
        body += c
    dt = time.perf_counter() - t
    return s, dt, head.split(b"\r\n")[0]

held = []
def open_idle(k):
    for _ in range(k):
        s, _, _ = one_request(close=False)
        held.append(s)

def open_slow(k):
    for _ in range(k):
        s = socket.create_connection(PROXY, timeout=30)
        s.sendall(f"GET http://{TARGET}/ HTTP/1.1\r\nHost: {TARGET}\r\n".encode())
        held.append(s)

stop = False
def trickle():
    while not stop:
        for s in list(held):
            try: s.sendall(b"X-a: b\r\n")
            except OSError: pass
        time.sleep(5)

def measure():
    seq = [one_request()[1] for _ in range(100)]
    lat = []
    lk = threading.Lock()
    def w():
        for _ in range(25):
            d = one_request()[1]
            with lk: lat.append(d)
    ts = [threading.Thread(target=w) for _ in range(20)]
    t0 = time.perf_counter()
    [t.start() for t in ts]; [t.join() for t in ts]
    wall = time.perf_counter() - t0
    q = lambda v, p: round(sorted(v)[int(len(v) * p) - 1] * 1000, 2)
    return {"seq_p50_ms": q(seq, .5), "seq_p99_ms": q(seq, .99),
            "conc_p50_ms": q(lat, .5), "conc_p99_ms": q(lat, .99),
            "conc_rps": round(len(lat) / wall, 1)}

if MODE == "slow":
    threading.Thread(target=trickle, daemon=True).start()
out = []
cur = 0
for lvl in LEVELS:
    (open_idle if MODE == "idle" else open_slow)(lvl - cur)
    cur = lvl
    time.sleep(2)
    r = {"mode": MODE, "held": cur, **proc(), **measure()}
    print(json.dumps(r), flush=True)
stop = True
