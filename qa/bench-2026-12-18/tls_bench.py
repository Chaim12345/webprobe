"""CONNECT + TLS through the proxy: handshake+GET latency, sequential and
20-way concurrent, with N idle TLS tunnels held."""
import socket, ssl, sys, time, threading, json
PROXY = ("127.0.0.1", int(sys.argv[1])); PID = int(sys.argv[2]); UP = sys.argv[3]
LEVELS = [int(x) for x in sys.argv[4].split(",")]
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
def proc():
    st = open(f"/proc/{PID}/status").read()
    g = lambda k: int([l for l in st.splitlines() if l.startswith(k)][0].split()[1])
    return {"threads": g("Threads:"), "rss_mb": round(g("VmRSS:") / 1024, 1)}
def tunnel(keep=False):
    t = time.perf_counter()
    s = socket.create_connection(PROXY, timeout=30)
    s.sendall(f"CONNECT {UP} HTTP/1.1\r\nHost: {UP}\r\n\r\n".encode())
    r = b""
    while b"\r\n\r\n" not in r: r += s.recv(4096)
    ts = ctx.wrap_socket(s, server_hostname="localhost")
    ts.sendall(f"GET / HTTP/1.1\r\nHost: {UP}\r\nConnection: {'keep-alive' if keep else 'close'}\r\n\r\n".encode())
    buf = b""
    while b"hello tls" not in buf:
        c = ts.recv(65536)
        if not c: break
        buf += c
    return ts, time.perf_counter() - t
held = []
def measure():
    seq = [tunnel()[1] for _ in range(50)]
    lat = []; lk = threading.Lock()
    def w():
        for _ in range(10):
            d = tunnel()[1]
            with lk: lat.append(d)
    th = [threading.Thread(target=w) for _ in range(20)]
    t0 = time.perf_counter(); [t.start() for t in th]; [t.join() for t in th]; wall = time.perf_counter() - t0
    q = lambda v, p: round(sorted(v)[int(len(v) * p) - 1] * 1000, 2)
    return {"seq_p50_ms": q(seq, .5), "seq_p99_ms": q(seq, .99), "conc_p50_ms": q(lat, .5), "conc_p99_ms": q(lat, .99), "conc_tunnels_per_s": round(len(lat) / wall, 1)}
cur = 0
for lvl in LEVELS:
    for _ in range(lvl - cur): held.append(tunnel(keep=True)[0])
    cur = lvl; time.sleep(2)
    print(json.dumps({"mode": "tls-idle", "held": cur, **proc(), **measure()}), flush=True)
