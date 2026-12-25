#!/usr/bin/env python3
"""usage: full_relay.py LISTEN TARGET OUTDIR -- relay to the target and keep every byte the client sends (one file per connection)."""
import os, socket, sys, threading, itertools
L, T, OUT = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
os.makedirs(OUT, exist_ok=True)
n = itertools.count(1)
def pipe(a, b, f):
    try:
        while True:
            d = a.recv(65536)
            if not d: break
            if f: f.write(d); f.flush()
            b.sendall(d)
    except OSError: pass
    try: b.shutdown(socket.SHUT_WR)
    except OSError: pass
def handle(c):
    s = socket.create_connection(('127.0.0.1', T))
    with open('%s/c2s-%06d.bin' % (OUT, next(n)), 'wb') as f:
        t = threading.Thread(target=pipe, args=(s, c, None)); t.start()
        pipe(c, s, f); t.join()
    c.close(); s.close()
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(('127.0.0.1', L)); srv.listen(256)
while True:
    c, _ = srv.accept(); threading.Thread(target=handle, args=(c,), daemon=True).start()
