#!/usr/bin/env python3
"""A TCP relay that counts HTTP/1 request lines sent to a target.

    count_relay.py LISTEN_PORT TARGET_PORT COUNTS_FILE

Bytes pass through unchanged in both directions. Each client-to-target
stream is scanned for request lines (METHOD SP target SP HTTP/x CRLF) at
the start of the stream or after a blank line; HTTP/2 connections are
counted by their preface. Every 5 seconds, and at exit, COUNTS_FILE gets
connections, request lines and HTTP/2 connections so far.
"""
import json, re, socket, sys, threading, time

LISTEN, TARGET, OUT = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
LINE = rb'([A-Z][A-Z-]{1,15}) [^ \r\n]+ HTTP/[0-9.]+\r?\n'
FIRST = re.compile(LINE)
REQ = re.compile(rb'\r?\n\r?\n' + LINE)
lock = threading.Lock()
counts = {'connections': 0, 'request_lines': 0, 'h2_connections': 0}


LOG = open(OUT + '.lines', 'ab')


def log(line):
    with lock:
        LOG.write(line[:3000].replace(b'\r\n', b'\x1f') + b'\n')
        LOG.flush()


def bump(key, n=1):
    with lock:
        counts[key] += n


def pipe(src, dst, scan):
    tail = b''
    first = True
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            if scan:
                if first and data.startswith(b'PRI * HTTP/2.0'):
                    bump('h2_connections')
                    scan = False
                else:
                    if first and FIRST.match(data):
                        bump('request_lines')
                    buf = tail + data
                    # Lines fully inside the carried-over tail were counted already.
                    old = len(REQ.findall(tail)) if tail else 0
                    found = REQ.findall(buf)
                    bump('request_lines', len(found) - old)
                    def head(at):
                        end = buf.find(b'\r\n\r\n', at)
                        return buf[at:end if end != -1 else at + 3000]
                    if first and FIRST.match(data):
                        log(head(0))
                    for m in re.finditer(rb'\r?\n\r?\n(?=[A-Z][A-Z-]{1,15} [^ \r\n]+ HTTP/[0-9.]+)', buf):
                        if not tail or m.start() >= len(tail) - 4:
                            log(head(m.end()))
                    tail = buf[-8192:]
                first = False
            dst.sendall(data)
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def handle(client):
    try:
        up = socket.create_connection(('127.0.0.1', TARGET))
    except OSError:
        client.close()
        return
    bump('connections')
    threading.Thread(target=pipe, args=(client, up, True), daemon=True).start()
    threading.Thread(target=pipe, args=(up, client, False), daemon=True).start()


def report():
    while True:
        time.sleep(5)
        with lock:
            json.dump(counts, open(OUT, 'w'))


srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(('127.0.0.1', LISTEN))
srv.listen(512)
threading.Thread(target=report, daemon=True).start()
while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
