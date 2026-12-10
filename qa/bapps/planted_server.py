#!/usr/bin/env python3
"""Planted local targets for the BApp QA harness (M6, issue #628).

Two loopback-only servers, so a BApp workflow never touches a third-party
host. Both log every request to a JSONL file; the verifier reads those logs
as its server-side pass/fail signal.

  HTTP plant  127.0.0.1:17668
    /                 small HTML page (links to the other endpoints)
    /pm               800-byte body when GET param debug is present (any
                      value: Param Miner guesses with random values, so a
                      param that only answers to debug=1 is undiscoverable),
                      else a 12-byte "normal page" (Param Miner guess target)
    /pmheader         800-byte body only when header X-Debug: 1 is present
    /reflect?input=X  reflects X into HTML (Backslash Powered Scanner target)
    anything else     200 with a short body (generic probe surface; smuggler
                      probes are logged here, duplicates and all)
  WS echo     127.0.0.1:17669
    RFC 6455 echo: answers the handshake, echoes every text/binary frame.

Usage: planted_server.py LOGFILE.jsonl [HTTP_PORT] [WS_PORT]
(runs until killed; a bind failure on either port exits non-zero)
"""

import base64
import hashlib
import json
import os
import socket
import socketserver
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG_PATH = sys.argv[1] if len(sys.argv) > 1 else "/tmp/bapp-plant.jsonl"
# The harness passes a per-run token; the preflight requires it back from
# both ports, so a stale plant still holding them cannot pass as this run's
# (#706 item 12).
TOKEN = os.environ.get("PLANT_TOKEN", "")
HTTP_PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 17668
WS_PORT = int(sys.argv[3]) if len(sys.argv) > 3 else 17669
_lock = threading.Lock()


def log(kind, **fields):
    rec = {"ts": round(time.time(), 3), "kind": kind, **fields}
    with _lock, open(LOG_PATH, "a") as fh:
        fh.write(json.dumps(rec) + "\n")


class Plant(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # silence stderr; JSONL is the record
        pass

    def _handle(self):
        from urllib.parse import urlsplit, parse_qs, unquote_plus
        u = urlsplit(self.path)
        if u.path == "/__plant":  # preflight ownership probe, not logged
            out = TOKEN.encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)
            return
        q = parse_qs(u.query)
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        # query_decoded lets pass predicates match percent-encoded probes
        log("http", method=self.command, path=u.path, query=u.query,
            query_decoded=unquote_plus(u.query),
            headers={k.lower(): v for k, v in self.headers.items()},
            body=body[:400].decode("utf-8", "replace"))
        if u.path == "/pm":
            if "debug" in q:
                out = b"debug panel: " + b"x" * 787
            else:
                out = b"normal page"
        elif u.path == "/pmheader":
            if self.headers.get("X-Debug") == "1":
                out = b"debug header seen: " + b"x" * 780
            else:
                out = b"normal page"
        elif u.path == "/reflect":
            echoed = q.get("input", [""])[0]
            out = ("<html><body>search results for: %s</body></html>"
                   % echoed).encode()
        elif u.path == "/":
            out = (b"<html><body><a href='/pm'>pm</a> "
                   b"<a href='/reflect?input=hi'>reflect</a></body></html>")
        else:
            out = b"ok"
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)
        except (BrokenPipeError, ConnectionResetError):
            pass

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    do_HEAD = _handle
    do_OPTIONS = _handle


class WSEcho(threading.Thread):
    GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

    def __init__(self, srv, **kw):
        super().__init__(**kw)
        self._srv = srv  # bound in main() so a bind failure is fatal there

    def run(self):
        log("ws_listen", port=WS_PORT)
        while True:
            try:
                conn, _ = self._srv.accept()
            except OSError:
                return
            threading.Thread(target=self._conn, args=(conn,), daemon=True).start()

    def _conn(self, conn):
        try:
            req = b""
            while b"\r\n\r\n" not in req:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                req += chunk
            head = req.decode("latin-1")
            key = ""
            for line in head.split("\r\n"):
                if line.lower().startswith("sec-websocket-key:"):
                    key = line.split(":", 1)[1].strip()
            accept = base64.b64encode(hashlib.sha1(
                (key + self.GUID).encode()).digest()).decode()
            conn.sendall(("HTTP/1.1 101 Switching Protocols\r\n"
                          "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                          "Sec-WebSocket-Accept: %s\r\nX-Plant-Token: %s\r\n\r\n"
                          % (accept, TOKEN)).encode())
            log("ws_open", request=head.split("\r\n")[0])
            while True:
                hdr = self._recv(conn, 2)
                if not hdr:
                    return
                fin_op, ln = hdr[0], hdr[1] & 0x7F
                masked = hdr[1] & 0x80
                if ln == 126:
                    ln = struct.unpack(">H", self._recv(conn, 2))[0]
                elif ln == 127:
                    ln = struct.unpack(">Q", self._recv(conn, 8))[0]
                mask = self._recv(conn, 4) if masked else b"\x00" * 4
                data = bytes(b ^ mask[i % 4]
                             for i, b in enumerate(self._recv(conn, ln) or b""))
                op = fin_op & 0x0F
                if op == 8:
                    log("ws_close")
                    return
                if op in (1, 2):
                    log("ws_msg", text=data[:400].decode("utf-8", "replace"))
                    conn.sendall(bytes([0x80 | op]) + self._len(len(data)) + data)
        except OSError:
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass

    @staticmethod
    def _recv(conn, n):
        out = b""
        while len(out) < n:
            chunk = conn.recv(n - len(out))
            if not chunk:
                return None
            out += chunk
        return out

    @staticmethod
    def _len(n):
        if n < 126:
            return bytes([n])
        if n < 65536:
            return b"\x7e" + struct.pack(">H", n)
        return b"\x7f" + struct.pack(">Q", n)


def main():
    # Bind both ports up front: a failure (for example a stale plant
    # holding the ports) must exit non-zero, not run a half-dead plant.
    ws_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ws_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        ws_sock.bind(("127.0.0.1", WS_PORT))
        ws_sock.listen(8)
    except OSError as e:
        sys.exit(f"ws plant cannot bind 127.0.0.1:{WS_PORT}: {e}")
    try:
        httpd = ThreadingHTTPServer(("127.0.0.1", HTTP_PORT), Plant)
    except OSError as e:
        sys.exit(f"http plant cannot bind 127.0.0.1:{HTTP_PORT}: {e}")
    WSEcho(ws_sock, daemon=True).start()
    log("http_listen", port=HTTP_PORT)
    print(f"planted: http 127.0.0.1:{HTTP_PORT}, ws 127.0.0.1:{WS_PORT}, "
          f"log {LOG_PATH}", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
