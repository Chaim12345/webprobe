#!/usr/bin/env python3
"""Front-end and back-end pairs on loopback for RV-15.

    pair.py BASE_PORT LOG.jsonl

BASE      CL.TE: a Content-Length front-end before a chunked back-end
BASE + 2  consistent: both read Content-Length
BASE + 4  TE.CL: a chunked front-end before a Content-Length back-end
(BASE + 1, + 3 and + 5 are the back-ends.)

Each front-end keeps ONE connection to its back-end and sends every client's
request down it. That is what lets bytes left over from one request change
the answer to the next, which a confirming follow-up needs to see.
"""
import base64, json, socket, socketserver, sys, threading, time

LOCK = threading.Lock()
LOG = None


def record(side, data):
    with LOCK:
        LOG.write(json.dumps({"t": round(time.time(), 3), "side": side,
                              "data": base64.b64encode(data[:4096]).decode()}) + "\n")
        LOG.flush()


class Bad(Exception):
    pass


def take(data, chunked_mode):
    """(request bytes, rest), or None until one whole request is buffered."""
    head, sep, rest = data.partition(b"\r\n\r\n")
    if not sep:
        return None
    lines = head.lower().split(b"\r\n")[1:]
    te = [l for l in lines if b"transfer-encoding" in l and b"chunked" in l]
    if chunked_mode == "strict":
        te = [l for l in te if l == b"transfer-encoding: chunked"]
    start = len(head) + 4
    if chunked_mode and te:
        at = start
        while True:
            end = data.find(b"\r\n", at)
            if end < 0:
                return None
            try:
                size = int(data[at:end].strip(), 16)
            except ValueError:
                raise Bad() from None
            at = end + 2 + size + 2
            if len(data) < at:
                return None
            if size == 0:
                return data[:at], data[at:]
    length = 0
    for l in lines:
        name, _, value = l.partition(b":")
        if name.strip() == b"content-length" and value.strip().isdigit():
            length = int(value.strip())
    if len(data) < start + length:
        return None
    return data[:start + length], data[start + length:]


def reply(status, text):
    body = text.encode()
    return f"HTTP/1.1 {status}\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body


def read_request(sock, data, mode):
    while True:
        got = take(data, mode)
        if got:
            return got
        more = sock.recv(65536)
        if not more:
            raise OSError("closed")
        data += more


def backend(mode):
    class Back(socketserver.BaseRequestHandler):
        def handle(self):
            data = b""
            try:
                while True:
                    request, data = read_request(self.request, data, mode)
                    record("back", request)
                    parts = request.split(b"\r\n", 1)[0].split(b" ")
                    method, path = parts[0], parts[1] if len(parts) > 1 else b""
                    if method not in (b"GET", b"POST", b"HEAD", b"OPTIONS"):
                        out = reply("405 Method Not Allowed", "unknown method " + method.decode("latin-1"))
                    elif path.split(b"?")[0] == b"/":
                        out = reply("200 OK", "home")
                    else:
                        out = reply("404 Not Found", "no such page")
                    self.request.sendall(out)
            except Bad:
                self.request.sendall(reply("400 Bad Request", "bad chunk"))
            except OSError:
                pass
    return Back


def frontend(mode, upstream_port):
    shared = {"sock": None}
    turn = threading.Lock()

    def forward(request):
        with turn:
            try:
                if shared["sock"] is None:
                    shared["sock"] = socket.create_connection(("127.0.0.1", upstream_port), timeout=30)
                up = shared["sock"]
                up.sendall(request)
                data = b""
                while True:
                    head, sep, rest = data.partition(b"\r\n\r\n")
                    if sep:
                        length = int(head.lower().split(b"content-length:")[1].split(b"\r\n")[0])
                        if len(rest) >= length:
                            return data[:len(head) + 4 + length]
                    more = up.recv(65536)
                    if not more:
                        raise OSError("back-end closed")
                    data += more
            except OSError:
                if shared["sock"] is not None:
                    shared["sock"].close()
                    shared["sock"] = None
                return reply("504 Gateway Timeout", "timeout")

    class Front(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(60)
            data = b""
            try:
                while True:
                    request, data = read_request(self.request, data, mode)
                    record("front", request)
                    self.request.sendall(forward(request))
            except Bad:
                self.request.sendall(reply("400 Bad Request", "bad chunk"))
            except OSError:
                pass
    return Front


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 256


if __name__ == "__main__":
    base, LOG = int(sys.argv[1]), open(sys.argv[2], "a")
    servers = []
    # (front-end reads, back-end reads): None is Content-Length only.
    for i, (front, back) in enumerate([(None, "lenient"), (None, None), ("strict", None)]):
        servers.append(Server(("127.0.0.1", base + 2 * i + 1), backend(back)))
        servers.append(Server(("127.0.0.1", base + 2 * i), frontend(front, base + 2 * i + 1)))
    for s in servers[:-1]:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    servers[-1].serve_forever()
