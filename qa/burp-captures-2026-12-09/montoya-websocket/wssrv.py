# WebSocket echo server for WsCorpus: ws:// on 127.0.0.1:18778 and wss:// on
# 127.0.0.1:18780 with a self-signed certificate made at start (openssl).
# A handshake for /bad-accept gets a 101 with a wrong Sec-WebSocket-Accept.
import base64, hashlib, os, socket, ssl, struct, subprocess, tempfile, threading
GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

def recvn(c, n):
    b = b""
    while len(b) < n:
        d = c.recv(n - len(b))
        if not d:
            raise EOFError
        b += d
    return b

def recv_frame(c):
    h = recvn(c, 2)
    op, ln, masked = h[0] & 15, h[1] & 127, h[1] & 128
    if ln == 126:
        ln = struct.unpack(">H", recvn(c, 2))[0]
    elif ln == 127:
        ln = struct.unpack(">Q", recvn(c, 8))[0]
    mask = recvn(c, 4) if masked else b"\0\0\0\0"
    data = bytes(b ^ mask[i % 4] for i, b in enumerate(recvn(c, ln)))
    return op, data

def send_frame(c, op, data):
    h = bytes([0x80 | op])
    n = len(data)
    if n < 126:
        h += bytes([n])
    elif n < 65536:
        h += bytes([126]) + struct.pack(">H", n)
    else:
        h += bytes([127]) + struct.pack(">Q", n)
    c.sendall(h + data)

def serve(c):
    try:
        head = b""
        while b"\r\n\r\n" not in head:
            d = c.recv(1)
            if not d:
                return
            head += d
        key = ""
        lines = head.decode("latin-1").split("\r\n")
        for line in lines:
            if line.lower().startswith("sec-websocket-key:"):
                key = line.split(":", 1)[1].strip()
        acc = base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode()
        if " /bad-accept " in lines[0]:
            acc = base64.b64encode(hashlib.sha1(b"wrong").digest()).decode()
        c.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + acc + "\r\n\r\n").encode())
        while True:
            op, data = recv_frame(c)
            if op == 8:
                send_frame(c, 8, data[:2])
                return
            if op == 9:
                send_frame(c, 10, data)
            elif op == 1:
                send_frame(c, 1, b"echo:" + data)
            elif op == 2:
                send_frame(c, 2, bytes(reversed(data)))
    except (EOFError, OSError):
        pass
    finally:
        c.close()

def listen(port, wrap=None):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c, wrap), daemon=True).start()

def handle(c, wrap):
    try:
        serve(wrap(c) if wrap else c)
    except EOFError:
        pass

def tls_context():
    d = tempfile.mkdtemp(prefix="wssrv-")
    cert, key = os.path.join(d, "cert.pem"), os.path.join(d, "key.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                    "-keyout", key, "-out", cert], check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    os.remove(cert)
    os.remove(key)
    os.rmdir(d)
    return ctx

def wrap_tls(ctx):
    def wrap(c):
        try:
            return ctx.wrap_socket(c, server_side=True)
        except (ssl.SSLError, OSError):
            c.close()
            raise EOFError
    return wrap

ctx = tls_context()
threading.Thread(target=listen, args=(18780, wrap_tls(ctx)), daemon=True).start()
listen(18778)
