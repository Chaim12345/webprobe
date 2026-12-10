import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def _send(self, code, body, ctype="text/plain", extra=()):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra: self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD": self.wfile.write(body)
    def do_GET(self):
        if self.path.startswith("/redir"): return self._send(302, b"", extra=[("Location", "/target")])
        if self.path.startswith("/missing"): return self._send(404, b"no such page")
        if self.path.startswith("/img"): return self._send(200, bytes(range(256)), "image/png")
        if self.path.startswith("/json"): return self._send(200, b'{"a":1}', "application/json")
        return self._send(200, b"<html><body>ok</body></html>", "text/html")
    do_HEAD = do_GET
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0")); self.rfile.read(n)
        return self._send(200, b"posted ok")
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
