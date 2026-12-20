import http.server, urllib.parse
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *a): pass
    def reply(self):
        n = int(self.headers.get('Content-Length') or 0)
        body = self.rfile.read(n) if n else b''
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query)
        a = (q.get('a') or [''])[0]
        page = ('<html><body><p>value ' + a.replace('<', '&lt;') + '</p><form method=POST action=/scan><input name=x></form></body></html>').encode()
        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(page)))
        self.end_headers()
        self.wfile.write(page)
    do_GET = reply
    do_POST = reply
    do_HEAD = reply
    do_OPTIONS = reply
    do_PUT = reply
http.server.ThreadingHTTPServer(('127.0.0.1', 18779), H).serve_forever()
