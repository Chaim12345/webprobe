import http.server, time
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *a): pass
    def reply(self):
        n = int(self.headers.get('Content-Length') or 0)
        if n: self.rfile.read(n)
        p = self.path.split('?')[0]
        if p == '/close':
            self.close_connection = True
            self.connection.close()
            return
        if p == '/slow':
            time.sleep(2)
        body = ('path ' + self.path).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    do_GET = reply
    do_POST = reply
http.server.ThreadingHTTPServer(('127.0.0.1', 18783), H).serve_forever()
