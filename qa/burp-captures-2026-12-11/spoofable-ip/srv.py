import http.server, sys, json, threading, time
PORT = int(sys.argv[1]); LOG = sys.argv[2]
lock = threading.Lock()
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *a): pass
    def reply(self):
        n = int(self.headers.get('Content-Length') or 0)
        if n: self.rfile.read(n)
        xff = self.headers.get('X-Forwarded-For') or 'direct'
        page = ('<html><body><p>search</p><!-- client %s --></body></html>' % xff).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        self.send_header('Content-Length', str(len(page)))
        self.end_headers()
        self.wfile.write(page)
        with lock, open(LOG, 'a') as fh:
            fh.write(json.dumps({'t': round(time.time(), 3), 'm': self.command, 'path': self.path[:200], 'xff': xff}) + '\n')
    do_GET = reply
    do_POST = reply
http.server.ThreadingHTTPServer(('127.0.0.1', PORT), H).serve_forever()
