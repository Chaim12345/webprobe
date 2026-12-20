"""#1428 probe server: each response waits 20 ms; logs start and end of every request."""
import http.server, threading, time

LOG = './srvlog.txt'
lock = threading.Lock()

class H(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *a): pass
    def reply(self):
        n = int(self.headers.get('Content-Length') or 0)
        t0 = time.time()
        if n:
            try:
                self.rfile.read(n)
            except Exception:
                pass
        time.sleep(0.02)
        page = b'<html><body>ok</body></html>'
        try:
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.send_header('Content-Length', str(len(page)))
            self.end_headers()
            self.wfile.write(page)
        except Exception:
            pass
        with lock, open(LOG, 'a') as f:
            f.write('%.3f %.3f %s\n' % (t0, time.time(), self.path.split('?')[0]))
    do_GET = do_POST = do_HEAD = do_OPTIONS = do_PUT = do_DELETE = do_PATCH = do_TRACE = reply

http.server.ThreadingHTTPServer(('127.0.0.1', 18783), H).serve_forever()
