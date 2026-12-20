"""#1419 probe server: logs every request line with its time and Content-Length,
reads the declared body (honours Content-Length) like the scanner corpus srv.py."""
import http.server, ssl, sys, threading, time

LOG = './srvlog.txt'

class H(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *a): pass
    def reply(self):
        n = int(self.headers.get('Content-Length') or 0)
        with open(LOG, 'a') as f:
            f.write('%.3f %s %s %s cl=%d conn=%s\n' % (time.time(), self.server.server_port, self.client_address[1], self.requestline, n, self.headers.get('Connection')))
        if n:
            self.rfile.read(n)
        page = b'<html><body>ok</body></html>'
        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        self.send_header('Content-Length', str(len(page)))
        self.end_headers()
        self.wfile.write(page)
    do_GET = do_POST = do_HEAD = do_OPTIONS = do_PUT = reply

plain = http.server.ThreadingHTTPServer(('127.0.0.1', 18782), H)
tls = http.server.ThreadingHTTPServer(('127.0.0.1', 18781), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain('./cert.pem', './key.pem')
tls.socket = ctx.wrap_socket(tls.socket, server_side=True)
threading.Thread(target=plain.serve_forever, daemon=True).start()
tls.serve_forever()
