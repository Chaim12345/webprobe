import http.server, urllib.parse, re, time, json, threading, sys, os
PORT = int(sys.argv[1]); LOG = sys.argv[2]; FACTOR = sys.argv[3]
SLEEP = re.compile(r'sleep\((\d+)\)', re.I)
PING = re.compile(r'ping -[nc] (\d+)')
lock = threading.Lock()
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *a): pass
    def reply(self):
        t0 = time.time()
        n = int(self.headers.get('Content-Length') or 0)
        body = self.rfile.read(n) if n else b''
        raw = urllib.parse.unquote_plus(self.path + ' ' + body.decode('latin-1'))
        m = SLEEP.search(raw)
        if os.environ.get('MODE') == 'py':
            # Only a Python time.sleep(N) delays.
            m = re.search(r'time\.sleep\((\d+)\)', raw)
        try:
            f = float(open(FACTOR).read().strip())
        except Exception:
            f = 1.0
        slept = 0.0
        p = PING.search(raw)
        if m:
            slept = int(m.group(1)) * f
            time.sleep(slept)
        elif p and os.environ.get('PING') == '1':
            # A ping of N packets takes about N - 1 seconds.
            slept = max(int(p.group(1)) - 1, 0) * f
            time.sleep(slept)
        page = b'<html><body><p>item</p></body></html>'
        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        self.send_header('Content-Length', str(len(page)))
        self.end_headers()
        self.wfile.write(page)
        with lock, open(LOG, 'a') as fh:
            fh.write(json.dumps({'t0': round(t0, 3), 't1': round(time.time(), 3), 'm': self.command, 'raw': raw[:300], 'slept': slept}) + '\n')
    do_GET = reply
    do_POST = reply
http.server.ThreadingHTTPServer(('127.0.0.1', PORT), H).serve_forever()
