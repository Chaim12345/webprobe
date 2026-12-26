"""A small vulnerable app on 127.0.0.1 behind a relay that adds a round trip.
usage: lab.py PORT STATS MODE RTT_MS TLS(0|1)
MODE: normal | single (one connection at a time) | short (closes a kept
connection after 40 ms idle) """
import asyncio, html, json, os, ssl, sys, time, urllib.parse
port, stats, mode, rtt, tls = int(sys.argv[1]), sys.argv[2], sys.argv[3], float(sys.argv[4])/1000, sys.argv[5]=='1'
n = dict(connections=0, requests=0, most=0, open=0, cut=0)
one = asyncio.Semaphore(4 if mode == 'four' else 1)
def page(path, q, body):
    p = dict(urllib.parse.parse_qsl(q, True)); p.update(urllib.parse.parse_qsl(body, True))
    if path == '/': return 200, 'text/html', '<a href="/s?q=a">s</a><a href="/i?id=1">i</a><a href="/t?n=1">t</a><a href="/p?x=1&y=2">p</a><form action="/f" method=post><input name=c value=1><input name=d value=2></form>'
    if path == '/s': return 200, 'text/html', '<p>You asked for '+p.get('q','')+'</p>'
    if path == '/i':
        v = p.get('id','')
        if v.count("'") % 2: return 500, 'text/html', "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '"+html.escape(v)+"' at line 1"
        return 200, 'text/html', 'item'
    if path in ('/p','/t','/f'): return 200, 'text/html', '<p>ok '+html.escape(json.dumps(p))+'</p>'
    return 404, 'text/html', 'none'
async def serve(r, w):
    n['connections'] += 1
    if mode in ('single','four'): await one.acquire()
    n['open'] += 1; n['most'] = max(n['most'], n['open']); first = True
    try:
        while True:
            try:
                head = await asyncio.wait_for(r.readuntil(b'\r\n\r\n'), 0.015 if mode == 'short' and not first else 20)
            except asyncio.TimeoutError:
                n['cut'] += 1; break
            first = False
            lines = head.decode('latin1').split('\r\n'); h = {l.split(':',1)[0].strip().lower(): l.split(':',1)[1].strip() for l in lines[1:] if ':' in l}
            try: length = int(h.get('content-length', '0'))
            except ValueError: length = 0
            body = await r.readexactly(length) if length > 0 else b''
            n['requests'] += 1
            await asyncio.sleep(0.002)
            t = lines[0].split(' '); target = t[1] if len(t) > 1 else '/'
            path, _, q = target.partition('?')
            code, kind, text = page(path, q, body.decode('latin1')); out = text.encode('latin1','replace')
            close = h.get('connection','').lower() == 'close' or not lines[0].endswith('HTTP/1.1')
            w.write((f'HTTP/1.1 {code} X\r\nContent-Type: {kind}\r\nContent-Length: {len(out)}\r\nConnection: {"close" if close else "keep-alive"}\r\n\r\n').encode() + (b'' if t[0]=='HEAD' else out))
            await w.drain()
            if close: break
    except (asyncio.IncompleteReadError, ConnectionError, asyncio.LimitOverrunError, ssl.SSLError): pass
    finally:
        n['open'] -= 1
        if mode in ('single','four'): one.release()
        w.close(); json.dump(n, open(stats, 'w'))
async def pipe(r, w, wait):
    """Bytes in order, each half a round trip later."""
    q = asyncio.Queue()
    async def out():
        while True:
            at, data = await q.get()
            await asyncio.sleep(max(0, at - time.monotonic()))
            if data is None: break
            w.write(data)
            try: await w.drain()
            except ConnectionError: break
        try: w.close()
        except Exception: pass
    task = asyncio.create_task(out())
    try:
        while data := await r.read(65536): q.put_nowait((time.monotonic() + wait, data))
    except ConnectionError: pass
    q.put_nowait((time.monotonic() + wait, None)); await task
async def main():
    ctx = None
    if tls:
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH); ctx.load_cert_chain(os.path.dirname(__file__)+'/c.pem', os.path.dirname(__file__)+'/k.pem')
    inner = await asyncio.start_server(serve, '127.0.0.1', 0, ssl=ctx); ip = inner.sockets[0].getsockname()[1]
    async def relay(r, w):
        # The TCP handshake is a round trip as well.
        await asyncio.sleep(rtt)
        r2, w2 = await asyncio.open_connection('127.0.0.1', ip)
        await asyncio.gather(pipe(r, w2, rtt/2), pipe(r2, w, rtt/2))
    pass
    srv = await asyncio.start_server(relay, '127.0.0.1', port); await srv.serve_forever()
async def note():
    while True:
        await asyncio.sleep(0.5); json.dump(n, open(stats, 'w'))
async def both(): await asyncio.gather(main(), note())
asyncio.run(both())
