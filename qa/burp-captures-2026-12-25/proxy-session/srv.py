import socket,threading,gzip,hashlib,base64,json,struct
LOG=open('/var/tmp/ps1/out/server.jsonl','a',buffering=1)
PAGE=b'''<html><head><script>var a=1;</script></head><body onload="go()"><form action="https://127.0.0.1/x" onsubmit="return check()"><input type="hidden" name="h1" value="v1"><input type=hidden name=h2 value=v2><input type="text" name="t" maxlength="5" size="5" disabled="disabled"><input type="text" name="u" maxlength=7 disabled><select name="s" disabled><option>1</option></select><textarea name="ta" maxlength="9" readonly></textarea><button type="submit" onclick="v()" disabled>Go</button></form><a href="https://127.0.0.1/y">y</a><object data="x.swf"><param name="p" value="q"></object><embed src="e.swf"><applet code="A"></applet><script src="/s.js"></script></body></html>'''
def head(st,extra,body=None): return ('HTTP/1.1 %s\r\nServer: fx\r\nContent-Type: text/html\r\n%s\r\n'%(st,extra)).encode()+(body or b'')
def cl(body,extra=''): return head('200 OK','Content-Length: %d\r\n%s'%(len(body),extra),body)
def chunk(b): return b''.join(b'%x\r\n%s\r\n'%(len(b[i:i+20]),b[i:i+20]) for i in range(0,len(b),20))+b'0\r\n\r\n'
TXT=b'plain text body, forty characters or more, end'
def frame(op,p): return bytes([0x80|op,len(p)])+p
def ws(c,rest):
    buf=rest
    while True:
        while len(buf)>=6 and len(buf)>=6+(buf[1]&127):
            n=buf[1]&127; k=buf[2:6]; p=bytes(x^k[i%4] for i,x in enumerate(buf[6:6+n])); op=buf[0]&15; buf=buf[6+n:]
            LOG.write(json.dumps({'ws':p.decode('latin1'),'op':op})+'\n')
            if op==8: return
            c.sendall(frame(1,b'echo '+p))
        d=c.recv(4096)
        if not d: return
        buf+=d
def serve(c):
    try:
        buf=b''; c.settimeout(20)
        while True:
            while b'\r\n\r\n' not in buf:
                d=c.recv(65536)
                if not d: return
                buf+=d
            i=buf.index(b'\r\n\r\n')+4; h=buf[:i]; buf=buf[i:]
            LOG.write(json.dumps({'req':h.decode('latin1')})+'\n')
            p=h.split(b' ')[1].decode().split('?')[0]
            if p=='/100': c.sendall(b'HTTP/1.1 100 Continue\r\nX-Interim: 1\r\n\r\n'+cl(TXT))
            elif p=='/103': c.sendall(b'HTTP/1.1 103 Early Hints\r\nLink: </s.css>; rel=preload\r\n\r\n'+cl(TXT))
            elif p=='/gz': c.sendall(cl(gzip.compress(TXT),'Content-Encoding: gzip\r\nETag: "e"\r\n'))
            elif p=='/gzc': c.sendall(head('200 OK','Content-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n',chunk(gzip.compress(TXT))))
            elif p=='/chunk': c.sendall(head('200 OK','Transfer-Encoding: chunked\r\n',chunk(TXT)))
            elif p=='/mod': c.sendall(cl(PAGE,'Set-Cookie: s=1; Path=/; Secure; HttpOnly\r\n'))
            elif p=='/noanswer': c.close(); return
            elif p=='/ws':
                k=[l.split(b':',1)[1].strip() for l in h.split(b'\r\n') if l.lower().startswith(b'sec-websocket-key')][0]
                c.sendall(b'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: '+base64.b64encode(hashlib.sha1(k+b'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest())+b'\r\n\r\n'); ws(c,buf); return
            else: c.sendall(cl(TXT))
    except OSError: pass
    finally: c.close()
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('127.0.0.1',18491)); s.listen(50)
while True: threading.Thread(target=serve,args=(s.accept()[0],),daemon=True).start()
