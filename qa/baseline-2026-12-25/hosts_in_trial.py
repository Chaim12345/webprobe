import glob,re,sys,base64,collections
from urllib.parse import unquote_to_bytes as uq
D=sys.argv[1]
REQ=re.compile(rb'(?:\A|(?<=\n))(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|TRACE|CONNECT|PROPFIND|[A-Z]{3,12}) [^\r\n]* HTTP/[0-9.]+\r?\n')
TLD=rb'(?:com|net|org|io|me|pro|fun|online|site|co|uk|de|test|local|internal|invalid|example|lan|xyz|info|biz|cloud|app|dev|gov|edu)'
DOM=re.compile(rb'(?i)(?<![a-z0-9_-])((?:[a-z0-9_-]+\.)+'+TLD+rb')(?![a-z0-9_.-])')
AUTH=re.compile(rb'(?i)(?:[a-z][a-z0-9+.-]*:)?//([a-z0-9._@\[\]:-]+)')
IP=re.compile(rb'(?<![0-9.])((?:[0-9]{1,3}\.){3}[0-9]{1,3})(?![0-9.])')
HOST=re.compile(rb'(?im)^Host:[ \t]*([^\r\n]*)')
B64=re.compile(rb'[A-Za-z0-9+/]{16,}={0,2}')
COLL=re.compile(rb'(?i)oastify|burpcollaborator|interact\.sh|oast\.')
def views(b):
    yield b
    d=uq(b.replace(b'+',b' ')); yield d; yield uq(d)
    for m in B64.findall(d):
        try: yield base64.b64decode(m+b'='*(-len(m)%4))
        except Exception: pass
total=0; other=0; coll=0; names=collections.Counter(); kinds=collections.Counter(); files=sorted(glob.glob(D+'/c2s-*.bin'))
for f in files:
    b=open(f,'rb').read()
    st=[m.start() for m in REQ.finditer(b)] or ([0] if b else [])
    for i,s in enumerate(st):
        r=b[s:st[i+1] if i+1<len(st) else len(b)]
        total+=1; found=set()
        for h in HOST.findall(r):
            if h.strip()!=b'127.0.0.1:3011': found.add(('Host header',h.strip()))
        r=re.sub(rb'(?im)^(User-Agent|Sec-CH-UA[A-Za-z-]*):[^\r\n]*\r?\n',lambda m: m.group(0) if (COLL.search(m.group(0)) or DOM.search(m.group(0)) or AUTH.search(m.group(0))) else b'',r)
        for v in views(r):
            if COLL.search(v): found.add(('COLLABORATOR',b'yes'))
            for h in DOM.findall(v): found.add(('domain',h.lower()))
            for h in AUTH.findall(v):
                if h.split(b'@')[-1] not in (b'127.0.0.1:3011',): found.add(('authority',h.lower()))
            for h in IP.findall(v):
                if h!=b'127.0.0.1': found.add(('ip',h))
        if found: other+=1
        if any(k=='COLLABORATOR' for k,_ in found): coll+=1
        for k,v in found: names[(k,v.decode(errors='replace'))]+=1
print('connections',len(files),'requests',total,'with another host name or address',other,'with a Collaborator name',coll)
for (k,v),c in names.most_common(): print(f'{c:5d}  {k:12s} {v}')
