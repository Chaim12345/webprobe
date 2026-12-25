import socket,json,os,sys,time,base64
IO='/var/tmp/ps1/io/'; OUT='/var/tmp/ps1/out/'; PROXY=18490; T='127.0.0.1:18491'; n=[0]; res={}
def cmd(line,wait=60):
    n[0]+=1; open(IO+'%d.t'%n[0],'w').write(line); os.rename(IO+'%d.t'%n[0],IO+'%d.cmd'%n[0])
    for _ in range(wait*5):
        if os.path.exists(IO+'%d.done'%n[0]): r=open(IO+'%d.done'%n[0]).read(); print(n[0],line,'->',r,flush=True); return r
        time.sleep(.2)
    sys.exit('no answer to '+line)
def opts(tree):
    f=OUT+'opt-%d.json'%(n[0]+1); json.dump(tree,open(f,'w')); cmd('import '+f); time.sleep(.7)
def raw(data,idle=4):
    c=socket.create_connection(('127.0.0.1',PROXY),10); c.settimeout(idle); c.sendall(data); out=b''; end='idle'
    try:
        while True:
            d=c.recv(65536)
            if not d: end='closed'; break
            out+=d
    except socket.timeout: pass
    except OSError as e: end=type(e).__name__
    c.close(); return out,end
def get(step,path,host=T,extra=''):
    out,end=raw(('GET http://%s%s?s=%s HTTP/1.1\r\nHost: %s\r\nAccept: */*\r\n%s\r\n'%(host,path,step,host,extra)).encode(),12 if host!=T else 3)
    res['%s %s%s'%(step,'' if host==T else host,path)]={'client':out.decode('latin1'),'end':end}
    print(step,path,end,len(out),flush=True)
cmd('interceptoff'); cmd('export '+OUT+'defaults.json')
D=json.load(open(OUT+'defaults.json')); D=D.get('project_options',D) if 'proxy' not in D else D
misc=D['proxy']['miscellaneous']; mod=D['proxy']['response_modification']; st=(D.get('http') or D['project_options']['http'])['status_100_responses']
http=lambda v:{'project_options':{'http':{'status_100_responses':dict(st,**v)}}}
M=lambda v:{'proxy':{'miscellaneous':dict(misc,**v)}}
R=lambda v:{'proxy':{'response_modification':dict(mod,**v)}}
for p in ('/100','/103','/gz','/gzc','/chunk','/mod'): get('default',p)
get('default','/ae',extra='Accept-Encoding: gzip, deflate, br, zstd, compress, xz, identity;q=0.5\r\n')
for h,p in ((T,'/noanswer'),('127.0.0.1:18499','/refused'),('nohost.invalid','/nohost')): get('default',p,h)
opts(http({'remove_100_continue_responses':True})); get('remove100','/100'); get('remove100','/103')
opts(http({'understand_100_continue_responses':False})); get('no-understand100','/100'); get('no-understand100','/103')
opts(http({}))
opts(M({'use_http_10_in_requests_to_server':True})); get('http10server','/chunk'); get('http10server','/gz')
opts(M({'use_http_10_in_responses_to_client':True})); get('http10client','/chunk'); get('http10client','/gz'); get('http10client','/x')
opts(M({'suppress_burp_error_messages_in_browser':True}))
for h,p in ((T,'/noanswer'),('127.0.0.1:18499','/refused'),('nohost.invalid','/nohost')): get('suppress',p,h)
opts(M({'unpack_gzip_deflate_in_responses':False})); get('nounpack','/gz')
opts(M({}))
for k in mod: opts(R({k:True})); get('mod-'+k,'/mod')
opts(R({k:True for k in mod})); get('mod-all','/mod')
rule=[{'category':'literal','comment':'','enabled':True,'is_simple_match':True,'rule_type':'response_body','string_match':'type="hidden"','string_replace':'type="hidden" data-mr="1"'}]
opts({'proxy':{'match_replace_rules':rule,'response_modification':dict(mod,**({k:True for k in mod if 'unhide' in k}))}}); get('order','/mod')
opts({'proxy':{'match_replace_rules':[],'response_modification':mod}})
opts({'proxy':{'ssl_pass_through':{'automatically_add_entries_on_client_ssl_negotiation_failure':False,'rules':[{'enabled':True,'host':'^a\\.test$','protocol':'any'},{'enabled':True,'host':'^b\\.test$','port':'^443$','protocol':'any','file':''}]}}}); cmd('export '+OUT+'passthrough.json')
opts({'proxy':{'ssl_pass_through':D['proxy'].get('ssl_pass_through',{'rules':[]})}})
def mask(op,p): k=b'\1\2\3\4'; return bytes([0x80|op,0x80|len(p)])+k+bytes(x^k[i%4] for i,x in enumerate(p))
def ws(texts):
    c=socket.create_connection(('127.0.0.1',PROXY),10); c.settimeout(5)
    c.sendall(('GET http://%s/ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nOrigin: http://%s\r\n\r\n'%(T,T,T)).encode()); got=c.recv(4096); time.sleep(.5); out=[]
    for t in texts:
        c.sendall(mask(1,t))
        try: out.append(c.recv(4096).decode('latin1'))
        except socket.timeout: out.append(None)
    return got.decode('latin1'),out
res['ws']=ws([b'one',b'HOLD',b'three'])
get('last','/holdreq')
cmd('dump '+OUT+'history.json'); json.dump(res,open(OUT+'client.json','w'),indent=1); print('FINISHED')
