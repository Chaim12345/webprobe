import json,re,difflib
O='/var/tmp/ps1/out/'; c=json.load(open(O+'client.json')); 
sp=lambda t: re.sub(r'>(?=<)','>\n',t).split('\n')
base=c['default /mod']['client']; print(base)
for k,v in c.items():
    if (k.startswith('mod') or k.startswith('order')):
        print('##',k); print('\n'.join(l for l in difflib.unified_diff(sp(base),sp(v['client']),lineterm='',n=0) if not l.startswith(('---','+++','@@'))) or 'NO CHANGE')
d=json.load(open(O+'passthrough.json')); print(json.dumps((d.get('proxy') or d['project_options']['proxy'])['ssl_pass_through'],indent=1))
d=json.load(open(O+'defaults.json')); print(list(d)); print(json.dumps(d['proxy']['response_modification'])); print(json.dumps(d['proxy']['ssl_pass_through'])); print(open(O+'opt-19.json').read())
