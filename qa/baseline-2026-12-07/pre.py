import json
man=json.load(open('manifest.json')); c=json.load(open('compare.json'))
want={tuple(x) for x in c['burp_only']}
def p(path): return path.split('?')[0].rstrip('/') or '/'
urls=sorted({'http://127.0.0.1:3011'+r['path'] for r in man if r['method']=='GET' and not r['listener'] and (p(r['path']),r['row']) in want})
open('pre-urls.txt','w').write('\n'.join(urls)+'\n'); print(len(urls))
