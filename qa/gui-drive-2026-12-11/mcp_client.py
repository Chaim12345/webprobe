"""Minimal MCP stdio client for egui-mcp: python3 mcp.py serve <fifo-dir> runs a
server loop reading one JSON request per line from <dir>/in and writing
results to <dir>/out.N; simpler: used as a library from drive scripts."""
import json, subprocess, sys, base64, os, time

class Client:
    def __init__(self, exe):
        self.p = subprocess.Popen([exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=open(os.path.join(os.path.dirname(__file__), 'mcp-stderr.txt'), 'w'), text=True)
        self.n = 0
        self.rpc('initialize', {'protocolVersion': '2024-11-05', 'capabilities': {},
                                'clientInfo': {'name': 'drive', 'version': '0'}})
        self.send({'jsonrpc': '2.0', 'method': 'notifications/initialized'})

    def send(self, m):
        self.p.stdin.write(json.dumps(m) + '\n'); self.p.stdin.flush()

    def rpc(self, method, params):
        self.n += 1
        self.send({'jsonrpc': '2.0', 'id': self.n, 'method': method, 'params': params})
        while True:
            line = self.p.stdout.readline()
            if not line:
                raise RuntimeError('server exited')
            m = json.loads(line)
            if m.get('id') == self.n:
                if 'error' in m:
                    raise RuntimeError(m['error'])
                return m['result']

    def call(self, name, **args):
        r = self.rpc('tools/call', {'name': name, 'arguments': args})
        out = []
        for c in r.get('content', []):
            if c.get('type') == 'text':
                out.append(c['text'])
            elif c.get('type') == 'image':
                out.append(('image', c['data']))
        if r.get('isError'):
            raise RuntimeError(f'{name}: {out}')
        return out

    def shot(self, path, **args):
        for c in self.call('ui_screenshot', **args):
            if isinstance(c, tuple):
                open(path, 'wb').write(base64.b64decode(c[1]))
                return path
        return None
