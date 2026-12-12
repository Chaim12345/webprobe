"""Group the request heads a logging relay saw into check families.

    python3 -I breakdown.py HEADS_FILE

Each line of HEADS_FILE is one request head with CRLF written as 0x1f.
A request whose request line its URL usually has is grouped by the
header that differs (a header insertion point) or as a repeat of the
base request; any other is grouped by the payload in its request line.
Families are inferred from payload shapes, not reported by the scanner.
"""
import collections, re, sys, urllib.parse

RULES = [
    ('Time-based SQL and code injection', r"sleep\(|waitfor|benchmark\(|pg_sleep|dbms_pipe|time\.sleep|setTimeout"),
    ('OS command injection', r"ping -|\|\s*ping|;\s*ping|nslookup|`|\$\(|\|\|"),
    ('Path traversal and file read', r"\.\./|\.\.\\|win\.ini|etc/passwd|boot\.ini|file:"),
    ('LDAP injection', r"objectClass"),
    ('XPath injection', r"true\(\)|false\(\)|count\(/|name\(/"),
    ('SQL injection (boolean and error)', r"\(select (abs|sba)\(1\)\)|' ?(or|and) |\" ?(or|and) | (or|and) \d+=\d+|'\s*$|'=|\d+'|''|--|/\*"),
    ('Template and expression injection', r"\$\{|\{\{|#\{|<%|%\{\d+\*\d+\}|\[\[\d+\*\d+\]\]|\d+\*\d+"),
    ('XSS and reflection markers', r"<|>|&#|javascript:|onerror|alert\("),
    ('Backup and hidden file probes', r"(\.bak|\.old|_old|old|\.orig|\.tar|\.zip|\.gz|\.bz2|\.xz|\.7z|\.jar|\.war|\.ear|\.exe|\.cbz|\.rar|\.1|~| - Copy( \(\d\))?|\(copy\)|\(\d(nd|rd|th) copy\)|\(2nd copy\)|_backup|_bak|\.backup|\.save|\.swp|\.tmp|\.txt)(\?|$)|Copy (\(\d\) )?of |/(old|bak|backup)_|[a-z]bak$|_bak$|\.(ar|lzma|wim|a|ear)$|inc$|\((another|third|\w+) copy\)$"),
    ('Web cache deception and path confusion', r"\.css(\?|$)|#|\.js(\?|$)"),
    ('Added or renamed parameters', r"[?&][a-z0-9]{8,12}=1|[?&]1=1"),
    ('External URL probes (redirect, link, SSRF)', r"https?://[a-z0-9-]+\.example"),
    ('Quote probes in the path', r"['\"](/|$|\?)"),
    ('Random value or path segment (reflection, discovery)', r"[a-z0-9]{10,}"),
]

heads = [l.rstrip('\n').split('\x1f') for l in open(sys.argv[1], encoding='latin-1')]
by_line = collections.defaultdict(list)
for h in heads:
    by_line[h[0]].append(h)
usual = {line: set(collections.Counter(tuple(sorted(x[1:])) for x in hs).most_common(1)[0][0])
         for line, hs in by_line.items() if len(hs) >= 20}
out = collections.Counter()
for h in heads:
    line = h[0]
    if line in usual:
        changed = sorted({e.split(':')[0] for e in set(h[1:]) ^ usual[line]})
        if not changed:
            out['Repeat of the base request'] += 1
        elif len(changed) == 1:
            out['Header insertion point: ' + changed[0]] += 1
        else:
            out['Several headers changed (browser-like crawl request)'] += 1
        continue
    target = urllib.parse.unquote_plus(re.sub(r'^\S+ (.*) HTTP/\S+$', r'\1', line))
    for name, rx in RULES:
        if re.search(rx, target, re.I):
            out[name] += 1
            break
    else:
        out['Other (discovery, random paths, crawl)'] += 1
total = len(heads)
print('| requests | share | family |\n|---:|---:|---|')
for k, v in out.most_common():
    print(f'| {v} | {100 * v / total:.1f}% | {k} |')
print(f'| {total} | 100% | total |')
