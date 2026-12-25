# Parity 2026-12-25: stopped Burp scan and WebProbe default run on BurpSy demo-target

Burp: Burp Suite Professional 2026.11.3 (55239). WebProbe: 68e59241.

The Burp scan was stopped before it finished. Every Burp figure is a lower bound, and a row Burp did not report means nothing.

## Rows found, strict tally

| rows counted | of | Burp (lower bound) | WebProbe | both |
|---|---:|---:|---:|---:|
| all | 324 | 72 | 100 | 72 |
| Burp issue type | 234 | 72 | 100 | 72 |
| Burp issue type, GET | 214 | 71 | 98 | 71 |

## Rows found, with DOM alias tally

| rows counted | of | Burp (lower bound) | WebProbe | both |
|---|---:|---:|---:|---:|
| all | 324 | 83 | 112 | 83 |
| Burp issue type | 234 | 83 | 112 | 83 |
| Burp issue type, GET | 214 | 82 | 110 | 82 |

## Rows Burp reported and WebProbe did not

None.

## Labelled false positives

- Burp (lower bound): DOM data manipulation (DOM-based): /dm/safe/domdata
- Burp (lower bound): SQL injection: /ij/net/ping
- Burp (lower bound): Cross-site scripting (reflected): /safe/frag/img/inert
- WebProbe: SQL injection: /ij/net/ping
- WebProbe: Cross-site scripting (reflected): /safe/frag/img/inert
- WebProbe: Spoofable client IP address: /wsip/safe/echo-headers

## Reflected XSS reported on paths that have only safe rows

Unlabelled reports are not adjudicated: they are neither false positives nor extra finds. The Burp scan was unfinished: do not compare the two counts.

| | paths | labelled false positive | unlabelled, by content type |
|---|---:|---:|---|
| burp (lower bound) | 5 | 1 | application/json 1, text/html 1, text/plain 2 |
| webprobe | 29 | 1 | text/html 4, text/plain 24 |
