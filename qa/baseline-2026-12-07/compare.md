# Baseline 2026-12-07: Burp 52685 and WebProbe on BurpSy demo-target

Manifest: 324 vulnerable rows (270 reachable from the GET seed list), 329 safe rows.

| | found | false positives | issues reported (path, name) |
|---|---|---|---|
| Burp | 78 | 3 | 402 |
| WebProbe | 80 | 3 | 389 |

Found by both: 65. Burp only: 13. WebProbe only: 15.

## Per issue name (vulnerable rows)

| issue | rows | GET-seeded | Burp | WebProbe | both |
|---|---|---|---|---|---|
| Cross-site scripting (stored) | 5 | 3 | 3 | 0 | 0 |
| Cross-site scripting (reflected) | 12 | 11 | 4 | 2 | 2 |
| Input returned in response (stored) | 2 | 2 | 2 | 0 | 0 |
| Backup file | 1 | 1 | 1 | 0 | 0 |
| Client-side HTTP parameter pollution (stored) | 1 | 1 | 1 | 0 | 0 |
| Form action hijacking (stored) | 1 | 1 | 1 | 0 | 0 |
| Link manipulation (stored) | 1 | 1 | 1 | 0 | 0 |
| OS command injection | 1 | 1 | 1 | 0 | 0 |
| Vulnerable JavaScript dependency | 1 | 1 | 1 | 0 | 0 |
| Client-side HTTP parameter pollution (reflected) | 1 | 1 | 1 | 1 | 1 |
| Client-side template injection | 4 | 4 | 2 | 2 | 2 |
| Content security policy: allowlisted script resources | 1 | 1 | 1 | 1 | 1 |
| Content security policy: allows untrusted script execution | 1 | 1 | 1 | 1 | 1 |
| Content security policy: allows untrusted style execution | 1 | 1 | 1 | 1 | 1 |
| Content security policy: malformed syntax | 1 | 1 | 1 | 1 | 1 |
| Cookie without HttpOnly flag set | 1 | 1 | 1 | 1 | 1 |
| Credit card numbers disclosed | 1 | 1 | 1 | 1 | 1 |
| Cross-domain POST | 1 | 1 | 1 | 1 | 1 |
| Cross-domain Referer leakage | 1 | 1 | 1 | 1 | 1 |
| Cross-domain script include | 1 | 1 | 1 | 1 | 1 |
| Cross-origin resource sharing | 1 | 1 | 1 | 1 | 1 |
| Cross-origin resource sharing: arbitrary origin trusted | 1 | 1 | 1 | 1 | 1 |
| Duplicate cookies set | 1 | 1 | 1 | 1 | 1 |
| Email addresses disclosed | 1 | 1 | 1 | 1 | 1 |
| File path manipulation | 2 | 2 | 1 | 1 | 1 |
| File upload functionality | 2 | 1 | 1 | 1 | 1 |
| Flash cross-domain policy | 1 | 1 | 1 | 1 | 1 |
| GraphQL endpoint discovered | 1 | 0 | 1 | 1 | 1 |
| HTML uses unrecognized charset | 1 | 1 | 1 | 1 | 1 |
| HTTP TRACE method is enabled | 1 | 1 | 1 | 1 | 1 |
| Input returned in response (reflected) | 1 | 1 | 1 | 1 | 1 |
| LDAP injection | 2 | 2 | 2 | 2 | 2 |
| Link manipulation (reflected) | 1 | 1 | 1 | 1 | 1 |
| Long redirection response | 1 | 1 | 1 | 1 | 1 |
| Open redirection (reflected) | 2 | 2 | 2 | 2 | 2 |
| OpenAPI definition found (active scan check) | 1 | 1 | 1 | 1 | 1 |
| OpenAPI definition found (passive scan check) | 1 | 1 | 1 | 1 | 1 |
| Password submitted using GET method | 1 | 1 | 1 | 1 | 1 |
| Path-relative style sheet import | 1 | 1 | 1 | 1 | 1 |
| Private IP addresses disclosed | 1 | 1 | 1 | 1 | 1 |
| Referer-dependent response | 1 | 1 | 1 | 1 | 1 |
| Robots.txt file | 1 | 1 | 1 | 1 | 1 |
| SQL injection | 28 | 26 | 18 | 18 | 18 |
| Server-side template injection | 1 | 1 | 1 | 1 | 1 |
| Silverlight cross-domain policy | 1 | 1 | 1 | 1 | 1 |
| Social security numbers disclosed | 1 | 1 | 1 | 1 | 1 |
| Source code disclosure | 1 | 1 | 1 | 1 | 1 |
| User agent-dependent response | 1 | 1 | 1 | 1 | 1 |
| Web cache poisoning | 3 | 3 | 1 | 1 | 1 |
| XPath injection | 1 | 1 | 1 | 1 | 1 |
| CSS injection (reflected) | 1 | 1 | 0 | 1 | 0 |
| Client-side JSON injection (DOM-based) | 1 | 1 | 0 | 1 | 0 |
| Client-side XPath injection (DOM-based) | 1 | 1 | 0 | 1 | 0 |
| Client-side prototype pollution | 1 | 1 | 0 | 1 | 0 |
| Cookie manipulation (DOM-based) | 1 | 1 | 0 | 1 | 0 |
| Cross-site scripting (DOM-based) | 1 | 1 | 0 | 1 | 0 |
| Denial of service (DOM-based) | 1 | 1 | 0 | 1 | 0 |
| Document domain manipulation (DOM-based) | 1 | 1 | 0 | 1 | 0 |
| Form action hijacking (reflected) | 1 | 1 | 0 | 1 | 0 |
| HTML5 storage manipulation (DOM-based) | 1 | 1 | 0 | 1 | 0 |
| HTML5 web message manipulation (DOM-based) | 1 | 1 | 0 | 1 | 0 |
| HTTP response header injection | 4 | 4 | 2 | 3 | 2 |
| JavaScript injection (DOM-based) | 1 | 1 | 0 | 1 | 0 |
| Link manipulation (DOM-based) | 1 | 1 | 0 | 1 | 0 |
| WebSocket URL poisoning (DOM-based) | 1 | 1 | 0 | 1 | 0 |

Issue names neither scanner found on any row: 142 of 207.

## Burp only (WebProbe misses)

- Backup file: /rf/backup/notes.txt
- Client-side HTTP parameter pollution (stored): /st/widget
- Cross-site scripting (reflected): /frag/img
- Cross-site scripting (reflected): /ij/xss/decode/url
- Cross-site scripting (stored): /frag/comments
- Cross-site scripting (stored): /nullbyte/comments
- Cross-site scripting (stored): /st/note
- Form action hijacking (stored): /st/form
- Input returned in response (stored): /comment
- Input returned in response (stored): /st/feedback
- Link manipulation (stored): /st/bookmark
- OS command injection: /ping
- Vulnerable JavaScript dependency: /nt/static/jquery-1.6.1.js

## WebProbe only

- CSS injection (reflected): /fn/reflect/theme
- Client-side JSON injection (DOM-based): /dm/json
- Client-side XPath injection (DOM-based): /dm/xpath
- Client-side prototype pollution: /dm/proto
- Cookie manipulation (DOM-based): /dom/cookie
- Cross-site scripting (DOM-based): /dom/innerhtml
- Denial of service (DOM-based): /dm/dos
- Document domain manipulation (DOM-based): /dm/docdomain
- Form action hijacking (reflected): /fn/reflect/checkout
- HTML5 storage manipulation (DOM-based): /dom/storage
- HTML5 web message manipulation (DOM-based): /dm/webmsg
- HTTP response header injection: /crlf/r/home
- JavaScript injection (DOM-based): /dom/eval
- Link manipulation (DOM-based): /dm/link
- WebSocket URL poisoning (DOM-based): /dm/websocket

## False positives (issue of the row's name on a path marked safe)

- Burp: SQL injection: /ij/net/ping
- Burp: Cross-site scripting (reflected): /safe/frag/img/inert
- Burp: Spoofable client IP address: /wsip/safe/echo-headers
- WebProbe: DOM data manipulation (DOM-based): /dm/safe/domdata
- WebProbe: SQL injection: /ij/net/ping
- WebProbe: Spoofable client IP address: /wsip/safe/echo-headers
