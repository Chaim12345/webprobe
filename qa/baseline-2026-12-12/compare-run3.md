# WebProbe-only run 3 (build 4a25ac60) on BurpSy demo-target

Scored with the 2026-12-07 manifest; the Burp columns are empty because Burp was not run here.

Manifest: 324 vulnerable rows (270 reachable from the GET seed list), 329 safe rows.

| | found | false positives | issues reported (path, name) |
|---|---|---|---|
| Burp | 0 | 0 | 0 |
| WebProbe | 93 | 4 | 490 |

Found by both: 0. Burp only: 0. WebProbe only: 93.

## Per issue name (vulnerable rows)

| issue | rows | GET-seeded | Burp | WebProbe | both |
|---|---|---|---|---|---|
| Backup file | 1 | 1 | 0 | 1 | 0 |
| CSS injection (reflected) | 1 | 1 | 0 | 1 | 0 |
| CSS injection (stored) | 1 | 1 | 0 | 1 | 0 |
| Client-side HTTP parameter pollution (reflected) | 1 | 1 | 0 | 1 | 0 |
| Client-side HTTP parameter pollution (stored) | 1 | 1 | 0 | 1 | 0 |
| Client-side JSON injection (DOM-based) | 1 | 1 | 0 | 1 | 0 |
| Client-side XPath injection (DOM-based) | 1 | 1 | 0 | 1 | 0 |
| Client-side prototype pollution | 1 | 1 | 0 | 1 | 0 |
| Content security policy: allowlisted script resources | 1 | 1 | 0 | 1 | 0 |
| Content security policy: allows untrusted script execution | 1 | 1 | 0 | 1 | 0 |
| Content security policy: allows untrusted style execution | 1 | 1 | 0 | 1 | 0 |
| Content security policy: malformed syntax | 1 | 1 | 0 | 1 | 0 |
| Cookie manipulation (DOM-based) | 1 | 1 | 0 | 1 | 0 |
| Cookie without HttpOnly flag set | 1 | 1 | 0 | 1 | 0 |
| Credit card numbers disclosed | 1 | 1 | 0 | 1 | 0 |
| Cross-domain POST | 1 | 1 | 0 | 1 | 0 |
| Cross-domain Referer leakage | 1 | 1 | 0 | 1 | 0 |
| Cross-domain script include | 1 | 1 | 0 | 1 | 0 |
| Cross-origin resource sharing | 1 | 1 | 0 | 1 | 0 |
| Cross-origin resource sharing: arbitrary origin trusted | 1 | 1 | 0 | 1 | 0 |
| Cross-site scripting (DOM-based) | 1 | 1 | 0 | 1 | 0 |
| Denial of service (DOM-based) | 1 | 1 | 0 | 1 | 0 |
| Document domain manipulation (DOM-based) | 1 | 1 | 0 | 1 | 0 |
| Duplicate cookies set | 1 | 1 | 0 | 1 | 0 |
| Email addresses disclosed | 1 | 1 | 0 | 1 | 0 |
| File path manipulation | 2 | 2 | 0 | 1 | 0 |
| File upload functionality | 2 | 1 | 0 | 1 | 0 |
| Flash cross-domain policy | 1 | 1 | 0 | 1 | 0 |
| Form action hijacking (reflected) | 1 | 1 | 0 | 1 | 0 |
| Form action hijacking (stored) | 1 | 1 | 0 | 1 | 0 |
| GraphQL endpoint discovered | 1 | 0 | 0 | 1 | 0 |
| HTML uses unrecognized charset | 1 | 1 | 0 | 1 | 0 |
| HTML5 storage manipulation (DOM-based) | 1 | 1 | 0 | 1 | 0 |
| HTML5 web message manipulation (DOM-based) | 1 | 1 | 0 | 1 | 0 |
| HTTP TRACE method is enabled | 1 | 1 | 0 | 1 | 0 |
| Input returned in response (reflected) | 1 | 1 | 0 | 1 | 0 |
| JavaScript injection (DOM-based) | 1 | 1 | 0 | 1 | 0 |
| Link manipulation (DOM-based) | 1 | 1 | 0 | 1 | 0 |
| Link manipulation (reflected) | 1 | 1 | 0 | 1 | 0 |
| Link manipulation (stored) | 1 | 1 | 0 | 1 | 0 |
| Long redirection response | 1 | 1 | 0 | 1 | 0 |
| OS command injection | 1 | 1 | 0 | 1 | 0 |
| OpenAPI definition found (active scan check) | 1 | 1 | 0 | 1 | 0 |
| OpenAPI definition found (passive scan check) | 1 | 1 | 0 | 1 | 0 |
| Password submitted using GET method | 1 | 1 | 0 | 1 | 0 |
| Path-relative style sheet import | 1 | 1 | 0 | 1 | 0 |
| Private IP addresses disclosed | 1 | 1 | 0 | 1 | 0 |
| Referer-dependent response | 1 | 1 | 0 | 1 | 0 |
| Robots.txt file | 1 | 1 | 0 | 1 | 0 |
| Server-side template injection | 1 | 1 | 0 | 1 | 0 |
| Silverlight cross-domain policy | 1 | 1 | 0 | 1 | 0 |
| Social security numbers disclosed | 1 | 1 | 0 | 1 | 0 |
| Source code disclosure | 1 | 1 | 0 | 1 | 0 |
| User agent-dependent response | 1 | 1 | 0 | 1 | 0 |
| Web cache poisoning | 3 | 3 | 0 | 1 | 0 |
| WebSocket URL poisoning (DOM-based) | 1 | 1 | 0 | 1 | 0 |
| XPath injection | 1 | 1 | 0 | 1 | 0 |
| Client-side template injection | 4 | 4 | 0 | 2 | 0 |
| Input returned in response (stored) | 2 | 2 | 0 | 2 | 0 |
| LDAP injection | 2 | 2 | 0 | 2 | 0 |
| Open redirection (reflected) | 2 | 2 | 0 | 2 | 0 |
| Cross-site scripting (stored) | 5 | 3 | 0 | 3 | 0 |
| HTTP response header injection | 4 | 4 | 0 | 3 | 0 |
| Cross-site scripting (reflected) | 12 | 11 | 0 | 4 | 0 |
| SQL injection | 28 | 26 | 0 | 18 | 0 |

Issue names neither scanner found on any row: 142 of 207.

## Burp only (WebProbe misses)


## WebProbe only

- Backup file: /rf/backup/notes.txt
- CSS injection (reflected): /fn/reflect/theme
- CSS injection (stored): /st/theme
- Client-side HTTP parameter pollution (reflected): /fn/reflect/widget
- Client-side HTTP parameter pollution (stored): /st/widget
- Client-side JSON injection (DOM-based): /dm/json
- Client-side XPath injection (DOM-based): /dm/xpath
- Client-side prototype pollution: /dm/proto
- Client-side template injection: /dm/template-bind
- Client-side template injection: /dm/template-reflected
- Content security policy: allowlisted script resources: /an/csp/allowlisted
- Content security policy: allows untrusted script execution: /an/csp/untrusted-script
- Content security policy: allows untrusted style execution: /an/csp/untrusted-style
- Content security policy: malformed syntax: /an/csp/malformed
- Cookie manipulation (DOM-based): /dom/cookie
- Cookie without HttpOnly flag set: /an/cookie-no-httponly
- Credit card numbers disclosed: /an/disclosure/cc
- Cross-domain POST: /px/xdomain
- Cross-domain Referer leakage: /px/referer
- Cross-domain script include: /an/cross-domain-script
- Cross-origin resource sharing: /rm/catalog
- Cross-origin resource sharing: arbitrary origin trusted: /api/data
- Cross-site scripting (DOM-based): /dom/innerhtml
- Cross-site scripting (reflected): /account
- Cross-site scripting (reflected): /frag/img
- Cross-site scripting (reflected): /ij/xss/decode/url
- Cross-site scripting (reflected): /search
- Cross-site scripting (stored): /frag/comments
- Cross-site scripting (stored): /nullbyte/comments
- Cross-site scripting (stored): /st/note
- Denial of service (DOM-based): /dm/dos
- Document domain manipulation (DOM-based): /dm/docdomain
- Duplicate cookies set: /hd/dup-cookie
- Email addresses disclosed: /an/disclosure/email
- File path manipulation: /fr/documents
- File upload functionality: /rm/upload
- Flash cross-domain policy: /crossdomain.xml
- Form action hijacking (reflected): /fn/reflect/checkout
- Form action hijacking (stored): /st/form
- GraphQL endpoint discovered: /graphql
- HTML uses unrecognized charset: /an/bad-charset
- HTML5 storage manipulation (DOM-based): /dom/storage
- HTML5 web message manipulation (DOM-based): /dm/webmsg
- HTTP TRACE method is enabled: /
- HTTP response header injection: /crlf/r/home
- HTTP response header injection: /crlf/ref
- HTTP response header injection: /echo
- Input returned in response (reflected): /rf/greeting
- Input returned in response (stored): /comment
- Input returned in response (stored): /st/feedback
- JavaScript injection (DOM-based): /dom/eval
- LDAP injection: /directory
- LDAP injection: /directory/login
- Link manipulation (DOM-based): /dm/link
- Link manipulation (reflected): /profile
- Link manipulation (stored): /st/bookmark
- Long redirection response: /px/longredirect
- OS command injection: /ping
- Open redirection (reflected): /redirect
- Open redirection (reflected): /redirect/origin
- OpenAPI definition found (active scan check): /swagger.json
- OpenAPI definition found (passive scan check): /rm/api-docs
- Password submitted using GET method: /px/getpw
- Path-relative style sheet import: /dm/prssi
- Private IP addresses disclosed: /an/disclosure/private-ip
- Referer-dependent response: /rf/article
- Robots.txt file: /robots.txt
- SQL injection: /ij/books
- SQL injection: /ij/dberr/clickhouse/accounts
- SQL injection: /ij/dberr/firebird/accounts
- SQL injection: /ij/dberr/h2/accounts
- SQL injection: /ij/dberr/hsqldb/accounts
- SQL injection: /ij/dberr/snowflake/accounts
- SQL injection: /ij/dberr/sqlite/accounts
- SQL injection: /ij/dyn/catalog
- SQL injection: /ij/dyn/members
- SQL injection: /ij/net/hosts
- SQL injection: /ij/sqli/union-echo
- SQL injection: /ij/stacked/mysql/items
- SQL injection: /ij/stacked/single/items
- SQL injection: /ij/union/cars
- SQL injection: /ij/union/cars-noorder
- SQL injection: /ij/union/staff
- SQL injection: /login
- SQL injection: /products
- Server-side template injection: /greet
- Silverlight cross-domain policy: /clientaccesspolicy.xml
- Social security numbers disclosed: /an/disclosure/ssn
- Source code disclosure: /an/disclosure/source
- User agent-dependent response: /rf/catalogue
- Web cache poisoning: /hd/cache-poison
- WebSocket URL poisoning (DOM-based): /dm/websocket
- XPath injection: /search/xpath

## False positives (issue of the row's name on a path marked safe)

- WebProbe: DOM data manipulation (DOM-based): /dm/safe/domdata
- WebProbe: SQL injection: /ij/net/ping
- WebProbe: Cross-site scripting (reflected): /safe/frag/img/inert
- WebProbe: Spoofable client IP address: /wsip/safe/echo-headers
