# BurpSy rows WebProbe did not find

324 vulnerable rows, 93 found, 231 missed.

| class | missed rows |
|---|---:|
| GET-reachable | 101 |
| not-burp | 56 |
| non-GET | 52 |
| dormant | 13 |
| https-only | 5 |
| collaborator | 2 |
| excluded | 1 |
| retirejs | 1 |

## By issue type (types with a miss)

| issue type | rows | missed | missed by class |
|---|---:|---:|---|
| SQL injection | 28 | 10 | GET-reachable 9, non-GET 1 |
| Cross-site scripting (reflected) | 12 | 8 | GET-reachable 7, non-GET 1 |
| Cookie prefix requirements not met | 7 | 7 | not-burp 7 |
| JWT signature not verified | 7 | 7 | GET-reachable 7 |
| Broken access control | 5 | 5 | non-GET 3, GET-reachable 2 |
| Insecure deserialization | 5 | 5 | not-burp 5 |
| Insecure direct object reference | 5 | 5 | not-burp 5 |
| NoSQL injection | 5 | 5 | not-burp 4, non-GET 1 |
| Username enumeration | 4 | 4 | non-GET 4 |
| Host header injection | 3 | 3 | not-burp 3 |
| JWT credential insufficiently protected | 3 | 3 | not-burp 3 |
| LLM prompt injection | 3 | 3 | not-burp 2, non-GET 1 |
| Password hash with insufficient computational effort | 3 | 3 | non-GET 2, not-burp 1 |
| Predictable session token | 3 | 3 | non-GET 3 |
| Server-side parameter pollution (query string) | 3 | 3 | not-burp 2, non-GET 1 |
| Session cookie without SameSite protection | 3 | 3 | not-burp 3 |
| Access control bypass via spoofed client IP header | 2 | 2 | not-burp 2 |
| Authentication attempts not rate limited | 2 | 2 | non-GET 2 |
| Client-side template injection | 4 | 2 | GET-reachable 2 |
| Cross-site WebSocket hijacking | 2 | 2 | not-burp 2 |
| Cross-site scripting (stored) | 5 | 2 | non-GET 2 |
| File path traversal | 2 | 2 | GET-reachable 1, non-GET 1 |
| Frameable response (potential Clickjacking) | 2 | 2 | GET-reachable 2 |
| JWT algorithm confusion | 2 | 2 | not-burp 2 |
| JWT expired token accepted | 2 | 2 | not-burp 2 |
| Out-of-band resource load (HTTP) | 2 | 2 | collaborator 2 |
| Password reset token leaked via Referer | 2 | 2 | non-GET 2 |
| Privilege escalation via forged client-side state | 2 | 2 | not-burp 2 |
| SSI injection | 2 | 2 | GET-reachable 2 |
| Server-side parameter pollution (structured data) | 2 | 2 | non-GET 2 |
| Session token in URL | 2 | 2 | GET-reachable 2 |
| Spoofable client IP address | 2 | 2 | GET-reachable 2 |
| Subdomain takeover | 2 | 2 | not-burp 2 |
| Weak hash algorithm applied to input | 2 | 2 | not-burp 2 |
| Web cache poisoning | 3 | 2 | GET-reachable 2 |
| XML external entity injection | 2 | 2 | non-GET 2 |
| ASP.NET ViewState without MAC enabled | 1 | 1 | GET-reachable 1 |
| ASP.NET debugging enabled | 1 | 1 | GET-reachable 1 |
| ASP.NET tracing enabled | 1 | 1 | GET-reachable 1 |
| Ajax request header manipulation (DOM-based) | 1 | 1 | GET-reachable 1 |
| Ajax request header manipulation (reflected DOM-based) | 1 | 1 | GET-reachable 1 |
| Ajax request header manipulation (stored DOM-based) | 1 | 1 | dormant 1 |
| Base64-encoded data in parameter | 1 | 1 | GET-reachable 1 |
| Block cipher in ECB mode applied to input | 1 | 1 | not-burp 1 |
| Browser cross-site scripting filter disabled | 1 | 1 | excluded 1 |
| Cacheable HTTPS response | 1 | 1 | https-only 1 |
| Cleartext submission of password | 1 | 1 | GET-reachable 1 |
| Client-side JSON injection (reflected DOM-based) | 1 | 1 | GET-reachable 1 |
| Client-side JSON injection (stored DOM-based) | 1 | 1 | dormant 1 |
| Client-side XPath injection (reflected DOM-based) | 1 | 1 | GET-reachable 1 |
| Client-side XPath injection (stored DOM-based) | 1 | 1 | dormant 1 |
| Content security policy: allows clickjacking | 1 | 1 | GET-reachable 1 |
| Content security policy: allows form hijacking | 1 | 1 | GET-reachable 1 |
| Content security policy: not enforced | 1 | 1 | GET-reachable 1 |
| Content type incorrectly stated | 1 | 1 | GET-reachable 1 |
| Content type is not specified | 1 | 1 | GET-reachable 1 |
| Cookie manipulation (reflected DOM-based) | 1 | 1 | GET-reachable 1 |
| Cookie manipulation (stored DOM-based) | 1 | 1 | dormant 1 |
| Cross-origin resource sharing: all subdomains trusted | 1 | 1 | GET-reachable 1 |
| Cross-origin resource sharing: unencrypted origin trusted | 1 | 1 | GET-reachable 1 |
| Cross-site request forgery | 1 | 1 | non-GET 1 |
| Cross-site scripting (reflected DOM-based) | 1 | 1 | GET-reachable 1 |
| Cross-site scripting (stored DOM-based) | 1 | 1 | dormant 1 |
| DOM data manipulation (DOM-based) | 1 | 1 | GET-reachable 1 |
| DOM data manipulation (stored DOM-based) | 1 | 1 | dormant 1 |
| Database connection string disclosed | 1 | 1 | GET-reachable 1 |
| Denial of service (reflected DOM-based) | 1 | 1 | GET-reachable 1 |
| Denial of service (stored DOM-based) | 1 | 1 | dormant 1 |
| Directory listing | 1 | 1 | GET-reachable 1 |
| Document domain manipulation (reflected DOM-based) | 1 | 1 | GET-reachable 1 |
| Document domain manipulation (stored DOM-based) | 1 | 1 | dormant 1 |
| Expression Language injection | 1 | 1 | GET-reachable 1 |
| File path manipulation | 2 | 1 | GET-reachable 1 |
| File upload functionality | 2 | 1 | non-GET 1 |
| GraphQL content type not validated | 1 | 1 | non-GET 1 |
| GraphQL debug information disclosed | 1 | 1 | non-GET 1 |
| GraphQL endpoint found | 1 | 1 | non-GET 1 |
| GraphQL introspection enabled | 1 | 1 | non-GET 1 |
| GraphQL query batching enabled | 1 | 1 | non-GET 1 |
| GraphQL query depth not limited | 1 | 1 | non-GET 1 |
| GraphQL suggestions enabled | 1 | 1 | non-GET 1 |
| HTML does not specify charset | 1 | 1 | GET-reachable 1 |
| HTML5 storage manipulation (reflected DOM-based) | 1 | 1 | GET-reachable 1 |
| HTML5 storage manipulation (stored DOM-based) | 1 | 1 | dormant 1 |
| HTML5 web message manipulation (stored DOM-based) | 1 | 1 | dormant 1 |
| HTTP PUT method is enabled | 1 | 1 | GET-reachable 1 |
| HTTP response header injection | 4 | 1 | GET-reachable 1 |
| JWT arbitrary jku header supported | 1 | 1 | GET-reachable 1 |
| JWT arbitrary x5u header supported | 1 | 1 | GET-reachable 1 |
| JWT none algorithm supported | 1 | 1 | GET-reachable 1 |
| JWT private key disclosed | 1 | 1 | GET-reachable 1 |
| JWT self-signed JWK header supported | 1 | 1 | GET-reachable 1 |
| JWT signature truncated at null byte | 1 | 1 | not-burp 1 |
| JWT weak HMAC secret | 1 | 1 | GET-reachable 1 |
| JavaScript injection (reflected DOM-based) | 1 | 1 | GET-reachable 1 |
| JavaScript injection (stored DOM-based) | 1 | 1 | dormant 1 |
| Json Web Key Set disclosed | 1 | 1 | GET-reachable 1 |
| Link manipulation (reflected DOM-based) | 1 | 1 | GET-reachable 1 |
| Link manipulation (stored DOM-based) | 1 | 1 | dormant 1 |
| Mixed content | 1 | 1 | https-only 1 |
| Multiple content types specified | 1 | 1 | GET-reachable 1 |
| OAuth PKCE absent or downgraded | 1 | 1 | not-burp 1 |
| OAuth implicit flow | 1 | 1 | not-burp 1 |
| OAuth redirect_uri validation bypass | 1 | 1 | not-burp 1 |
| OAuth state parameter missing | 1 | 1 | not-burp 1 |
| Open redirection (DOM-based) | 1 | 1 | GET-reachable 1 |
| Open redirection (reflected DOM-based) | 1 | 1 | GET-reachable 1 |
| Open redirection (stored) | 1 | 1 | GET-reachable 1 |
| PHP code injection | 1 | 1 | GET-reachable 1 |
| Password field with autocomplete enabled | 1 | 1 | GET-reachable 1 |
| Password reset link over unencrypted HTTP | 1 | 1 | non-GET 1 |
| Password reset poisoning | 1 | 1 | non-GET 1 |
| Password reset requests not rate limited | 1 | 1 | non-GET 1 |
| Password reset token disclosed in response | 1 | 1 | non-GET 1 |
| Password reset token with insufficient entropy | 1 | 1 | non-GET 1 |
| Password reset token without expiry | 1 | 1 | non-GET 1 |
| Password returned in URL query string | 1 | 1 | GET-reachable 1 |
| Password returned in later response | 1 | 1 | GET-reachable 1 |
| Password stored in plaintext | 1 | 1 | non-GET 1 |
| Password value set in cookie | 1 | 1 | GET-reachable 1 |
| Perl code injection | 1 | 1 | GET-reachable 1 |
| Predictable password reset token | 1 | 1 | non-GET 1 |
| Private key disclosed | 1 | 1 | GET-reachable 1 |
| Python code injection | 1 | 1 | GET-reachable 1 |
| Race condition (single-packet) | 1 | 1 | non-GET 1 |
| React Server Components remote code execution (React2Shell) | 1 | 1 | GET-reachable 1 |
| Request URL override | 1 | 1 | GET-reachable 1 |
| Reusable password reset token | 1 | 1 | non-GET 1 |
| Ruby code injection | 1 | 1 | GET-reachable 1 |
| SMTP header injection | 1 | 1 | GET-reachable 1 |
| SQL injection (second order) | 1 | 1 | GET-reachable 1 |
| SQL statement in request parameter | 1 | 1 | non-GET 1 |
| Serialized object in HTTP message | 1 | 1 | GET-reachable 1 |
| Server-side JavaScript code injection | 1 | 1 | GET-reachable 1 |
| Server-side parameter pollution (REST path) | 1 | 1 | not-burp 1 |
| Server-side prototype pollution | 1 | 1 | non-GET 1 |
| Session fixation | 1 | 1 | non-GET 1 |
| Session not invalidated after logout | 1 | 1 | non-GET 1 |
| Strict transport security not enforced | 1 | 1 | https-only 1 |
| Suspicious input transformation (reflected) | 1 | 1 | GET-reachable 1 |
| Suspicious input transformation (stored) | 1 | 1 | GET-reachable 1 |
| TLS cookie without secure flag set | 1 | 1 | https-only 1 |
| Unencrypted communications | 1 | 1 | https-only 1 |
| Unidentified code injection | 1 | 1 | GET-reachable 1 |
| Vulnerable JavaScript dependency | 1 | 1 | retirejs 1 |
| Web cache deception | 1 | 1 | GET-reachable 1 |
| WebSocket URL poisoning (reflected DOM-based) | 1 | 1 | GET-reachable 1 |
| WebSocket URL poisoning (stored DOM-based) | 1 | 1 | dormant 1 |
| XML entity expansion | 1 | 1 | non-GET 1 |
| XML injection | 1 | 1 | GET-reachable 1 |

## GET-reachable misses

- ASP.NET ViewState without MAC enabled: `/an/viewstate`
- ASP.NET debugging enabled: `/rf/aspnet`
- ASP.NET tracing enabled: `/rf/aspnet/trace`
- Ajax request header manipulation (DOM-based): `/dm/ajax`
- Ajax request header manipulation (reflected DOM-based): `/dm/ajax-reflected`
- Base64-encoded data in parameter: `/an/b64-param`
- Broken access control: `/api/admin/users`
- Broken access control: `/fn/access/admin`
- Cleartext submission of password: `/px/cleartext`
- Client-side JSON injection (reflected DOM-based): `/dm/json-reflected`
- Client-side XPath injection (reflected DOM-based): `/dm/xpath-reflected`
- Client-side template injection: `/dm/template`
- Client-side template injection: `/dm/template-mustache`
- Content security policy: allows clickjacking: `/hd/csp-click`
- Content security policy: allows form hijacking: `/an/csp/form-hijack`
- Content security policy: not enforced: `/hd/csp-none`
- Content type incorrectly stated: `/an/wrong-content-type`
- Content type is not specified: `/px/noct`
- Cookie manipulation (reflected DOM-based): `/dm/cookie-reflected`
- Cross-origin resource sharing: all subdomains trusted: `/hd/cors-subs`
- Cross-origin resource sharing: unencrypted origin trusted: `/hd/cors-unenc`
- Cross-site scripting (reflected DOM-based): `/dm/xss-reflected`
- Cross-site scripting (reflected): `/cx/banner/view`
- Cross-site scripting (reflected): `/ij/xss/decode/backslash`
- Cross-site scripting (reflected): `/ij/xss/decode/html`
- Cross-site scripting (reflected): `/ij/xss/decode/invalid`
- Cross-site scripting (reflected): `/ij/xss/decode/overlong`
- Cross-site scripting (reflected): `/nullbyte/gallery`
- Cross-site scripting (reflected): `/nullbyte/img`
- DOM data manipulation (DOM-based): `/dm/domdata`
- Database connection string disclosed: `/api/debug`
- Denial of service (reflected DOM-based): `/dm/dos-reflected`
- Directory listing: `/an/disclosure/dir`
- Document domain manipulation (reflected DOM-based): `/dm/docdomain-reflected`
- Expression Language injection: `/ij/rewards` (the target only evaluates arithmetic such as `${7*7}`; Burp's `Zbhh` probe is `${"z<a>z".toString().replace(...)}`, which only a real Java EL engine evaluates)
- File path manipulation: `/ij/attachments` (the seed value `seed` names no file, so same-file paths like `./seed` and bogus paths both answer "attachment not found"; Burp's `Zsl1` comparison has nothing to tell apart)
- File path traversal: `/download` (by Burp's rule: the target also returns `/etc/passwd` for the `passwdX` negative control, and Burp's check `Zp3a.ZV` drops a hit whose control shows file content; Burp 2026.7.3 missed it too)
- Frameable response (potential Clickjacking): `/an/frameable`
- Frameable response (potential Clickjacking): `/an/frameable/any-ancestor`
- HTML does not specify charset: `/an/no-charset`
- HTML5 storage manipulation (reflected DOM-based): `/dm/storage-reflected`
- HTTP PUT method is enabled: `/burpsy-put-probe/seed.txt`
- HTTP response header injection: `/crlf/unicode`
- JWT arbitrary jku header supported: `/fn/jwt/jku`
- JWT arbitrary x5u header supported: `/fn/jwt/x5u`
- JWT none algorithm supported: `/jw/none`
- JWT private key disclosed: `/rm/jwks.json`
- JWT self-signed JWK header supported: `/jw/jwk`
- JWT signature not verified: `/jw/anysig`
- JWT signature not verified: `/jw/confusion/anyhs`
- JWT signature not verified: `/jw/empty`
- JWT signature not verified: `/jw/kid`
- JWT signature not verified: `/jw/kidsql`
- JWT signature not verified: `/jw/nosig`
- JWT signature not verified: `/rm/jwt`
- JWT weak HMAC secret: `/nt/session`
- JavaScript injection (reflected DOM-based): `/dm/js-reflected`
- Json Web Key Set disclosed: `/an/disclosure/jwks`
- Link manipulation (reflected DOM-based): `/dm/link-reflected`
- Multiple content types specified: `/px/multict`
- Open redirection (DOM-based): `/dom/redirect`
- Open redirection (reflected DOM-based): `/dm/redirect-reflected`
- Open redirection (stored): `/st/bookmark`
- PHP code injection: `/ij/scripts/php`
- Password field with autocomplete enabled: `/px/autocomplete`
- Password returned in URL query string: `/px/pwdquery`
- Password returned in later response: `/st/account/password`
- Password value set in cookie: `/px/pwdcookie`
- Perl code injection: `/ij/scripts/perl`
- Private key disclosed: `/an/disclosure/key`
- Python code injection: `/ij/scripts/python`
- React Server Components remote code execution (React2Shell): `/rm/react2shell`
- Request URL override: `/px/override`
- Ruby code injection: `/ij/scripts/ruby`
- SMTP header injection: `/mail/contact`
- SQL injection: `/ij/dialect/db2/ledger`
- SQL injection: `/ij/dialect/h2/cars`
- SQL injection: `/ij/dialect/hsqldb/parts`
- SQL injection: `/ij/dialect/mysql-filtered/orders`
- SQL injection: `/ij/dialect/mysql/orders`
- SQL injection: `/ij/dialect/oracle/staff`
- SQL injection: `/ij/dialect/sqlite/notes`
- SQL injection: `/ij/jobs` (`'||pg_sleep(n)--` is sent and does sleep, but the target caps every sleep at 5 s; Burp's `Zp0x` rule needs at least 75% of the 20 s asked for)
- SQL injection: `/ij/vehicles`
- SQL injection (second order): `/st/support/ticket`
- SSI injection: `/esi`
- SSI injection: `/include`
- Serialized object in HTTP message: `/an/serialized`
- Server-side JavaScript code injection: `/ij/scripts/node`
- Session token in URL: `/an/session`
- Session token in URL: `/jw/url`
- Spoofable client IP address: `/an/spoofable-ip`
- Spoofable client IP address: `/wsip/whoami`
- Suspicious input transformation (reflected): `/fn/reflect/mask`
- Suspicious input transformation (stored): `/st/profile/nickname`
- Unidentified code injection: `/note`
- Web cache deception: `/hd/cache-decept`
- Web cache poisoning: `/hd/cache-poison-cookie`
- Web cache poisoning: `/hd/cache-poison-route/notice`
- WebSocket URL poisoning (reflected DOM-based): `/dm/websocket-reflected`
- XML injection: `/ij/catalog`

## Burp issue types with no WebProbe hit in run 4, checked one by one

- Cross-origin resource sharing: unencrypted origin trusted, `/hd/cors-unenc`: the endpoint reflects every origin, so it is reported as the broader "arbitrary origin trusted" (and the generic CORS issue), as Burp's ordering does.
- Cross-origin resource sharing: all subdomains trusted, `/hd/cors-subs`: the endpoint sends a literal `Access-Control-Allow-Origin: https://*.evil.example`, which no browser honours and which no submitted subdomain origin is reflected into; Burp's check works from reflected origins, so it has nothing to report.
- Browser cross-site scripting filter disabled, `/an/xss-filter-disabled`: Burp's own type table marks this type with the same legacy flag pair as "Password field with autocomplete enabled" (`Zcot.java:677,681`), and Burp 2026.7.3 did not report it on the 2026-12-07 baseline.
- NoSQL injection (13 rows): not a Burp issue type, so not a parity gap.

## Passive rows, re-scanned one URL at a time (build `bdbea7a7`)

Found when scanned alone: `/px/autocomplete` (password field with autocomplete), `/px/cleartext` (cleartext submission of password). In the full run their issues were folded at `/` by the pervasive rule; `compare.py` now takes `FOLDED=1` to credit the locations a folded issue keeps as evidence (run 4: 104 -> 106), but a folded issue keeps only a sample of its locations.

Not reported, by Burp's own rules:
- Frameable response, `/an/frameable` and `/an/frameable/any-ancestor`: Burp's `Zm7y.ZL` needs at least one URL-bearing element on the page; both pages have none.
- Password value set in cookie (`/px/pwdcookie`) and Password returned in URL query string (`/px/pwdquery`): Burp's `Zcn0` tracks passwords submitted through a form with a password field; these pages never have one, so there is no password to look for.
- Content type is not specified, `/px/noct`: the response carries `Content-Type:` with an empty value, not a missing header.
- HTTPS-only rows, scanned through a loopback TLS relay in front of the target (build `bdbea7a7`): Strict transport security not enforced (`/px/hsts`), Mixed content (`/px/mixed`) and TLS cookie without secure flag set (`/an/cookie-no-secure`) are found. Cacheable HTTPS response (`/px/cacheable`) is not: WebProbe's rule reports only responses that set a cookie or mention `password`, `"token"` or `api_key`, and `/px/cacheable` is a plain page with no `Cache-Control`. That rule cites no Burp class and Burp's strings are obfuscated in the jar, so whether Burp reports every cacheable HTTPS response is a question for the Burp session (#1455). 2026-12-19: Burp's check class (burp.Zma5, found through the CACHEABLE_HTTPS_RESPONSE issue type) has no sensitivity test: HTTPS, 2xx, a text-like stated or sniffed type, and no Cache-Control or Pragma statement (header or meta tag) that keeps the response out of caches. WebProbe now follows that; through a loopback TLS front `/px/cacheable` is found and `/px/safe/cacheable` is not.

- Multiple content types specified, `/px/multict`: one header `Content-Type: text/html, application/json`; Burp's `Zmlg.Zg` splits a value only at `;`, so one header states one media type.
- Session token in URL, `/an/session?sid=...`: Burp's `session_like` rule matches names containing `sess`, `token` or `nonce`, or `cfid`/`cftoken`; `sid` is none of them.

- Request URL override, `/px/override`: the row expects a report because the captured request carries `X-Original-URL`, but the server ignores the header (200 with the same page with or without it). Burp's `Zegi` issue comes only from override probes that change the response, so there is nothing for it to see.

## SQL injection and reflected XSS rows, re-scanned one URL at a time (build `bdbea7a7`)

Found alone and in run 4 as well (the list took every row under these paths, not only misses): `/ij/xss/decode/url`, the six `/ij/dberr/*/accounts` rows, `/ij/dyn/catalog`, `/ij/dyn/members`, the three `/ij/union/*` rows, `/ij/sqli/union-echo`, and the two `/ij/stacked/*` rows.

Not found alone:
- `/ij/dialect/{mysql,mysql-filtered,oracle,sqlite,db2,h2,hsqldb}/*`: answered identically whatever happens, so only time tells, and the target simulates each engine strictly (catalog, schema, the engine's own delay primitive). WebProbe's MySQL payload `(select*from(select(sleep(n)))a)` gets no delay from it. Burp's time-based list (`Zelh`, ported unchanged) holds MySQL, MSSQL and PostgreSQL payloads only; there is none for Oracle, SQLite, H2, HSQLDB or DB2, and no heavy-query fallback.
- `/ij/xss/decode/{html,backslash,overlong,invalid}`: the server strips `<` and `>` and then decodes HTML entities, `\xHH`, overlong UTF-8 or unvalidated three-byte UTF-8. Burp's reflected-XSS chain (`Zcyd`, ported unchanged) sends each payload raw, `%xx`-encoded and NUL-prefixed only, so none of these decodings is exercised. (`/ij/xss/decode/url` is found, through the `%xx` form.)
- `/cx/banner/view`: the value lands in a JSON response that a page script inserts with `innerHTML`; a JSON response is not markup, so this is DOM-based and needs the browser-driven DOM analysis.

## More rows, re-scanned one URL at a time (build `bdbea7a7`)

- Database connection string disclosed, `/api/debug`: the response holds `mysql://user:password@host/db`. Burp's rule (`Zbjg`, ported) parses ADO/ODBC `key=value;` strings (`Server=...;Database=...;Pwd=...`) and has no URI form, so neither scanner reports it.
- SSI injection, `/include`: the page processes only `<!--#if expr="..." -->` blocks; Burp's probe (`Zexx`, ported) is `#set` plus `#echo`, which the page leaves untouched.
- SSI injection, `/esi`: the page processes only `<!--esi ...-->` comments. WebProbe has no ESI probe, and nothing here shows whether Burp has one; added to the questions for the Burp session (#1455).
- Spoofable client IP address, `/wsip/whoami`: the page trusts `X-Real-IP`; Burp's check (ported) toggles only `X-Forwarded-For`, which the page ignores. `/an/spoofable-ip` answers `ok` with or without the header, so there is no difference to measure.
- Unidentified code injection, `/note`: reported as Server-side template injection (an expression in template delimiters is evaluated), the more specific type.
- Web cache poisoning, `/hd/cache-poison-route/notice` (cache keyed on the route, query excluded): WebProbe has not ported Burp's unkeyed-parameter probe (`Zgux` -> `Zm2r`). A port was tried: canary in the parameter, prime, then the clean request. It found nothing against a loopback copy of this cache, because the scanner's own baseline request fills the route-keyed entry first and every later request, poisoned or not, gets that cached answer. Burp must place a cache buster in a keyed part of the request; which one `Zm2r` uses is not in the research notes, so the port was not kept. Question added for the Burp session (#1455).
- Web cache poisoning, `/hd/cache-poison-cookie` (cache keyed on the URL, page personalised from a cookie): also a `Zsz5`/`Zgux` unkeyed-input case, not ported for the same reason.
- Broken access control, `/api/admin/users`, `/api/admin/settings`, `/api/anon-envelope/admin/settings`, `/api/users/2`: the flaw is role-based (any authenticated session is allowed, anonymous is refused). Burp's check (ported) strips the session and compares, so the 401 reads as protection; finding these needs a second, lower-privilege session, which neither scanner is given. `/api/anon-envelope/...` and `/api/users/2` are also POSTs, which WebProbe's port does not replay (question already on #1455).
- Broken access control, `/fn/access/admin`: the request carries no session, so there is nothing to strip and compare.
- Session token in URL, `/jw/url?t=<JWT>`: Burp's rule goes by the parameter name (`sess`, `token`, `nonce`, `cfid`, `cftoken`); `t` is none of them.
- Cross-site scripting (stored) and File path traversal, `/fu/upload`, `/fu/filtered/upload`: the stored file is served from its own URL, which no scanned page links to, so neither the stored-input check nor the crawl ever fetches it. (`/nullbyte/comments`, `/frag/comments` and `/st/note` are found, alone and in run 4.)

## Extra checks for the SQL dialect and decode-after-filter XSS rows (2026-12-18)

With `--extra-checks` (WebProbe-only, not in Burp), against the BurpSy target started by `serve-dump`:

- SQL injection, the seven `/ij/dialect/*` rows: all found by a heavy-query check that runs when Burp's sleep list misses. Each engine's own work primitive is bounded by a row count (MySQL `BENCHMARK`, Oracle `DBMS_PIPE.RECEIVE_MESSAGE`, PostgreSQL `GENERATE_SERIES`, SQLite recursive CTE, H2 `SYSTEM_RANGE`, HSQLDB and DB2 self-joins with `LIMIT`/`FETCH FIRST`), and a hit must scale: zero work fast, about 2 s of work slow, about 4 s slower again. Every probe uses a different bound, so H2's result cache never answers a repeat. Neither safe twin (`/ij/safe/dialect/slow`, `/ij/safe/dialect/jobs`) is reported.
- Cross-site scripting (reflected), `/ij/xss/decode/{html,backslash,overlong,invalid}`: all found by appending a tag whose brackets are spelled as HTML entities, `\xHH`, overlong two-byte UTF-8 or unvalidated three-byte UTF-8; the decoded `<tag>` must come back in an HTML response twice with fresh names. None of the five safe twins (`/ij/xss/safe/decode/*`, `/ij/xss/decode/url/escaped`) is reported.
- Session token in URL, `/jw/url?t=<JWT>`, and Database connection string disclosed, `/api/debug` (`mysql://user:password@host/db`): reported by two WebProbe extra passive checks, a JWT in any URL parameter Burp's name list leaves out and a connection URI with a password. They use Burp's issue names, but their ident starts with `wp-extra|`, so with extra checks off they stay hidden like the other WebProbe-only issues. Checked live with extra checks on (both reported) and off (neither).
- JWT arbitrary jku / x5u header supported, `/fn/jwt/jku` and `/fn/jwt/x5u`: found with the loopback Collaborator (interactsh on `oast.test`) once its test CA was renewed. The earlier misses came from the expired test CA: the target's HTTPS fetch of the JWK Set failed certificate verification, so only the DNS lookup reached the server. Safe twins not reported.
- XML external entity injection, `/fr/xml/import`: the fixture loads a remote DTD only from a loopback IP address over plain `http`, so no Collaborator hostname can reach it. This row is built for BurpSy's own scanner, which serves the DTD locally; Burp's Collaborator probe would be refused too.
- GraphQL suggestions enabled, `/rm/graphql`: Burp's probe (`query{__type}`) waits for graphql-js's own wording for a meta field without a selection ("must have a selection of subfields. Did you mean"); the fixture answers "Cannot query field ... Did you mean", so Burp's rule does not match. A WebProbe extra fallback sends two random field names and reports when each error proposes a real field. Found; no safe twin reported.
- HTTP response header injection, `/crlf/unicode`: the server strips CR/LF and then narrows each character to its low byte. A WebProbe extra fallback sends U+560D U+560A (UTF-8) before a random header line and reports when that header is set, twice. Found; safe twins not reported.
- React Server Components remote code execution (React2Shell), `/rm/react2shell`: Burp's check is active only (one flight-protocol POST); the page only names a React 19.1.0 build. A WebProbe extra passive check reports a React reference at an affected version (19.0.0, 19.1.0, 19.1.1, 19.2.0) at Tentative confidence, hidden unless extra checks are on. Found.
- SQL injection, `/gql/api` (`book(title:)` concatenated into a quoted SQL literal): GraphQL string arguments are now nested insertion points under the point holding the document (a JSON `query` value or a `query` parameter), with the payload GraphQL-escaped and then re-encoded by the parent. At Normal speed Burp's own AND-shaped boolean pair (`' and '1276'='1276` / `' and '2433'='2439`) finds it; at Fast speed those shapes are not sent, and the OR shapes and the `''` error control both fail against this fixture, which only accepts an `and` condition. `/gql/safe/api` is not reported.

### GraphQL batching, depth and debug information (2026-12-18)

The three `/gql/api` rows that have no Burp issue type are now covered by WebProbe's own checks, which run only with extra checks on (`engine/src/scan_checks/graphql_extra_checks.rs`):

- **GraphQL query batching enabled:** a JSON array of two `__typename` operations answered with two results.
- **GraphQL query depth not limited:** a self-referential field found by introspection (here `Category.parent`), nested 12 deep, answered with data and no error.
- **GraphQL debug information disclosed:** a malformed query whose error carries a stack trace under `extensions`.

Live run against `/gql/api` and `/gql/safe/api` at normal speed: all three were found on the vulnerable endpoint and none on the safe twin. The safe twin refuses batches, refuses depth above 5 and masks errors.

### Cross-site WebSocket hijacking; client-side desync on a 101 (2026-12-18)

**Cross-site WebSocket hijacking** has no Burp issue type, so it is now a WebProbe extra check (`engine/src/scan_checks/cswsh_checks.rs`). It runs on a WebSocket upgrade request that carries cookies:

- The handshake is repeated with a foreign Origin and the request's cookies. A refusal means Origin is checked, and nothing is reported.
- It is repeated again without cookies or Authorization. A refusal, or a different first message, means the socket serves the session, so it is reported.
- A secret-looking query parameter (12 or more alphanumeric characters with letters and digits) that the socket needs is a ticket a cross-site page cannot know, so the socket is skipped.

Live result: found on `/wsip/ws/chat` and `/wsip/ws/feed`; not reported on `/wsip/safe/ws/chat` (Origin checked), `/wsip/safe/ws/public` (same greeting without cookies) or `/wsip/safe/ws/token` (ticket).

**Client-side desync** was reported on `/wsip/ws/feed`. That endpoint upgrades whatever the method, so the attack POST got a 101, and the leftover WebSocket frame read as the response to request 2. A 101 leaves HTTP, so there is nothing to desync. A first response of 101 now ends the pass with nothing reported.

### Cross-site request forgery without a token (2026-12-18)

Burp did not report `/fn/csrf/transfer` in the 2026-12-07 baseline: its CSRF check needs an anti-CSRF token parameter to strip, and this form has none. WebProbe now reports the tokenless case as an extra, under extra checks only. It applies to a cookie-carrying form POST that has no token and whose request succeeded, and reports it as Tentative when:

- the replay without cookies is refused (4xx, or a redirect away from the path);
- the replay with a foreign Origin and Referer succeeds;
- no cookie the request carries is set back with SameSite Strict or Lax.

The row needs the fixture's session cookie (`session=bsy-runtime-session`) on the request. With it, the check reports `/fn/csrf/transfer` and not `/fn/csrf/transfer-safe` (which reissues the cookie with SameSite=Strict and is single-use). With extra checks off, nothing is reported.

### Authentication attempts not rate limited; DOM data manipulation through textContent (2026-12-18)

**Authentication attempts not rate limited** is now a WebProbe extra check (`active.auth-rate-limit` in `engine/src/scan_checks/extra_checks.rs`). It applies to a login POST (a user field and a password field) or a one-time-code POST (an OTP-like field holding 4 to 8 digits):

- Ten wrong guesses are sent for the same account. The first wrong answer must differ from the original's, or the endpoint is not checking credentials (BurpSy `/auth/static/form`).
- The endpoint counts as limited when:
  - any later answer changes (a lockout or a 429);
  - a Retry-After header appears;
  - the answers slow down;
  - every guess is held back from the start (at least 500 ms, and five times the original request).
- Timings use the transport's own measurement, and the original request is re-timed the same way. Time spent queued behind the scan's other requests had made the result change from run to run.

Live result: reported on `/auth/login` and `/auth/otp/verify`; not on `/auth/throttled/login`, `/auth/slow/login` (its delay is already at its 2.4 s cap after earlier runs), `/auth/static/form` or `/auth/otp/capped`.

**DOM data manipulation** was reported on `/dm/safe/domdata`, where the hash is written to a `div`'s `textContent`. Burp does not report that (2026-12-07 baseline), and BurpSy uses `textContent` as the safe sink for many families. Only a script element's text is now recorded, as `script.text`, including Chromium's own `HTMLScriptElement` setters. The vulnerable `/dm/domdata` row uses an XMLHttpRequest URL sink and was not found before this change either.

**Other not-Burp rows re-scanned** (72 requests: JWT, deserialization, IDOR, SameSite, host header, spoofed IP and others): 28 found, 2 missed, 0 false positives. Both misses depend on another request: `/jw/confusion/der` needs the key disclosed in `/jw/keyring`'s token, and `/jx/session` needs the cookie attributes set by `/jx/login` over HTTPS.

## Influence pairs for unechoed stored values (2026-12-18)

With extra checks on, a stored point whose marker never shows on any page
is linked to a page that changes with its value and comes back with the
original value. Only the second-order SQL injection check audits those
pairs. DVWA high's second-order SQL injection is now found (Tentative).

### Stored passwords shown after a working login (2026-12-18)

Extra checks only. For a password field, the answer to the captured
(working) login is compared with the answer to a wrong password. An
unsalted fast digest of the password, a bcrypt hash below cost 10, or the
password itself (as sent, HTML- or JSON-escaped) shown only on success is
reported. The `/crypto/` rows: 6/6 found, 0 false positives on the six
safe twins (`/crypto/account/login`, `login-legacy` and `login-plain` are
new).

### Password reset poisoning under concurrent checks; throttled baselines (2026-12-18)

With `--reset-mailbox`, the reset-flow check took the newest new mail as
its own, but other checks ask for resets for the same account at the
same time, so the poisoned link was missed. It now prefers the link to
its made-up host. The rate-limit check reported a throttled endpoint when
its original request had itself been throttled by earlier checks; a
baseline that already says "too many requests" (or is a 429) no longer
counts. `/pwreset/` rows: 10 of 11 found, 0 false positives, in two runs
back to back. The plain-HTTP link row needs the lab's HTTPS listener.

### Broken access control across a batch's sessions (2026-12-18)

Extra checks only. A new stage after the stored stage takes each item on
an administrative path. If it was captured with no credentials, a 2xx
page that is not a login form is reported. If it was captured with a
session cookie, the request is replayed with each other value of that
cookie seen in the batch and without credentials; the same answer for
the other session, while the anonymous answer differs, is reported.
BurpSy access-control and IDOR rows: 9 of 10 found (before: 5), 0 false
positives on those rows. Sweep of every admin/manage path: one
pre-existing false positive left, from an older check
(`/idor/safe/products`, cookie removal). Still missed: `/api/users/2`
(mass assignment).

### Predictable session tokens with other logins in between (2026-12-18)

Other checks log in to the same endpoint while the session check
collects its four tokens, so the counter's gaps span several steps. The
step is now the gaps' common divisor, each gap may span up to 1000 steps
(all in one direction), and the issued token must be a whole number of
steps after the last one and open the signed-in page. `/session/` rows:
5 of 5 found in three runs back to back (before: 3 or 4, flaky), 0 false
positives (random and counter-plus-random twins).

### Stored DOM-based values rendered by another page (2026-12-18)

With `--stored-dom`, a new stage after the stored stage loads each GET
page of the batch that runs scripts (four browsers at once) and watches
for any stored-input token at a sink. The token names the storing
request and point, and the sink names the family. The instrumentation
now keeps the text around a stored token's newest occurrence, which
matters for long `+=` lists. BurpSy `/sdm/` rows: 12 of 13 found (before:
0), 0 false positives on the 13 safe twins, 197 s for 52 requests
(before: 99 s). Still missed: `/sdm/domdata` (an XHR URL sink, missed
the same way as the reflected `/dm/domdata` and by Burp).

### Reflected XSS past a NUL byte after a file name (2026-12-18)

Extra checks only. When the reflected XSS check finds nothing and the
value ends in a file name (`owl.jpg`), it runs again with every probe
placed after the original value and a NUL byte. `/nullbyte/img` and
`/nullbyte/gallery` are now found; their safe twins are not reported. The
`/safe/frag/img/inert` result is the pre-existing one that Burp also
reports.

### Code injection by an evaluated product (2026-12-18)

Extra checks only. A new point check appends a product of two random
numbers, spliced into a string the way each language does it (PHP
`'.(A*B).'`, Perl `" . print A*B . "`, Python `'+str(A*B)+'`, Ruby
`#{A*B}`, JavaScript `${A*B}` and `"+(A*B)+"`), and needs the product in
the answer twice. `${}` and `#{}` both evaluated, with `{{}}` not
evaluated, is reported as Expression Language injection. `/ij/scripts/*`
(5 rows) and `/ij/rewards` are now found. On the 88-request injection
batch there are no other code-injection or EL results (the template
pages `/greet` and `/note` evaluate `{{}}` and stay with the template
check).

### 2026-12-18: error-based XML injection (`/ij/catalog`)

Burp's XML-injection markers (`xml.`, `soap:` …) never appear in BurpSy's
parser message ("XML Parsing Error: not well-formed"), so both scanners missed
`/ij/catalog`. With `--extra-checks`, `active.xml-injection-error` now also
reports when `]]>><` appended to the value raises a parser error twice, while
the well-formed `&amp;` control raises none (Tentative). On the 68-request
SQL injection / XSS / XML batch: 37 found, 4 missed, 3 false positives (the
known ones), 249 s.

### 2026-12-18: capped sleeps and printed SQL statements (`/ij/jobs`, `/ij/vehicles`)

- `/ij/jobs` caps `pg_sleep` at 5 s, so the 20 s schedule (Burp's) never
  confirms. With `--extra-checks`, a point whose 20 s attack came back at
  least 2.5 s late is retried with a 4 s delay against a 0 s control
  (Tentative). The same payload with its SQL broken by `'"` must then not
  delay, which drops the `/ij/safe/dialect/jobs` decoy (a job DSL that sleeps
  on any `sleep(N)` text).
- `/ij/vehicles` strips quotes but prints the failing statement. With
  `--extra-checks`, the error check sends `{value}zq{random}` twice and reports
  (Tentative) when a response line reads as an SQL statement holding it after
  its FROM/INTO/SET/WHERE clause. The bound twin prints `$1` and is not
  flagged.
- On the 40 SQL injection requests: 26 found, 2 missed (`/login` has no body;
  `/ij/dialect/h2/cars` caches every value it has seen, so only a freshly
  started target shows it), 1 known false positive (`/ij/net/ping`), 270 s.

### 2026-12-18: XSS through a cached JSON markup field (`/cx/banner/view`)

The banner is reflected unescaped into a JSON string that the page inserts
with `innerHTML`, behind a shared cache keyed on the path alone. With
`--extra-checks`, `active.json-markup-xss` reports (Tentative) a tag that
comes back raw, after JSON decoding, in a field that already carries markup
in the original answer, twice with fresh names. When the answer shows a cache
and the tag is missing, each probe carries a random extra path segment. Both
twins (`/safe/cx/banner/view` escapes; `/safe/cx/field/view` returns the value
in a field without markup) are not flagged. On the 26 reflected-XSS requests:
12 found, 0 missed, 2 known false positives, 65 s.

### 2026-12-18: mass assignment (`/api/users/2`)

With `--extra-checks`, `active.mass-assignment` (request check, Burp's
"Broken access control" type) takes a JSON object sent with POST, PUT or
PATCH, reads the same URL with GET, and for up to three privilege-like string
fields the GET names but the update did not send (`role`, `admin`, `plan` …)
sends one more update with a random value and reads it back. A field that now
holds the random value is reported (Firm), and the original value is written
back at once. `/api/safe/users/2` binds only the declared fields and is not
flagged. Broken access control and IDOR rows: 10 found, 0 missed, 0 false
positives, 66 s.

### 2026-12-18: XMLHttpRequest.open URL sink (`/dm/ajax`, `/dm/domdata`, `/sdm/domdata`)

The DOM instrumentation did not hook `XMLHttpRequest.open`, so every row whose
sink is an XHR URL was missed. It now records `xhr.open.url`, which belongs to
both the Ajax request family (PortSwigger lists `open()` there) and the DOM
data manipulation family (BurpSy expects both for identical code). The stored
stage reports every family a sink belongs to. `/dm/` XHR rows plus the full
`/sdm/` set with `--stored-dom`: 15 found, 1 missed, 0 false positives, 245 s.

The miss (`/dm/ajax-reflected`) and the other 11 `/dm/*-reflected` rows use
`window.name` as the source. They are all detected, but under the
"(DOM-based)" name: Burp's rule (burp.Zf24) keeps "reflected DOM-based" for a
token the server echoed into the page's script text, which `window.name` is
not. Burp found none of these rows (2026-12-07 baseline). WebProbe keeps
Burp's rule, so these 12 rows stay scored as missed against BurpSy's labels.

### 2026-12-18: a URL in the query string no longer moves the issue (`/profile`)

`fetch_request` (and the out-of-scope path helper, passive URL building, form
action resolving, login-link finding and the WebSocket URL column) treated any
target that contained `://` as absolute-form, so
`/profile?website=https://example.com/x` became the path `/x`: the link
manipulation finding was right but filed under `/x`. The new
`util::is_absolute_url` only counts a `://` before the query or fragment.
`/profile` is now found. `/note` (every template syntax evaluates) stays
reported as server-side template injection rather than BurpSy's "Unidentified
code injection"; Burp did not report it at all.

### 2026-12-18: uploaded files fetched back (`/fu/upload`, `/fu/filtered/upload`)

With `--extra-checks`, `active.uploaded-file` resends a multipart request
with a file of its own and fetches the stored copy from the location the
answer names. An `.html` file (then `.hTmL`, `.svg`, `.htm`) that comes back
with its script as HTML or SVG, not as an attachment, is stored XSS; a file
named `../<random>.txt` whose content is served from the parent of that
location is file path traversal. Found: stored XSS on `/fu/upload` and
`/fu/filtered/upload` (the case-sensitive blocklist lets `.hTmL` through),
traversal on `/fu/upload`. The attachment-serving and flattening twins are
not flagged. "File upload functionality" stays a passive finding on the
page that holds the form, so a batch of the bare POST requests does not show
it; the crawl does.

### 2026-12-19: DOM open redirection through Location (`/dom/redirect`, `/dm/redirect-reflected`)

The Location members (`href`, `assign`, `replace`) are LegacyUnforgeable in
Chromium, so the instrumentation could not wrap them and only `window.open`
was a navigation sink. The probe now listens to the Navigation API's
`navigate` event: a script-started push or replace navigation to another
document whose URL carries a probe token is recorded as the `location` sink
and then cancelled, so the analysed page and its hits survive. Same-document
moves, reloads, traversals, form submissions and user-started navigations
are ignored.

Live on the BurpSy target: `/dom/redirect` is reported as Open redirection
(DOM-based). `/dm/redirect-reflected` is reported as Open redirection
(DOM-based), not "(reflected DOM-based)", like the other `/dm/*-reflected`
rows above. `/safe/dom/redirect`, `/safe/dom/redirect/server` and
`/dm/safe/redirect-reflected` raise nothing.

### 2026-12-19: stored DOM pages beyond the first 60 GET items (`/sdm/*`)

Run 8 missed all 13 `/sdm/*` stored DOM-based rows, although a focused run
found them. The stored DOM stage took the first 60 GET pages of a batch and
only then dropped those without scripts. In a full run the `/sdm/*` render
pages are never among the first 60. The stage now decides from the audited
response (or one plain request, at most 400 per batch) whether a page runs
scripts, and the 60-page browser cap counts script pages only.

Check: 100 other GET requests followed by the 26 `/sdm/*` plant requests and
the 26 render pages, `--stored-dom`, on two separate targets. Run 8's build
found 0 of 13 (243 s); the new build found 13 of 13 with no false positives
(342 s).

### 2026-12-19: run 8 misses re-scanned one group at a time

61 requests of the run 8 misses with no explanation above, scanned alone with
`--extra-checks` (7 of 29 found; the rest follow Burp's rules or need what
this lab lacks):

- Content security policy: allows form hijacking, `/an/csp/form-hijack`: the
  policy is `default-src 'self'`. Burp's directive lookup (`Zupz.Zw`, ported)
  falls back to `default-src` for `form-action`, so the policy counts as
  covering it.
- Content security policy: allows clickjacking, `/hd/csp-click`: found, then
  absorbed. Nine `/an/csp/*` pages raised it first, and at the tenth location
  Burp's pervasive-issue rule (`Zeb6`, ported) folds the type into one issue
  at `/an`; later locations add nothing.
- Content security policy: not enforced, `/hd/csp-none`: the page sends no
  policy at all. Burp reports "not enforced" only for a Report-Only or blank
  header (`Zifp.ZH`); without one it reports no CSP issue.
- ASP.NET debugging enabled, `/rf/aspnet`: Burp's check (`Zihl`, ported)
  sends `DEBUG /Default.aspx` and needs a 500 (or 401) with the protocol's
  message. The fixture answers 200.
- ASP.NET tracing enabled, `/rf/aspnet/trace`: found, at `/trace.axd`, the
  host-level URL the fixture serves the trace viewer from.
- Open redirection (stored), `/st/bookmark`: the stored value lands in an
  `<a href>`, which is reported as Link manipulation (stored). BurpSy's own
  note says one sighting cannot tell the two apart; Burp's open-redirection
  rule needs a redirect.
- Password returned in later response, `/st/account/password`: Burp's rule
  (`Zcn0`, ported) tracks passwords submitted through a form's password
  field. A bare `password=` query parameter is not one.
- SQL injection (second order), `/st/support/ticket`: the later page lists
  the subject with no SQL behaviour (no error, no boolean or time
  difference), so there is nothing for Burp's rule (`Zg_c`, ported) to see.
- File upload functionality, `/fu/upload`: Burp's rule (`Zbjr`, ported) is
  passive and needs an HTML form with a file input. The fixture is a bare
  multipart endpoint with no form page.
- Private key disclosed, JWKS disclosed, Directory listing, ViewState
  without MAC, Serialized object and Base64 data (`/an/disclosure/*`,
  `/an/viewstate`, `/an/serialized`, `/an/b64-param`): the fixture bodies do
  not pass Burp's decoders (a PEM body that is not base64, a JWKS at a
  path Burp does not request, a plain-text "Index of" page, a 6-byte
  ViewState, a Java magic inside a non-parameter body, a token that does
  not decode to text). These were already scored as misses for Burp in
  earlier baselines.
- JWT algorithm confusion, Out-of-band resource load, Subdomain takeover,
  JWT credential insufficiently protected: need the public key from
  another response, a Collaborator, DNS CNAMEs or HTTPS respectively.
- JWT algorithm confusion, `/jw/confusion`: not testable with a freshly
  started target. Its token is signed with `jw-rs-1`, whose key pair the
  target generates at start; `endpoints.json` holds a token from the process
  it was dumped from, and no route hands out a fresh `jw-rs-1` token (the
  keyring route signs with `jw-rs-2`). The target answers "invalid token" to
  the original request, so there is nothing to confuse.
  `/jw/confusion/der`, which uses the keyring token, is found.

### 2026-12-19: request smuggling and client-side desync rows (`/desync/*`)

Not scanner misses. BurpSy serves each `/desync/*` row from a two-tier
listener of its own on a random loopback port (the demo-target prints it at
start, "on http://127.0.0.1:N"); the main port answers those paths with its
generic page. The full-run harness sent them to the main port. Scanned at
their listeners (build `a6015d6a`): HTTP request smuggling CL.TE, TE.CL,
obfuscated TE and CL.0, and Client-side desync, 5 of 5 found, 0 false
positives on the four safe twins, 39 s.

## 2026-12-19: why the stored DOM rows stayed missed in full runs

In runs 10 and 11, the stored DOM stage picked 60 script pages but found none of the 13 `/sdm` rows. The cause was not the page cap. The run's browser budget (`DOM_MAX_PROBES_PER_RUN`, 100 navigations) was already spent by the audit's DOM analysis, so 51 of the stage's 60 page loads failed with "DOM run probe budget spent", and the failures were not logged. The stage now gets its own allowance of one navigation per page it picked (`DomRunBudget::allow_more`), and it logs every page it loads or fails to load (`scan.stored_dom.page`, `scan.stored_dom.page_failed`). It also ranks pages that fetch data after load (fetch, XHR, jQuery Ajax, axios, WebSocket, EventSource) first, then pages nearest a confirmed stored pair.

Test batch: 144 positional URLs (`/sdm`, `/dm`, `/dom`, `/st`, `/cx`) with `--crawl --stored-dom`. Stored DOM rows went from 0/13 to 13/13 with 0 false positives. The whole batch went from 32 to 45 found, still 0 false positives, and took 697 s instead of 508 s.

Positional URLs and `--request` files are separate batches in `webprobe-headless scan`, and stored tokens do not carry across batches. A plant URL and its render page must be in the same batch.

## 2026-12-19: the twelve `/dm/*-reflected` rows

Found under the base name, not missed. All twelve pages read `window.name`
(BurpSy's `dmPageReflected`; its source says "no server echo is involved"),
and WebProbe reports each flow as the base `(DOM-based)` issue: in runs 12
and 13, Cross-site scripting, JavaScript injection, Open redirection, Link
manipulation, Cookie manipulation, HTML5 storage manipulation, Document
domain manipulation, WebSocket URL poisoning, Ajax request header
manipulation, Client-side XPath injection, Client-side JSON injection and
Denial of service, each `(DOM-based)` on its `/dm/*-reflected` page. The
safe twins stay quiet.

The `(reflected DOM-based)` name follows Burp's `burp.Zf24` rule. It applies
when the value at the sink carries the query probe token that the server
echoed into the response's script text. These pages echo nothing, so the base
name is the one Burp's rule gives. BurpSy's row labels use "reflected" for a
non-URL source instead. Turning these rows into matches would mean
renaming by source, which would diverge from Burp. They stay as they are
until a Burp run shows otherwise.
