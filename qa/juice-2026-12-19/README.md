# OWASP Juice Shop accuracy run, 2026-12-19 (#609)

Target: Juice Shop v20.5.0 (commit e8f71c9), `npm install` and `node build/app` on 127.0.0.1:3200, no LLM endpoint.
Scan: `webprobe-headless scan http://127.0.0.1:3200/ --request <10 seeds> --crawl`, default checks (no extra checks).
Seeds: product search, the JSON login POST, track-order, `/redirect?to=`, `/ftp`, `/encryptionkeys`, `/support/logs`, product reviews, the feedback POST, and `/`.

## The target crashes under scanning

Juice Shop's in-memory store (marsdb) evaluates `$where` expressions. A stored-input token (`zwq7…`) sent as a product id in `/rest/products/:id/reviews` ended up as a bare identifier in the expression. The resulting `ReferenceError` is uncaught, and the Node process exits. With the process gone, every later probe failed, and the scanner skipped the rest of each insertion point after failed checks. The first run took 28 s and found no SQL injection.

For the accuracy runs, the target ran with a preload that logs uncaught exceptions instead of exiting:
`node --require keepalive.js build/app`, where `keepalive.js` is `process.on('uncaughtException', e => console.error(e.message))`.
One run logged 17 such exceptions, all from `$where`. A request that triggers one gets no response.

## Results, run 4 (with the fixes below)

| Issue | Locations | Note |
|---|---|---|
| SQL injection (High, Tentative) | `/rest/products/search` (q), `/rest/user/login` (email) | Both known Juice Shop injections |
| Open redirection (reflected) | `/redirect` | Allow-list bypass |
| Cross-origin resource sharing: arbitrary origin trusted / CORS (Information) | 52 / 53 | `Access-Control-Allow-Origin: *` on every response, rated as Burp rates it (`analysis/src/burp_checks.rs`) |
| Input returned in response (reflected) | 23 | |
| OpenAPI definition found, Robots.txt, Unencrypted communications, Path-relative style sheet import | 1 each | Also in Burp's crawl-only Juice scan (qa/parity-2026-11-18) |
| DOM data manipulation (DOM-based), Firm | `/` | Not checked |
| Web cache deception, Tentative | `/` | False positive, fixed: the index is `Cache-Control: public, max-age=0`, which a cache must revalidate before every reuse. Zero lifetimes and `no-cache` no longer count as cacheable |
| Backup file | 2 (before the backup-file fix) | False positives, fixed (see below) |

Burp's crawl-only Juice scan from `/` (scan 7, kept as counts in qa/parity-2026-11-18/SUMMARY.md) reported no SQL injection: its crawl never sent the login or search API requests. This run seeds them.

Not reported, and Burp did not report them either: directory listing for `/ftp`, `/encryptionkeys` and `/support/logs` (Express `serve-index` titles its pages "listing directory /ftp"). The NoSQL `$where` injection in reviews and track-order was not reported either: the probes crash the handler instead of returning an answer.

## Fixed from these runs

- **Broken access control (10 → 0).** It fired on anonymous requests whose only "session" was a `language` cookie and an `x-user-email` header. The check now runs only on requests with an Authorization header or a session-like cookie, the in-session requests Burp runs it on.
- **Backup file on `/rest/track-order/<id>`.** The API echoes the id, so two names differed only in the name echoed and in the ETag hashed over it. `strip_reflection` now drops the ETag when it removes an echo, and the backup check strips the decoded name (`Copy of x` for `Copy%20of%20x`).
- **Backup file on `/ftp/quarantine`.** `/ftp/quarantine_bak` falls through to the single-page app's home page, while the control name gets a 403. Before reporting, the candidate is now compared with the response for `/`. A candidate that matches the home page is not a file.

The two backup-file fixes are covered by unit tests. The full Juice scan was not repeated after them.

## Run 6, after the backup-file and cacheability fixes (#1599, #1601)

24.5 min (requests that raise a `$where` error get no response, so each waits out its timeout). 212 issues:

| Issue | Locations |
|---|---|
| SQL injection | `/rest/products/search`, `/rest/user/login` |
| Open redirection (reflected) | `/redirect` |
| Cross-origin resource sharing / arbitrary origin trusted | 55 / 54 |
| Input returned in response (reflected) | 24 |
| OpenAPI definition found, Robots.txt, Unencrypted communications, Path-relative style sheet import, DOM data manipulation (DOM-based) | 1 each |

There is no Backup file, Web cache deception or Broken access control any more. The DOM data manipulation finding is Angular's hash router passing `location.hash` to `history.replaceState`.
