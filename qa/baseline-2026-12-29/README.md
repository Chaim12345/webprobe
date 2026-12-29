# BurpSy practice target, 2026-12-29 (#1459)

329 vulnerable rows, 333 safe twins. Scanner: a release build of parity `5aa8bb4b`, and of the two fixes below for the rows they concern.

| Step | Found |
|---|---:|
| One scan of all vulnerable rows on the main port and their support pages, extra checks on, 313 s | 265 |
| Rows that need another setup or were missed, scanned again (see below) | 291 |
| With the two fixes of this change | 293 |

No safe twin is reported above Information. Two are reported as reflected XSS at Information, on a `text/plain` answer; the text says that browsers do not run it there.

These counts add up over several scans. With the two fixes, one scan of the main port, with live tokens, a Collaborator and the reset mailbox, finds 280. The other 13 need TLS, a port of their own, the CSRF cookie or the login's fields, and one is reported once for a host. The safe twins on the main port were scanned with the same build.

## Setup that a row needs

A row was missed for one of these reasons, not because of a check:

- **JWT rows, CSRF:** the target makes its keys when it starts. A list of requests written by another process holds tokens that this one refuses, so nothing can be tested. The CSRF row needs the cookie `session=bsy-runtime-session`.
- **HTTPS rows:** scanned over TLS (`--https`).
- **Password reset rows:** `--reset-mailbox 'http://HOST/pwreset/mailbox?to={identity}'`.
- **Smuggling rows:** each has its own port; `--desync-checks`.
- **`/login`:** the request in the list has no body. With `user` and `pass` in it, both are found.
- **Rows reported once for a host**, such as the missing charset, appear at the first page only.
- **Rows that need a Collaborator** (`/ssrf/preview`, `/ssrf/thumbnail`, `/fn/jwt/jku`, `/fn/jwt/x5u`): scanned with interactsh-server 1.4.1 on loopback, set up as in `../collab-interactsh-2026-12-11`. The target trusts its test certificate through `SSL_CERT_FILE`. All four are found, none of their safe twins.

Target and scanner ran in a network namespace that has only loopback.

## Gaps that were real, and are fixed

- **JWT credential insufficiently protected, `/jx/session`:** the check read only the answer in front of it for the `Set-Cookie` line. It now finds the login's answer in the host's traffic.
- **CSS injection (stored), `/st/theme`:** the stored script injection ran first and ended the `<style>` element that the CSS check looks for.

## Rows still not found

| Row | Issue | Why |
|---|---|---|
| `/download` | File path traversal | The file's text comes back for any value with `..`, also for a file that does not exist. Such an answer proves nothing, as in Burp. |
| `/note` | Unidentified code injection | Reported as Server-side template injection, the more exact name. |
| `/px/pwdcookie` | Password value set in cookie | No password form on the page, so nothing says that the value is a password. |
| `/px/pwdquery` | Password returned in URL query string | As above. |
| `/px/hsts` | Strict transport security not enforced | Reported at the host's root. |
| `/px/cacheable` | Cacheable HTTPS response | The page holds nothing sensitive. The issue is for answers that set a cookie or mention a password. |
| `/px/override` | Request URL override | The server ignores the header. |
| `/px/unencrypted` | Unencrypted communications | Reported at the host's root. |
| `/an/spoofable-ip` | Spoofable client IP address | The server answers the same with and without the header. |
| `/an/frameable` | Frameable response (potential Clickjacking) | The page has no element with an address (link, form, image), so there is nothing to click. As in Burp. |
| `/an/frameable/any-ancestor` | Frameable response (potential Clickjacking) | As above. |
| `/an/xss-filter-disabled` | Browser cross-site scripting filter disabled | An old browser feature, not reported, as in Burp. |
| `/an/wrong-content-type` | Content type incorrectly stated | The check reads signatures of binary formats, as Burp's does. HTML in a text answer has none. |
| `/an/b64-param` | Base64-encoded data in parameter | The value decodes to no text. |
| `/an/disclosure/key` | Private key disclosed | The key's body is not Base64. |
| `/an/disclosure/jwks` | Json Web Key Set disclosed | The key set at the usual path is reported. |
| `/an/disclosure/dir` | Directory listing | Plain text with the words "Index of", not a listing. |
| `/an/viewstate` | ASP.NET ViewState without MAC enabled | Six bytes, not a ViewState. |
| `/an/serialized` | Serialized object in HTTP message | The object is in the text of the answer. The check reads parameters and links. |
| `/hd/cors-unenc` | Cross-origin resource sharing: unencrypted origin trusted | Reported as "arbitrary origin trusted", which is wider. |
| `/hd/cors-subs` | Cross-origin resource sharing: all subdomains trusted | The header holds a literal `*.`, which no browser accepts. |
| `/hd/csp-none` | Content security policy: not enforced | No policy at all is reported as "header not set". |
| `/rf/aspnet` | ASP.NET debugging enabled | The fixture answers 200. A server that allows debugging answers 401 or 500. |
| `/rf/aspnet/trace` | ASP.NET tracing enabled | Reported at `/trace.axd`, where the trace is. |
| `/burpsy-put-probe/seed.txt` | HTTP PUT method is enabled | Found, at the file the check wrote. |
| `/fn/reflect/mask` | Suspicious input transformation (reflected) | The page changes the last two digits. That is none of the changes the check looks for (decoding, evaluation). |
| `/fn/reflect/checkout` | Form action hijacking (reflected) | The value reaches only the query of a fixed address, so the form cannot be sent elsewhere. Reported as XSS and parameter pollution. |
| `/st/account/password` | Password returned in later response | No password form, see `/px/pwdcookie`. |
| `/st/profile/nickname` | Suspicious input transformation (stored) | Upper case only, as above. Reported as stored XSS. |
| `/st/support/ticket` | SQL injection (second order) | The later page shows no SQL behaviour. |
| `/st/bookmark` | Open redirection (stored) | The value lands in a link, not in a redirect. Reported as Link manipulation (stored). |
| `/ij/attachments` | File path manipulation | The seed names no file, so there is nothing to compare. Reported as File path traversal. |
| `/fu/upload` | File upload functionality | No form with a file field. The holes themselves are reported. |
| `/takeover/s3` | Subdomain takeover | The scanner has no check for it (#2298, #2302: the subdomain finder). |
| `/takeover/azure` | Subdomain takeover | As above. |
| `/fr/xml/import` | XML external entity injection | Loads a DTD only from an address on loopback, which no Collaborator has. |
