# DVWA accuracy run (RV-11, #609), 2026-12-18

DVWA (digininja/DVWA from source) ran in this session under PHP 8.3's built-in server on 127.0.0.1:4280, with MariaDB, at security level **low**. WebProbe `webprobe-headless scan` audited 13 requests with the admin session cookie, at `--speed normal`, without extra checks (Burp's checks only). The requests were one per module: SQL injection, blind SQL injection, reflected/stored/DOM XSS, command injection, file inclusion, open redirect, CSRF, brute force, upload, CSP and JavaScript. Setup, logout and database-reset pages were left out. The run took 67 seconds and reported 104 issues.

## Expected issues

| module | expected | found |
|---|---|---|
| `/vulnerabilities/sqli/` | SQL injection | yes (High, Tentative) |
| `/vulnerabilities/sqli_blind/` | SQL injection | yes (High, Tentative) |
| `/vulnerabilities/xss_r/` | Cross-site scripting (reflected) | yes (High, Certain) |
| `/vulnerabilities/xss_s/` | Cross-site scripting (stored) | yes (High, Certain) |
| `/vulnerabilities/exec/` | OS command injection | yes (High, Firm) |
| `/vulnerabilities/fi/` | File path traversal | yes (High, Firm) |
| `/vulnerabilities/open_redirect/source/low.php` | Open redirection (reflected) | yes (Low, Certain) |
| `/vulnerabilities/xss_d/` | Cross-site scripting (DOM-based) | yes (High, Tentative) |

Other High/Medium issues:
- `/vulnerabilities/brute/`: Cleartext submission of password (Medium, Firm)
- `/vulnerabilities/brute/`: SQL injection (High, Tentative)
- `/vulnerabilities/csp/`: Cross-site scripting (reflected) (High, Certain)
- `/vulnerabilities/csrf/`: Cleartext submission of password (Medium, Firm)
- `/vulnerabilities/fi/`: File path manipulation (High, Firm)
- `/vulnerabilities/sqli/`: Cross-site scripting (reflected) (High, Certain)
- `/vulnerabilities/upload/`: Cross-site scripting (reflected) (High, Certain)
- `/vulnerabilities/xss_r/`: HTTP request smuggling (Medium, Tentative)
- `/vulnerabilities/xss_s/`: Cross-site scripting (reflected) (High, Certain)

Every expected issue was found. Judgement on the other High and Medium issues:

- **True at security level low:**
  - SQL injection on `/brute/`: the login query concatenates the username.
  - Reflected XSS on `/sqli/` (the id is echoed), `/csp/` (the include URL is written into a script tag) and `/upload/` (the stored path is echoed).
  - File path manipulation on `/fi/`.
  - Cleartext submission of password: the site is plain HTTP.
- **Reflected XSS on `/xss_s/`:** the guestbook shows the new entry in the same response, so the stored payload is also reflected.
- **HTTP request smuggling (Tentative) on `/xss_r/`:** the timeout technique. PHP's built-in server waits for a chunk that never comes, so the second probe gets no answer. This matches the behaviour of Burp's timing probe and is the subject of #1464, the follow-up that would confirm or drop a timeout finding.

## Fixed by this run

DOM-based XSS on `/vulnerabilities/xss_d/` (`location.href` written with `document.write`) was missed at first. PHP's built-in server ends every page at connection close, with no Content-Length, and the DOM probe accepted only self-delimited responses as the page it navigated to. It now also accepts a close-delimited body when the response announces `Connection: close` or is HTTP/1.0 (`dom_complete_navigation_response`). A stored submission's acknowledgement stays strict.

## Security levels medium and high

Same modules, same build, Burp's checks only (65 and 68 seconds).

- **Medium** (SQL injection modules take a POST): **8 of 8 found.**
- **High: 7 of 8 found.**
  - Found despite the high-level filters:
    - blind SQL injection through the `id` cookie;
    - reflected and stored XSS past the script-tag regex;
    - command injection past the blacklist;
    - file path traversal with a `file` prefix;
    - open redirection whose target must contain `info.php`;
    - DOM XSS past the server-side whitelist.
  - **Missed: second-order SQL injection.** `/vulnerabilities/sqli/session-input.php` stores the id in the session, and `/vulnerabilities/sqli/` uses it in its query. WebProbe has the check (`SqlInjectionSecondOrder`, Burp's "SQL injection (second order)"), but it never linked the two pages, even with both in the scan. The likely cause is that the session holds one value at a time: every audit payload sent to `session-input.php` overwrites the seeded token before `/vulnerabilities/sqli/` is fetched. To be investigated.
  - **2026-12-19, resolved.** The high-level request set held `POST session-input.php` and `GET /vulnerabilities/sqli_blind/`, but not `GET /vulnerabilities/sqli/`, the page that uses the stored id. So there was no page to pair the stored input with. With that page added (same build family, `--speed normal`):
    - **Burp's checks only:** not found, by Burp's rule. A random token matches no user row, so `/sqli/` never echoes it ("ID: …" is printed only for a matching row), and echo-based pairing has nothing to link. Burp's check works from echoed tokens too.
    - **With `--extra-checks`:** found, as *SQL injection (second order)* (High, Tentative) on the `id` parameter of `session-input.php`. WebProbe's influence sweep plants the original value, then the token, then the original again, and keeps the pages that change with the token. Here `/sqli/` answers "Something went wrong." for a single quote, which the general error rule matches, and the error disappears for two quotes.

  So at high: 7 of 8 with Burp's checks, and 8 of 8 with extra checks.

## Not done

- **Burp column:** needs a Burp run on the same requests.
- **Juice Shop:** not downloaded or run yet.
- **AI and broken-access-control modules:** need a model or a second identity.

## Why the high-level second-order SQL injection is still missed

`/vulnerabilities/sqli/` at high reads the id from the session that
`session-input.php` sets, but prints only rows that match a user. A
random marker such as `wptok123` therefore never shows up on the page,
so stored-input tracking cannot link the two pages, and the second-order
SQL injection stage never gets a pair to test. Re-planting one point at
a time (the change in this PR, for single-slot stores) does not help
here. Detecting it needs a pairing signal other than an echoed marker,
for example planting a value that is known to match a row (`1`) and
watching for the row's text.

Follow-up: with `--extra-checks`, the stored stage now links a point
whose marker never came back to any page that changes when the point's
value changes and comes back exactly when the original value is planted
again ("influence pairs"). Those pairs are audited only by the
second-order SQL injection check. DVWA high, `session-input.php` plus
`/vulnerabilities/sqli/`, 66 s: **SQL injection (second order)** on
`session-input.php`, Tentative (boolean). With Burp checks only it is
still missed, so high is 8/8 with extra checks and 7/8 without.

## File upload (2026-12-18, `active.uploaded-file`)

With `--extra-checks`, the uploaded-file check resends DVWA's upload form
with an HTML file and fetches the stored copy from the location the answer
names (`../../hackable/uploads/<name>`, resolved against the form's
directory). It keeps the part's declared type first (medium only accepts
`image/png` or `image/jpeg` as declared), then tries the file's own type.

- low: **Cross-site scripting (stored)** (Firm), the uploaded HTML is served
  as HTML with its script.
- medium: **Cross-site scripting (stored)** (Firm), past the declared-type
  filter.
- high: not reported, correctly: high checks the extension and decodes the
  image, so a script never comes back as HTML.
