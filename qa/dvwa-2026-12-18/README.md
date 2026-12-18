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

## Not done

- **Burp column:** needs a Burp run on the same requests.
- **Juice Shop:** not downloaded or run yet.
- **Security levels medium and high:** not scanned.
- **AI and broken-access-control modules:** need a model or a second identity.
