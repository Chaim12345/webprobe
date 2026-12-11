# Spoofable client IP address: one issue per path (2026-12-11)

Question (F-04, #1298): WebProbe's characterisation test expected two "Spoofable client IP address" issues on `/search`, one for each of two requests with different queries. What does Burp report?

**Setup.** Burp Suite Professional 2026.7.3 (build 52685), default scan configuration. `SpoofExt.java` starts one `LEGACY_ACTIVE_AUDIT_CHECKS` audit with two requests, `GET /search?q=hello&id=1` and `GET /search?sort=name&tpl=x`, against `srv.py` on 127.0.0.1:18795. That server writes the `X-Forwarded-For` value into its page, so the response depends on the header. `run.sh` runs it headless on Xvfb.

**Result** (`out.txt`, `xff-requests.jsonl`):
- Burp sent `X-Forwarded-For: 127.0.0.1` 6 times for each of the two requests, so the check ran on both.
- It reported **one** issue: `Spoofable client IP address | INFORMATION | FIRM` on `http://127.0.0.1:18795/search`, with two request/responses.
- `AuditIssue.detail()` is `null` for it.

So Burp keeps one issue per path for this check, rates it Firm, and gives it no detail text.
