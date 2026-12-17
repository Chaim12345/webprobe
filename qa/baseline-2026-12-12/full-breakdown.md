# Full run, every request by family

All 371,576 requests of a second run of the 586 seeds (same build, 2026-12-12T04:21:50+00:00 to 2026-12-12T05:39:15+00:00, 508 issues as in the counted run), logged by `log_relay.py` and grouped by `breakdown.py`. Families are inferred from the request's shape, not reported by the scanner.

| requests | share | family |
|---:|---:|---|
| 59712 | 16.1% | Backup and hidden file probes |
| 38425 | 10.3% | SQL injection (boolean and error) |
| 35176 | 9.5% | Header insertion point: Referer |
| 34486 | 9.3% | Header insertion point: User-Agent |
| 32483 | 8.7% | Random value or path segment (reflection, discovery) |
| 31204 | 8.4% | Time-based SQL and code injection |
| 24226 | 6.5% | Template and expression injection |
| 20037 | 5.4% | XPath injection |
| 17278 | 4.6% | Path traversal and file read |
| 15874 | 4.3% | Repeat of the base request |
| 9555 | 2.6% | LDAP injection |
| 9472 | 2.5% | OS command injection |
| 9402 | 2.5% | Added or renamed parameters |
| 8124 | 2.2% | Other (discovery, random paths, crawl) |
| 6410 | 1.7% | XSS and reflection markers |
| 6192 | 1.7% | Web cache deception and path confusion |
| 4615 | 1.2% | Quote probes in the path |
| 3999 | 1.1% | External URL probes (redirect, link, SSRF) |
| 1796 | 0.5% | Several headers changed (browser-like crawl request) |
| 1295 | 0.3% | Header insertion point: Origin |
| 1070 | 0.3% | Header insertion point: Content-Length |
| 676 | 0.2% | Header insertion point: X-Forwarded-For |
| 69 | 0.0% | Header insertion point: X-Trace |
| 371576 | 100% | total |
