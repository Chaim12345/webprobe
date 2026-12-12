# Full run after the RV-17 fixes, every request by family

The 586 seeds again with a build of `1ce6e1cd` (web cache deception's base confirmed once, frequent insertion points counted per point), 2026-12-12T05:47:36+00:00 to 2026-12-12T07:05:31+00:00: 282,508 requests, 508 issues. Grouped by `breakdown.py`; families inferred from the request's shape.

| requests | share | family |
|---:|---:|---|
| 61030 | 21.6% | Backup and hidden file probes |
| 31963 | 11.3% | Random value or path segment (reflection, discovery) |
| 27928 | 9.9% | SQL injection (boolean and error) |
| 26112 | 9.2% | Time-based SQL and code injection |
| 18275 | 6.5% | Template and expression injection |
| 16921 | 6.0% | Path traversal and file read |
| 16213 | 5.7% | XPath injection |
| 12549 | 4.4% | Header insertion point: Referer |
| 9719 | 3.4% | Header insertion point: User-Agent |
| 9340 | 3.3% | OS command injection |
| 8547 | 3.0% | LDAP injection |
| 8235 | 2.9% | Repeat of the base request |
| 7867 | 2.8% | Other (discovery, random paths, crawl) |
| 6942 | 2.5% | XSS and reflection markers |
| 6010 | 2.1% | Web cache deception and path confusion |
| 4496 | 1.6% | Quote probes in the path |
| 3292 | 1.2% | External URL probes (redirect, link, SSRF) |
| 2084 | 0.7% | Header insertion point: Content-Length |
| 1677 | 0.6% | Several headers changed (browser-like crawl request) |
| 1377 | 0.5% | Added or renamed parameters |
| 1218 | 0.4% | Header insertion point: Origin |
| 644 | 0.2% | Header insertion point: X-Forwarded-For |
| 69 | 0.0% | Header insertion point: X-Trace |
| 282508 | 100% | total |
