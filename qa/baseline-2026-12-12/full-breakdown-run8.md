# Full run 8 (2026-12-18, 586 GET seeds + 193 non-plain-GET requests, --crawl --extra-checks --stored-dom), every request by family

| requests | share | family |
|---:|---:|---|
| 66667 | 13.9% | Random value or path segment (reflection, discovery) |
| 52408 | 10.9% | SQL injection (boolean and error) |
| 39831 | 8.3% | Time-based SQL and code injection |
| 39470 | 8.2% | Backup and hidden file probes |
| 36221 | 7.6% | Header insertion point: Content-Length |
| 30003 | 6.3% | OS command injection |
| 25108 | 5.2% | Template and expression injection |
| 22516 | 4.7% | Other (discovery, random paths, crawl) |
| 21818 | 4.5% | Path traversal and file read |
| 21216 | 4.4% | XPath injection |
| 18445 | 3.8% | Header insertion point: Referer |
| 13977 | 2.9% | Repeat of the base request |
| 13465 | 2.8% | XSS and reflection markers |
| 13411 | 2.8% | Header insertion point: User-Agent |
| 11022 | 2.3% | Several headers changed (browser-like crawl request) |
| 10389 | 2.2% | LDAP injection |
| 8682 | 1.8% | Quote probes in the path |
| 8409 | 1.8% | Header insertion point: Cookie |
| 6700 | 1.4% | Web cache deception and path confusion |
| 5102 | 1.1% | External URL probes (redirect, link, SSRF) |
| 4442 | 0.9% | Header insertion point: Authorization |
| 1685 | 0.4% | Added or renamed parameters |
| 1543 | 0.3% | Header insertion point: X-Forwarded-For |
| 1375 | 0.3% | Header insertion point: Origin |
| 702 | 0.1% | Header insertion point: X-Real-IP |
| 701 | 0.1% | Header insertion point: True-Client-IP |
| 699 | 0.1% | Header insertion point: X-Client-IP |
| 699 | 0.1% | Header insertion point: CF-Connecting-IP |
| 699 | 0.1% | Header insertion point: X-Cluster-Client-IP |
| 683 | 0.1% | Header insertion point: Host |
| 683 | 0.1% | Header insertion point: X-Wp-Unrelated |
| 679 | 0.1% | Header insertion point: X-Forwarded-Host |
| 113 | 0.0% | Header insertion point: X-Trace |
| 111 | 0.0% | Header insertion point: X-Original-URL |
| 19 | 0.0% | Header insertion point: X-Originating-IP |
| 19 | 0.0% | Header insertion point: Forwarded |
| 479712 | 100% | total |
