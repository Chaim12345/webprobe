# Timing engine spot check (2026-12-11)

The timing research spec (`docs/specs/timing-engine-research.md`) took its constants from the decompiled build 51467. These runs check them from outside, on the installed Burp Suite Professional 2026.7.3 (build 52685) and on 2026.11.3, with no decompiled code involved.

**Setup.**
- `srv.py`: a loopback HTTP server on 127.0.0.1:18790. A request whose decoded line or body contains `sleep(N)` (case-insensitive) is answered after `N x factor` seconds. Every other request is answered at once. Each request is logged to `reqN.jsonl`.
- `TimingExt.java`: a Montoya extension. It starts one active audit (`LEGACY_ACTIVE_AUDIT_CHECKS`) of `GET /item?id=1`, waits for it to finish, writes the audit's issues to `outN.txt` and ends the JVM.
- `run.sh <jar> <n> <factor>` runs one check, and `an.py` lists the timed requests.
- The scan configuration was Burp's default (Normal speed, Normal accuracy).

| Run | Build | Factor | SQL injection reported |
|---|---|---|---|
| 1 | 2026.7.3 (52685) | 1.0 | yes (issue list empty from `Audit.issues()`; the Dashboard showed it) |
| 2 | 2026.11.3 | 1.0 | yes, High / Firm, 3 points |
| 3 | 2026.7.3 (52685) | 0.96 (19.2 s) | yes, High / Firm, 3 points |
| 4 | 2026.7.3 (52685) | 0.94 (18.8 s) | no |

## What this settles

1. **Delays.** The attack is `sleep(20)` and its control `sleep(0)`, on both builds.
2. **Sequence and repeats at Normal accuracy.** One attack, then three control/attack pairs, each control sent just before its attack (runs 1, 2 and 3). This matches `Accuracy::timing_repeats()` = 3 for Normal.
3. **Threshold.** A 19.2 s answer to a 20 s attack is reported and an 18.8 s one is not. Each attack in run 4 fails on its first try, and Burp moves on to the next payload. So the rule that decides here is "elapsed > delay - 1 s": 19.0 s lies between 18.8 and 19.2. The 0.75 ratio alone would have accepted 18.8 s. The ratio is not isolated here, because the baseline was about 5 ms.
4. **Payload order at Normal speed for an integer value** (run 4, `id`). Burp sent:
   - MySQL: `(select*from(select(sleep(20)))a)`, `1+(...)+`, `1 and (...)-- `;
   - MSSQL: `1 waitfor delay'0:0:20'--`, `1)waitfor ...`, `1,0)waitfor ...`;
   - PostgreSQL: `1||pg_sleep(20)--`, `1 AND pg_sleep(20)--`, `1,''||pg_sleep(20)--`, `1)AND pg_sleep(20)--`, `1,0)AND pg_sleep(20)--`;
   - then Python code injection.

   That is exactly the unquoted Fast and Normal entries of `engine/src/scan/timing/sql.rs`, in that order, followed by the code-injection check.
5. **Issue text.** "The application took <b>20001</b> milliseconds to respond to the request, compared with <b>5</b> milliseconds for the original request, indicating that the injected SQL command caused a time delay.", followed by "The database appears to be MySQL.". The URL parameter name and the URL path filename are reported as separate points. The server delayed every `sleep(N)`, so Python code injection was reported too, after the SQL issue.

## Not covered

- Fast and Thorough speeds, Minimise false negatives and Minimise false positives accuracy (repeat counts 2 and 6), the ratio rule with a slow baseline, and the OS ping schedule (the server does not delay on `ping`).
