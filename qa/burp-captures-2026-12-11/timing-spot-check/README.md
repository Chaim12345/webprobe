# Timing engine spot check (2026-12-11)

The timing research spec (`docs/specs/timing-engine-research.md`) took its constants from the decompiled build 51467. These runs check them from outside, on the installed Burp Suite Professional 2026.7.3 (build 52685) and on 2026.11.3, with no decompiled code involved.

**Setup.**
- `srv.py`: a loopback HTTP server on 127.0.0.1:18790. A request whose decoded line or body contains `sleep(N)` (case-insensitive) is answered after `N x factor` seconds. Every other request is answered at once. Each request is logged to `reqN.jsonl`. With `PING=1` it also delays a `ping -n N` / `ping -c N` by N - 1 seconds, the time a real ping of N packets takes. With `MODE=py` only a Python `time.sleep(N)` delays, so SQL payloads get no hit.
- `TimingExt.java`: a Montoya extension. It starts one active audit (`LEGACY_ACTIVE_AUDIT_CHECKS`) of `GET /item?id=1` (or of the path and query in `/var/tmp/tmg/target`, when that file exists), waits for it to finish, writes the audit's issues to `outN.txt` and ends the JVM.
- `run.sh <jar> <n> <factor>` runs one check, and `an.py` lists the timed requests.
- The scan configuration was Burp's default (Normal speed, Normal accuracy).

| Run | Build | Factor | SQL injection reported |
|---|---|---|---|
| 1 | 2026.7.3 (52685) | 1.0 | yes (issue list empty from `Audit.issues()`; the Dashboard showed it) |
| 2 | 2026.11.3 | 1.0 | yes, High / Firm, 3 points |
| 3 | 2026.7.3 (52685) | 0.96 (19.2 s) | yes, High / Firm, 3 points |
| 4 | 2026.7.3 (52685) | 0.94 (18.8 s) | no |
| 5 | 2026.7.3 (52685), `PING=1` | 1.0 | yes; OS command injection on the path filename too |
| 6 | 2026.7.3 (52685), `PING=1 MODE=py`, target `/item?q=abc` | 1.0 | no SQL hit (by design); Python code and OS command injection on `q`, the path filename and the parameter name |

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

6. **OS command (ping) schedule** (run 5). The attack is `ping -n 21` / `ping -c 21` and the control `ping -n 1` / `ping -c 1`, again one attack and three control/attack pairs. The first payload of `engine/src/scan/timing/os.rs` is the one Burp sent, byte for byte.
7. **Where ping goes.** Ping payloads went to string values (`q=abc`, run 6) and to the path filename (runs 1-6), never to the integer `id=1` or to the parameter-name point. `os.rs` already skips integer values.
8. **Quoted or unquoted code payloads** (runs 1 and 6). The unquoted Python payload `eval(...)` went to `id=1` and to the parameter name; the single-quoted `'+eval(...)+'` went to `q=abc` and to the path filename `item`, never the other way round. This is the SQL payloads' rule (unquoted for an integer or date-like value, quoted for any other value), and `code.rs` now follows it.
9. **2026.11.3 changed the ping payloads** (run 2): it adds `-w 21` to the Windows form, drops the backticks around the Unix form, and adds a sixth payload, `\`ping -c 21 127.0.0.1\``. `os.rs` still has the 2026.7 set.

## Not covered

- Fast and Thorough speeds, Minimise false negatives and Minimise false positives accuracy (repeat counts 2 and 6), and the ratio rule with a slow baseline.
- The order of the quoted code payloads on a string value. In run 6, with no SQL hit, Burp sent Ruby's `'+sleep(20.to_i)+'` before Python's quoted payload; after an SQL hit on the same point (run 5, path filename) it sent no Ruby payload. `code.rs` sends Python first in both cases. Python was the language that delayed in both runs, so the issue is the same; only the requests before it differ.
