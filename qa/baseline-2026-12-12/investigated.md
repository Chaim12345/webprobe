# The 16 SQL injection and reflected XSS rows WebProbe missed (RV-18)

Each row was scanned alone with the same build as the counted run
(`webprobe-headless scan <url>`, no crawl), and probed by hand. None was
found alone either. Burp 2026.7.3 missed all 16 on 2026-12-07 as well.
Causes are from the target's answers, not from its source.

| row | what the page does | cause | class |
|---|---|---|---|
| SQL injection `/ij/vehicles` | Strips quotes; a non-numeric value gives HTTP 500 with a PostgreSQL `invalid input syntax for type integer` error. | That message is not in Burp's error-signature list (`checks_sql.rs` `SQL_ERRORS`, decoded from Burp), and the quote probes are stripped. | payload / signature |
| SQL injection `/ij/jobs` | `'` and `''` both give HTTP 500 "query failed". | The balanced second probe fails too, so the error check's "clean on the balanced quote" confirmation never holds; there is no database signature. | payload |
| SQL injection `/ij/dialect/mysql/orders` | Same 16-byte answer for every probe; delays only for `7 AND 1<=(sleep(n))`. | Time-based, but the target delays only for a `<n> <= (<expression>)` condition. Burp's MySQL time payloads, which WebProbe sends (`timing/sql.rs`), get no delay there: `7 and (select*from(select(sleep(3)))a)-- ` answered in under 1 ms. On real MySQL they sleep. | target accepts one payload shape (RV-23) |
| SQL injection `/ij/dialect/mysql-filtered/orders` | As above, and the word `sleep` is rejected; only `BENCHMARK` in the same shape delays. | As above; Burp's list has no `BENCHMARK` payload. | target accepts one payload shape (RV-23) |
| SQL injection `/ij/dialect/oracle/staff` | Delays only for `DBMS_PIPE.RECEIVE_MESSAGE` or a `ROWNUM`-bounded join inside a `<n> <= (<expression>)` condition. | Burp's decoded list has no Oracle time payload (`timing/sql.rs`). | target accepts one payload shape (RV-23) |
| SQL injection `/ij/dialect/sqlite/notes` | No sleep function; delays only for a `WITH RECURSIVE` heavy query in the same shape. | Burp's decoded time payloads have no SQLite heavy query. | target accepts one payload shape (RV-23) |
| SQL injection `/ij/dialect/db2/ledger` | ORDER BY value; delays only for a `sysibm` cross join with `FETCH FIRST n ROWS ONLY` in parentheses. | Burp's decoded time payloads have no DB2 heavy query. | target accepts one payload shape (RV-23) |
| SQL injection `/ij/dialect/h2/cars` | No sleep function; delays only for `SYSTEM_RANGE` in the `<n> <= (<expression>)` shape. | Burp's decoded time payloads have no H2 heavy query. | target accepts one payload shape (RV-23) |
| SQL injection `/ij/dialect/hsqldb/parts` | No sleep function; delays only for a double `information_schema.system_columns` join with `LIMIT n`. | Burp's decoded time payloads have no HSQLDB heavy query. | target accepts one payload shape (RV-23) |
| Reflected XSS `/ij/xss/decode/html` | Decodes HTML entities in the value, then reflects it raw: `&lt;b&gt;` comes back as `<b>`. | Needs an entity-encoded payload; WebProbe reports "Input returned in response" only. | payload |
| Reflected XSS `/ij/xss/decode/backslash` | Decodes backslash escapes. | Needs an escaped payload; WebProbe reports "Suspicious input transformation". | payload |
| Reflected XSS `/ij/xss/decode/overlong` | Decodes overlong UTF-8 (`%C0%BC` becomes `<`). | Needs an overlong-encoded payload; WebProbe reports "Suspicious input transformation". | payload |
| Reflected XSS `/ij/xss/decode/invalid` | Drops invalid UTF-8 bytes (`%BCb%BE` becomes `b`). | Needs a payload split by invalid bytes. | payload |
| Reflected XSS `/cx/banner/view` | Answers `application/json` with the HTML-escaped (`<`) markup in a string. | The markup is rendered by client script, not the response: a DOM/stored case, not a reflection in markup. | not a markup reflection |
| Reflected XSS `/nullbyte/img` | Reflects only when the value ends in an image name; after `%00` the rest lands in an unquoted attribute, with `<` `>` encoded. | Needs a null-byte extension bypass with an attribute payload (`owl.jpg%00 onerror=...`). | payload |
| Reflected XSS `/nullbyte/gallery` | As above, in an HTML page. | As above. | payload |

From the target's answers (not from tracing the checks), none of the 16
points to a bug in an existing check's logic. Eight need payloads
Burp's checks do not send; one is not a reflection in markup.

**The seven dialect rows (RV-23, from the target's source,
`vulnapp_sqli_dialects.go`):** they are time-based, not out-of-band; a
Collaborator would not help. The simulated engines delay only for a
condition of the form `<n> <= (<expression>)` using that engine's own delay
primitive; any other shape is a syntax error with the same constant
answer. Burp's MySQL time payloads, which WebProbe sends, would delay a
real MySQL but get no delay from the simulator. Burp's decoded list
(`timing/sql.rs`) has time payloads only for MySQL, Microsoft SQL Server
and PostgreSQL: none for Oracle, SQLite, DB2, H2 or HSQLDB. Burp
2026.7.3 missed all seven too. Decision: not a WebProbe gap; no payloads
in BurpSy's shape are added.
