# The 16 SQL injection and reflected XSS rows WebProbe missed (RV-18)

Each row was scanned alone with the same build as the counted run
(`webprobe-headless scan <url>`, no crawl), and probed by hand. None was
found alone either. Burp 2026.7.3 missed all 16 on 2026-12-07 as well.
Causes are from the target's answers, not from its source.

| row | what the page does | cause | class |
|---|---|---|---|
| SQL injection `/ij/vehicles` | Strips quotes; a non-numeric value gives HTTP 500 with a PostgreSQL `invalid input syntax for type integer` error. | That message is not in Burp's error-signature list (`checks_sql.rs` `SQL_ERRORS`, decoded from Burp), and the quote probes are stripped. | payload / signature |
| SQL injection `/ij/jobs` | `'` and `''` both give HTTP 500 "query failed". | The balanced second probe fails too, so the error check's "clean on the balanced quote" confirmation never holds; there is no database signature. | payload |
| SQL injection `/ij/dialect/mysql/orders` | Same 16-byte answer for every probe tried (quotes, arithmetic, `SLEEP(3)`), no delay. | Blind with a constant answer: only an out-of-band payload could show it (inferred); the run had no Collaborator. | needs Collaborator (inferred) |
| SQL injection `/ij/dialect/mysql-filtered/orders` | As above. | As above. | needs Collaborator (inferred) |
| SQL injection `/ij/dialect/oracle/staff` | As above. | As above. | needs Collaborator (inferred) |
| SQL injection `/ij/dialect/sqlite/notes` | As above. | As above. | needs Collaborator (inferred) |
| SQL injection `/ij/dialect/db2/ledger` | As above (ORDER BY value). | As above. | needs Collaborator (inferred) |
| SQL injection `/ij/dialect/h2/cars` | As above. | As above. | needs Collaborator (inferred) |
| SQL injection `/ij/dialect/hsqldb/parts` | As above. | As above. | needs Collaborator (inferred) |
| Reflected XSS `/ij/xss/decode/html` | Decodes HTML entities in the value, then reflects it raw: `&lt;b&gt;` comes back as `<b>`. | Needs an entity-encoded payload; WebProbe reports "Input returned in response" only. | payload |
| Reflected XSS `/ij/xss/decode/backslash` | Decodes backslash escapes. | Needs an escaped payload; WebProbe reports "Suspicious input transformation". | payload |
| Reflected XSS `/ij/xss/decode/overlong` | Decodes overlong UTF-8 (`%C0%BC` becomes `<`). | Needs an overlong-encoded payload; WebProbe reports "Suspicious input transformation". | payload |
| Reflected XSS `/ij/xss/decode/invalid` | Drops invalid UTF-8 bytes (`%BCb%BE` becomes `b`). | Needs a payload split by invalid bytes. | payload |
| Reflected XSS `/cx/banner/view` | Answers `application/json` with the HTML-escaped (`<`) markup in a string. | The markup is rendered by client script, not the response: a DOM/stored case, not a reflection in markup. | not a markup reflection |
| Reflected XSS `/nullbyte/img` | Reflects only when the value ends in an image name; after `%00` the rest lands in an unquoted attribute, with `<` `>` encoded. | Needs a null-byte extension bypass with an attribute payload (`owl.jpg%00 onerror=...`). | payload |
| Reflected XSS `/nullbyte/gallery` | As above, in an HTML page. | As above. | payload |

From the target's answers (not from tracing the checks), none of the 16
points to a bug in an existing check's logic. Eight need payloads
Burp's checks do not send; one is not a reflection in markup; the seven
dialect rows most likely need a Collaborator, which this run did not have.
