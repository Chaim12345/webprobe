# Baseline re-scan, 2026-12-11 (#609, #763)

A WebProbe re-run of the 2026-12-07 baseline (`qa/baseline-2026-12-07`), same
target and seed list, built from branch `claude/nifty-franklin-6x5ln0` at
`7507da2`. Burp was not re-run; its numbers below are the 2026-12-07 ones
(Burp Suite Professional build 52685).

- Target: BurpSy demo-target on 127.0.0.1:3011, 586 GET seed URLs.
- Run: `webprobe-headless scan` with the seed list, release build.
  15:32 to 16:46 UTC (74 min). Exit 0.
- The manifest and URL list are not committed: they carry the target's
  test credentials. `make_manifest.py` and `compare.py` from the 2026-12-07
  directory rebuild them.

## Result

| | audit items | rows found (of 324) | false positives (of 329 safe rows) | issues (path, name) |
|---|---|---|---|---|
| Burp, 2026-12-07 | 637 | 78 | 3 | 402 |
| WebProbe, 2026-12-07 | 3,198 | 80 | 3 | 389 |
| WebProbe, 2026-12-11 | 648 | 93 | 4 | 490 |

- **#763 (audit item count):** 648 items against Burp's 637, down from 3,198.
- **Burp's rows:** WebProbe now reports 77 of the 78 rows Burp found. Of the
  13 that only Burp found on 2026-12-07, 12 are found now:
  stored XSS (`/frag/comments`, `/nullbyte/comments`, `/st/note`), reflected XSS
  (`/frag/img`, `/ij/xss/decode/url`), stored input returned (`/comment`,
  `/st/feedback`), OS command injection (`/ping`), backup file
  (`/rf/backup/notes.txt`), stored link manipulation (`/st/bookmark`), stored
  form action hijacking (`/st/form`), stored client-side HTTP parameter
  pollution (`/st/widget`).
- **The 78th row** (Vulnerable JavaScript dependency, `/nt/static/jquery-1.6.1.js`)
  is missed only because this run had no retire.js repository: WebProbe reads
  it from Burp's jar, and none was set. A single-URL scan of that file with
  `WEBPROBE_BURP_JAR` set to the Burp Community 2026.11 jar reports it.
- No row WebProbe found on 2026-12-07 is lost.
- WebProbe finds 16 vulnerable rows Burp did not, most of them DOM-based
  types Burp's headless run could not analyse (no browser).

## False positives

| row | issue | also Burp's? |
|---|---|---|
| `/ij/net/ping` | SQL injection | yes |
| `/safe/frag/img/inert` | Cross-site scripting (reflected) | yes (new for WebProbe) |
| `/wsip/safe/echo-headers` | Spoofable client IP address | yes |
| `/dm/safe/domdata` | DOM data manipulation (DOM-based), Information | no |

The last one is `location.hash` written to `element.textContent`. That sink is
on Burp's published list for DOM data manipulation, and Burp's baseline did
not run DOM analysis, so it cannot show whether Burp reports it. It is kept as
it is; see `docs/decisions/OWNER-DECISIONS-2026-12-11.md`.

## Files

- `compare-webprobe.md`, `compare-webprobe.json`: `compare.py` output with
  `ALLOW_MISSING=1` (Burp's raw result is not in the repository, so its
  columns are empty; the Burp comparison above uses the 2026-12-07
  `compare.json`).
