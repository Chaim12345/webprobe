# UI parity inventory, 12 partial tabs (part of #605, #258)

Prepared on 2026-12-08, the day this PR was opened, against `parity/2026-11-17` at `52ae9b76`. The evidence
files below are dated 2026-12-07, so they predate this page. Refreshed later on 2026-12-08
with the r1 evidence slices merged today; the per-row `qa/` sources are
authoritative over this page's older base. This r2 review follow-up is based
on parity `9742ce36`. Built from the existing
evidence only: `qa/parity-scores-2026-12-07.md` (GUI-driven scorecard),
`qa/drive-2026-12-07/README.md` (#674), `qa/burp-comparison-2026-12-07/README.md`
(#738, Burp driven end to end) and the merge history of `parity/2026-11-17`
since. No row below was driven fresh by this document; rows that still need a
live drive on the current head say so in the last column. Logger scored
**match** and is not listed.

Columns: **Burp public behaviour** is what Burp's published documentation or
the live Burp run shows. **Driven in WebProbe** names the evidence. **Live Burp**
says whether the surface was compared against a running Burp (#738), as
opposed to documentation only. **Open divergence** is what is still different
on the current head, with the tracking issue where one exists.

| # | Tab | Driven in WebProbe | Live Burp | Open divergence on current head | Needs a fresh drive |
|--:|---|---|---|---|---|
| 1 | Dashboard | Tasks rail/cards, Summary, Audit items, Issues sub-tab, New scan / New live task surfaces driven in both tools (`qa/dashboard-r1`, #1032; #674). Live crawl view merged in #816 but not driven; per-task details #588 | Yes (`qa/dashboard-r1`; #738 scoped Dashboard out for its older run) | #1027 new scan surface; #1028 new live task; #1029 task cards; #1030 Issues sub-tab; #1031 Audit items; #830 scan-configuration name; #578 per-task log/counters. Fixed task-configuration strings, event-log clipping, global Task log; Live crawl view exists but was not covered | Live crawl view, per-task counters/log, Event log / Logger / Audit log contents, overflow and pause/resume |
| 2 | Target | Site map tree + Contents, Scope simple + advanced, Issues sub-tab driven on the same recorded traffic in both tools (`qa/target-r1`, #957; #674) | Yes (`qa/target-r1`; scope behaviour also confirmed from Burp docs; advanced scope fields in live run #605 comment) | #951 query leaves; #952 Contents columns; #953 Scope surface; #954 filter presentation; #955 Issues content; #956 Inspector; empty-include semantics #853; out-of-scope requests #831. Advanced scope landed #729/#747 | Crawl-paths switching, scope add/edit, filter effects, Inspector panes |
| 3 | Proxy | HTTP history, filters, HTTP and WebSocket intercept, Match and replace end to end (#674, #686; `qa/proxy-matchreplace-r1`, #943); history counts and empty states (#807; `qa/proxy-history-ux-2026-12-07`) | Yes: intercept hold/forward, history (#738); Match and replace (`qa/proxy-matchreplace-r1`) | #938 rule editing; #939 HTTP in-scope; #940 default presets; #941 WebSocket placement; #942 original message retention. Proxy settings open the global Settings window, not an in-tab panel (deliberate, `app/src/ui/proxy.rs`). Hop-by-hop headers normalised differently upstream (`Connection`, `Proxy-Connection`) | M&R not-driven items in `qa/proxy-matchreplace-r1`; history hover and tooltips #807 |
| 4 | Intruder | All four attack types, seven payload types, Resource pool, Settings, CSV export, attack config save/load (#674, #682, #812), Pitchfork (#819) | Yes: Sniper substitution (#738) | Burp sends one extra unmodified baseline request, WebProbe does not | Auto-pause and Save/Load attack config on the current head |
| 5 | Repeater | Send cycle, tabs, tab groups, targets, context menus driven in both tools (`qa/repeater-r1`, #977); connection reuse and options export (#799, #823; #674) | Yes (#738); `qa/repeater-r1` | Owner decisions #969 group creation membership; #970 group strip; #971 group-send affordance; #972 untargeted Send; #973 `+`; #974 tab menu; #975 footer; #976 cookies. No other divergence recorded; earlier not-driven list in `qa/repeater-r1` applies | Groups menu, options export, Cancel, single-connection/parallel sends, rename completion, HTTP/2, Pretty/Hex details, Param Miner acceptance #1001 |
| 6 | Collaborator | Loopback HTTP and DNS listeners, payload, interaction row (#674) | Partly: #738 ran live Burp and checked payload generation; its comparison records that polling tools exist, not an exercised poll. Remote registration was blocked by sandbox egress | Public/private interactsh registration unverified (#610); private server CA via `WEBPROBE_EXTRA_CA` merged (#815) | Private server path needs a configured server |
| 7 | Sequencer | Manual load (20 tokens), live capture (11,530 tokens), Stop and live counts (#587, #596) | Yes: capture and entropy (#738) | Burp's statistical suite is deeper (bit-level analysis, more tests). Pause/Resume, Copy and Save tokens, Analyze now: not checked on the current head | Controls row on the capture window |
| 8 | Decoder | Smart decode, Decode-as, Encode-as Base64, SHA-256 known answer (#674); matching and rejected probes, ASCII hex, Hex, URL, Whirlpool, invalid Smart decode (`qa/decoder-r1`, `qa/decoder-r1b`, `qa/decoder-r1c`, #950; #935/#927 fixes; `qa/decoder-r1` records #926/#927 reviews) | Yes: Base64 and SHA-256 (#738); `qa/decoder-r1` live Burp + WebProbe known answers; `qa/decoder-r1c` Burp-only mixed-input observations | #925 Smart-decode heuristic on ambiguous strings; #928 invalid Smart decode; #926 bare-pair ASCII hex format resolved in #935, but mixed/separator/non-hex inputs remain divergent: Burp passes them through while WebProbe rejects them (#946/#947, `qa/decoder-r1c`); #927 Hex semantics resolved; Hash list count differs (notes say about 100 here); byte-exact lone non-UTF-8 #958 | Hash-list vs Burp list; any owner choices from #925/#928 shots; current WebProbe mixed-input behaviour |
| 9 | Comparer | Paste, file Load, Words, Bytes, Characters, HTML export (#674); matching Words/Bytes and Paste/Load in both tools, plus Send-to-Comparer driven but divergent (`qa/comparer-r1`, #1019; #992); prior `qa/comparer-2026-12-07` corrections | Yes: Words (#738); `qa/comparer-r1` Words + Bytes | #988 Characters extra; #989 byte-diff counting; #990 HTML export; #991 Load affordance; #992 Send-to-Comparer entries; correction #1012 merged in #1048; unsupported-export claim in `qa/comparer-2026-12-07` withdrawn | Sync views, result navigation, Remove/Clear, response-only sends, extra shots in `qa/comparer-r1`; `qa/comparer-2026-12-07` Bytes view superseded by `qa/comparer-r1` |
| 10 | Organizer | Send-to-Organizer, collection creation/rename, status and note changes, Move, About editing and the Share dialog driven in both tools (`qa/organizer-r1`, #934); Copy and Highlight menus and Delete confirmation observed, not executed; prior exports (#817; #674) | Yes (`qa/organizer-r1`; add/list #738) | #930 Share transport; #931 Contents columns; #932 Notes/About editors; #933 item context menu. Burp keeps Organizer separate from site map (#738 note). Share Confirm, delete execution, highlight, copy-to-collection and search/filter not checked separately | Share Confirm, delete execution, Highlight, filters and copy-to-collection; other not-driven items in `qa/organizer-r1` |
| 11 | Extensions | Installed > Add (Java + process), Details/Output/Errors, six sub-tabs driven in both; real custom-checks tab, loading frame, selected output (`qa/extensions-r1`, #1017; #993); Bambda/BCheck earlier (#687/#701); #674 | Yes (`qa/extensions-r1`; Burp docs for older scan #738 scope-out) | #1002 Add dialog; #1003 Installed columns; #1004 Details; #1005 BApp Store online vs local; #1006 APIs; #1007 Custom scan checks; #1008 Bambda library; #1009 Extensions settings. Suite tabs separate window; BApp Store local; owner decisions in `qa/extensions-r1`. BApp Store Install not driven | Suite tab contents, BApp Store Install, Bambda create/compile + cold compile #687; not-driven items in `qa/extensions-r1` |
| 12 | Discover | Hero, cards, live setup checklist, Send sample traffic, Copy/Export CA certificate actions; shared Documentation entry point driven in both (`qa/discover-r1`, #1041; #674) | Yes (`qa/discover-r1`; Discover out of #738 scope) | #1036 hero/promotional content; #1037 setup checklist only in WebProbe; #1038 CA copy/export only in WebProbe; Documentation entry point shared; #1039 sample traffic only in WebProbe. External links not driven | External link destinations, Burp Launch Burp AT, checklist Hide; not-driven items in `qa/discover-r1` |

## Extras (WebProbe has it, the live Burp run did not)

- Comparer Characters mode. The live Burp run (#605 comment) found no
  Characters mode; WebProbe has Words, Bytes and Characters. Kept as an extra,
  not treated as a divergence to remove.

## Decoder #925 / #928 intended-difference rows (owner decision pending)

These are evidence rows, not verdicts. Owner chooses match Burp or keep
WebProbe's behaviour as an intended difference.

| Issue | Burp observation | WebProbe observation | Evidence | Still to decide |
|---|---|---|---|---|
| #925 Smart-decode heuristic on ambiguous strings | `68656c6c6f` reads as Base64 (not hex); `deadbeef` reads as hex integer `3735928559` | `68656c6c6f` reads as hex pairs `hello`, not Base64; `deadbeef` is rejected by Smart decode | `qa/decoder-r1` shots `02`, `18`, `10`, `23`; probes B/B2 vs Burp observations vs WebProbe observations; related `qa/decoder-r1c` | Whether to match Burp's heuristic or document WebProbe's hex-pairs reading / rejection as intended |
| #928 Invalid Smart decode handling | `!!!not-base64!!!` no output + no visible error; `%%%invalid%%%` transforms to `%%%inv1oli13%%%`, no error | Inline error `no decoder layer recognised in "…"`, no output pane, for both invalid strings | `qa/decoder-r1` shots `08`, `21`, `17`, `27`; H/H2; Burp vs WebProbe observations | Whether to match Burp silent/transformed output or keep strict inline rejection as intended |

## What the table shows

- The "never driven" list in #605 is closed on the WebProbe side. Many rows
  still need a fresh drive on the current head (last column), so some surface
  is unverified as well as divergent.
- Slices merged on 2026-12-08 are refreshed with their `qa/` evidence dirs and
  filed divergence issue numbers, including `qa/dashboard-r1` (#1032),
  `qa/target-r1` (#957), `qa/proxy-matchreplace-r1` (#943),
  `qa/repeater-r1` (#977), `qa/decoder-r1` / `qa/decoder-r1b` /
  `qa/decoder-r1c` (#950), `qa/comparer-r1` (#1019),
  `qa/organizer-r1` (#934), `qa/extensions-r1` (#1017),
  `qa/discover-r1` (#1041).
- Divergences are linked per row; explicit owner-decision items are not
  silently treated as bugs or intended differences.
- Confirmed choices recorded as divergences, not bugs: Proxy settings window,
  separate extension window and local BApp catalogue.
- Pending owner decisions remain unresolved, not accepted choices: the
  per-tab decision items linked above and Decoder #925/#928. The Decoder rows
  prepare evidence only; they are not owner-marked intended differences.
- Dashboard open items include per-task counters/log #578, chosen scan
  configuration per task #830, and per-row divergences #1027–#1031; event-log
  clipping and fixed task-configuration text are recorded on row 1.
- Target out-of-scope request handling is tracked in #831; empty-include
  semantics stay with #853.
- Collaborator remote registration (#610) still needs a real server; older
  #738 remote registration was blocked by sandbox egress and polling was not
  exercised. Discover now has live comparison in `qa/discover-r1`; external
  link destinations and Burp Launch Burp AT are not driven. Older #738 scope
  notes are historical, not contradictions.

## Method and limits

- The original three evidence files were read at base `52ae9b76`. The
  refreshed r1 claims come from the per-row `qa/` directories after their
  2026-12-08 merges, not from that base; those directories are authoritative
  for the refreshed rows. This r2 review follows those sources on parity
  `9742ce36`. Nothing was built or driven fresh to write this page.
- No licence, account or host text in any image referenced here.
