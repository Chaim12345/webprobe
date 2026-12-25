# Tab workflows, verdicts (Part B)

WebProbe 68e59241 against Burp Suite Professional 2026.11.3. Verdicts: match, partial, gap, better, not checked.
Rules: match or better needs the behaviour run on both with the same input; partial or gap may also be given when WebProbe lacks the function and Burp's control was seen, or when it fails on its own.
"Burp side" says how Burp was seen: driven (run with the same action), seen (the control or menu exists, behaviour not run), capture (a named earlier capture).
WebProbe evidence is in `tabs-webprobe.md`.

| Workflow | Verdict | Burp side | Burp evidence and difference |
|---|---|---|---|
| DB-1 | not checked | driven | Burp New scan exists; scans were started through the REST API with seed URLs. |
| DB-2 | not checked | driven | Burp scan task shows a progress bar, issue counts, Summary, Audit items, Logger and Live crawl view. |
| DB-3 | not checked | seen | Burp: per-task pause and task menu. |
| DB-4 | not checked | driven | Burp Issues list with severity counts. |
| DB-5 | not checked | driven | Burp event log filters Critical, Error, Info, Debug. |
| DB-6 | not checked | seen | Burp New live task: live audit or passive crawl; tools Proxy, Repeater, Intruder; URL scope; deduplication. |
| DB-7 | not checked | driven | Burp offers resource pool settings on a running task. |
| TG-1 | not checked | driven | The Burp site map was looked at while the discarded scan filled it, so it is not used and the input was not the same. |
| TG-2 | partial | seen | Burp site map filter has a search term (regex, case, negative); WebProbe has no content search term in this filter (#954, closed as keep); a Bambda site map filter can match content instead (source; not run). |
| TG-3 | not checked | seen | Burp control seen only, behaviour not run: Burp Scope tab has include and exclude lists (seen; matching not compared). |
| TG-4 | not checked | seen | Burp control seen only, behaviour not run: Burp has Use advanced scope control (seen, not switched on while the scan ran). |
| TG-5 | not checked | seen | Burp control seen only, behaviour not run: Burp has Compare site maps in the branch menu (wizard not run). WebProbe ran both sources. |
| TG-6 | not checked | seen | Burp control seen only, behaviour not run: Burp has Discover content under Engagement tools (not run here). |
| TG-7 | not checked | seen | Burp control seen only, behaviour not run: Burp Engagement tools: Find comments, Find scripts, Find references, Analyze target (not run here). Burp also lists Schedule task and Simulate manual testing. |
| TG-8 | not checked | seen | Burp control seen only, behaviour not run: Burp branch menu has Report issues and Delete issues. |
| PX-1 | not checked | - | Burp side not run. |
| PX-2 | not checked | - | Burp side not run. |
| PX-3 | not checked | - | Burp side not run. |
| PX-4 | not checked | - | Burp side not run. |
| PX-5 | not checked | - | Burp side not run. |
| PX-6 | not checked | - | Burp side not run. |
| PX-7 | not checked | - | Burp side not run. |
| PX-8 | not checked | - | Burp side not run. |
| IN-1 | match | driven | Burp 2026.11.3 driven, same shape of attack: baseline plus each payload in each position; sortable Status and Length columns. |
| IN-2 | match | driven | Burp cluster bomb, 3-item list x numbers 5..11 step 2: baseline plus 12 combinations, as in WebProbe. |
| IN-3 | match | driven | Burp Numbers payload generated 5, 7, 9, 11. |
| IN-4 | not checked | capture | Default URL encoding matches a 2026.7.3 capture ("<" sent as %3c); processing rules were not run in Burp. |
| IN-5 | not checked | driven | Burp side seen only as a settings panel (Grep - Match present); not run in Burp. |
| IN-6 | partial | seen | Burp driven (panel): attack runs in a shared, named resource pool (existing or new, with automatic throttling on 429/503). WebProbe has a per-attack pool only. Burp retries 3 times on network failure by default; WebProbe has automatic retries off. |
| IN-7 | not checked | seen | Burp control seen only, behaviour not run: Burp Save menu: results table, server responses, attack configuration, project file. WebProbe wrote every row as CSV; its other save targets not compared. |
| RP-1 | match | driven | Burp driven: back arrow returned the earlier request and response. |
| RP-2 | match | driven | Burp driven: query parameter edited in Inspector, request line updated. |
| RP-3 | not checked | seen | Burp control seen only, behaviour not run: Burp driven: target dialog and HTTP/1 or HTTP/2 switch in Inspector. |
| RP-4 | not checked | driven | Following by hand matches; automatic following was not run in Burp. |
| RP-5 | not checked | - | Burp side not run. |
| RP-6 | not checked | capture | Only a capture of Burp's tab menu (burp-captures-2026-12-09, 2026.7.3); the behaviour was not run. |
| RP-7 | match | driven | Burp driven: new WebSocket tab to the same echo server, reply shown in history. |
| CO-1 | not checked | - | Not run: WebProbe's client speaks the interactsh protocol and no private interactsh server is installed here; the default server is public and no payload was generated against it. Older WebProbe-only evidence: qa/collab-interactsh-2026-12-11. |
| CO-2 | not checked | - | Not run: WebProbe's client speaks the interactsh protocol and no private interactsh server is installed here; the default server is public and no payload was generated against it. Older WebProbe-only evidence: qa/collab-interactsh-2026-12-11. |
| CO-3 | not checked | - | Not run: WebProbe's client speaks the interactsh protocol and no private interactsh server is installed here; the default server is public and no payload was generated against it. Older WebProbe-only evidence: qa/collab-interactsh-2026-12-11. |
| CO-4 | not checked | - | Not run: WebProbe's client speaks the interactsh protocol and no private interactsh server is installed here; the default server is public and no payload was generated against it. Older WebProbe-only evidence: qa/collab-interactsh-2026-12-11. |
| CO-5 | not checked | - | Not run: WebProbe's client speaks the interactsh protocol and no private interactsh server is installed here; the default server is public and no payload was generated against it. Older WebProbe-only evidence: qa/collab-interactsh-2026-12-11. |
| SQ-1 | not checked | driven | Burp live capture on the same cookie endpoint collected 2000 tokens and was stopped by hand; no sample-size setting was seen, so the capture to a chosen size was not run in Burp. |
| SQ-2 | not checked | seen | Burp control seen only, behaviour not run: Burp has Pause/Resume, Stop, Copy tokens, Save tokens. Saved files not compared. |
| SQ-3 | match | driven | Burp 2026.11.3 loaded the same 2000-token file. |
| SQ-4 | not checked | driven | Overall result agrees on the same file (excellent, 114 bits at 1%), but Burp says character-level analysis was not performed for this sample and what WebProbe shows there has not been compared. |
| SQ-5 | match | driven | Same file, Base64-decode before analysing: 90 bits at 1% in both. |
| DE-1 | partial | driven | Burp 2026.11.3 driven: URL and Base64 output identical to WebProbe on "<a b>&x=1"; Burp HTML-encodes every character, WebProbe only the markup characters. Decoding back was not run in Burp; hex was not compared. |
| DE-2 | match | driven | Burp driven: each operation adds a pane below, same as WebProbe. |
| DE-3 | better | driven | Same value (Base64 then URL) in both: Burp removed the URL layer and a second click did nothing; WebProbe recovered the plain text with two clicks. WebProbe peels one layer per click on purpose (closed decisions #925 and #928). |
| DE-4 | match | driven | Burp driven: same algorithm list; digest (SHA-384) equals sha384sum, shown as bytes in hex view. WebProbe shows hex text. |
| DE-5 | partial | driven | WebProbe defect: send-to Decoder while the pane is in Hex shows the old bytes until the view is switched to Text. Burp side only partly run: hex view seen, the edit did not take and send-to was not run. |
| CM-1 | not checked | driven | Paste and Load match; send-to Comparer was only seen in Burp. |
| CM-2 | match | driven | Same two files: both report 2 differences (bravo modified, india added). WebProbe also offers a character compare and HTML export. |
| CM-3 | match | driven | Same two files: byte compare marks the same bytes. Burp shows an ASCII column beside the hex; WebProbe does not. |
| CM-4 | not checked | seen | Burp control seen only, behaviour not run: Burp compare window has Text and Hex tabs and Sync views, as WebProbe does. |
| CM-5 | not checked | seen | Burp control seen only, behaviour not run: Burp has Remove and Clear (with confirmation). |
| LG-1 | not checked | driven | Burp's Tool column was seen with Scanner rows only; traffic from the other tools was not run. |
| LG-2 | not checked | seen | Burp control seen only, behaviour not run: Burp capture filter: scope, request type, MIME, status, tool, search term, size limits. |
| LG-3 | not checked | seen | Burp control seen only, behaviour not run: Burp has a view filter and a search box. |
| LG-4 | not checked | seen | Burp control seen only, behaviour not run: Burp Table layout and Add custom column (seen; custom column not run in Burp). |
| LG-5 | not checked | seen | Burp control seen only, behaviour not run: Burp row menu: Send to Repeater, Intruder and others. |
| LG-6 | not checked | seen | Burp control seen only, behaviour not run: Burp row menu: Export as CSV. |
| OR-1 | match | driven | Burp 2026.11.3 driven: Ctrl+O put the message in the Organizer inbox. |
| OR-2 | not checked | seen | Burp control seen only, behaviour not run: Burp row menu has Status and Add notes; Status and Notes columns. |
| OR-3 | not checked | seen | Burp control seen only, behaviour not run: Burp has Collections (New, Move to, Copy to). |
| OR-4 | not checked | seen | Burp control seen only, behaviour not run: Burp has Filter settings and Search. |
| OR-5 | not checked | seen | Burp control seen only, behaviour not run: Burp row menu: Send to Repeater, Delete item. |
| EX-1 | not checked | - | Burp side not run. |
| EX-2 | not checked | - | Burp side not run. |
| EX-3 | not checked | - | BApp Store install needs the PortSwigger store (outbound traffic, not done in this run). |
| EX-4 | not checked | - | Burp side not run. |
| EX-5 | gap | - | Fails on its own in WebProbe: a legacy Python extension loads, but its IHttpListener fails on every message with a NullPointerException and its change never reaches the server. Ruby not tried. Burp not run. |
| EX-6 | not checked | - | Burp side not run. |
| EX-7 | not checked | - | Burp side not run. |
| DI-1 | not checked | seen | Burp control seen only, behaviour not run: Burp Discover links to documentation (not opened: external site). WebProbe shows its guides as raw Markdown text. |
| DI-2 | not checked | driven | WebProbe has a getting-started checklist and the Burp Discover page has none, so there is no behaviour to run on both. Listed under what WebProbe has. |
| DI-3 | not checked | seen | Burp control seen only, behaviour not run: Burp Proxy settings: Import / export CA certificate. |
| DI-4 | not checked | seen | Burp control seen only, behaviour not run: Burp opens its browser from Proxy > Intercept (Open browser), not from Discover; WebProbe from the toolbar globe. |
| DI-5 | not checked | seen | Burp control seen only, behaviour not run: Burp Discover advertises the command palette; Hotkeys page lists shortcuts. |
| ST-1 | match | driven | Burp 2026.11.3 driven: searching "upstream" landed on Connections > Upstream proxy servers. |
| ST-2 | not checked | seen | Burp control seen only, behaviour not run: Burp: sections marked User setting or Project setting, All/User/Project filter, override for this project. |
| ST-3 | not checked | seen | Burp control seen only, behaviour not run: Burp has Load settings and Save settings per section and Manage global settings. WebProbe writes its own format, not Burp options JSON (see area 9). |
| ST-4 | not checked | seen | Burp control seen only, behaviour not run: Burp Hotkeys page lists actions and keys (not changed while the scan ran). |
| ST-5 | not checked | seen | Burp control seen only, behaviour not run: Burp Display: font size and Light/Dark theme (not changed). |
| ST-6 | not checked | seen | Burp control seen only, behaviour not run: Burp section menu: Restore defaults. |
| ST-7 | not checked | seen | Burp control seen only, behaviour not run: Burp Upstream proxy servers table per destination host (rule not added while the scan ran). |
