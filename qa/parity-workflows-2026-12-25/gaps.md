# Gap list, parity run 2026-12-25

WebProbe 68e59241. No issue was filed from this list.

## Functions that are partial or a gap

| Function | Verdict | Evidence and difference |
|---|---|---|
| F1.4 Self-signed, fixed-name and custom PKCS#12 certificate modes | gap | The modes are in Burp's options export. WebProbe's listeners make a per-host certificate only (source: listener settings, TLS server set-up); importing self-signed or specific-host mode gives a CA-signed per-host certificate with no message |
| F1.10 Listener TLS protocol and cipher choice | gap | Option in Burp's export. WebProbe says `custom_tls_protocols` is not applied, and accepts a TLS 1.2 client with only TLS 1.3 configured. Source: listeners have no protocol or cipher choice (the settings that exist are for upstream connections) |
| F1.16 Response modification: unhide fields, enable disabled, remove limits and validation | partial | capture burp-captures-2026-12-25/proxy-session (2026.11.3), same client bytes sent to WebProbe: unhide, validation the same; WebProbe also enables disabled select and button and lifts limits on textarea, Burp on inputs only |
| F1.17 Response modification: remove JavaScript and object tags, https to http, secure flag | partial | capture burp-captures-2026-12-25/proxy-session (2026.11.3), same client bytes: WebProbe removes what Burp overwrites with spaces, so the result differs (on purpose) |
| F1.22 Interim 100 and 103 responses | partial | capture burp-captures-2026-12-25/proxy-session (2026.11.3), same client bytes sent to WebProbe: WebProbe does not pass a 100 Continue to the client; its handling of 103 is better (the answer is not held up) |
| F3.16 Issue definition coverage | partial | issue definition lists of both (Burp 2026.11.3 export, this run): 183 names in common; in Burp only: 7 (excluding 5 retired), among them HTTP request header injection and PHP remote code execution. Lists only: not evidence that a check raises each |
| F4.1 Cookie jar updated by chosen tools | partial | Burp's export has an option to feed the cookie jar from extension traffic (`monitor_extender`). WebProbe's jar takes cookies from Proxy, Scanner, Repeater, Intruder, Sequencer and Target, not from extension traffic (source) |
| F4.4 Session rule: set a header or parameter | partial | Source: no match-and-replace session action, so importing one skips it (capture burp-captures-2026-12-24/macro-custom-params, 2026.11.3). Import reads `add_if_not_present` and notes where WebProbe differs: "set header" also adds a header that is off in Burp; "set parameter" never adds a parameter the request lacks (only "set cookie" adds) |
| F4.7 Session rule: tool and URL scope | partial | Burp's export has Extensions in a rule's tool scope. WebProbe's rule tools do not include Extensions, and an extension's own send skips session rules (source) |
| F5.9 Attack resource pool, pause and resume | partial | driven in both this run (Burp 2026.11.3) (Burp panel): Burp attacks share named resource pools with automatic throttling; WebProbe has a pool per attack |
| F5.13 Decoder: same input, same output (URL, HTML, base64, hex, octal, binary, gzip) | partial | driven in both this run (Burp 2026.11.3): URL and Base64 identical; HTML encode differs (Burp encodes every character). Hex, octal, binary, gzip not compared |
| F6.4 Site map filter | partial | Burp 2026.11.3 filter dialog seen: it has a content search term. WebProbe's filter settings have none (#954); a Bambda site map filter can match content instead (source; not run) |
| F8.10 Python extensions | gap | Fails on its own: a legacy Python extension's IHttpListener fails on every message with a NullPointerException. Burp not run; Ruby not tried |
| F8.14 Native replacements for popular BApps | partial | Fails on its own: with a chunked JSON body the server-side prototype pollution replacement finds nothing and says nothing. Burp and the BApp not run |
| F9.1 Open a Burp project file | partial | The project of the stopped Burp 2026.11.3 scan, read on a copy by WebProbe: 301 issues, no exchanges, Burp's detail text not imported |
| F9.4 Import Burp project options | partial | project options exported by Burp with 330 changed keys, imported one by one: 108 show in WebProbe's export, 175 named as unsupported, 47 neither |
| F9.5 Import Burp user options | partial | user options changed in Burp's export (77 keys), imported one by one: 36 named in the log; several of the rest are dropped without a message |
| F9.6 Export project options | partial | WebProbe's Burp-format project export holds 160 of the 330 keys changed in Burp's export |
| F9.8 Every changed option is taken or reported (none silently dropped) | gap | settings from Burp's own export are dropped with no message (user_options.misc among them) |

## Workflows that are partial or a gap

| Workflow | Verdict | Burp side | Evidence and difference |
|---|---|---|---|
| TG-2 | partial | seen | Burp site map filter has a search term (regex, case, negative); WebProbe has no content search term in this filter (#954, closed as keep); a Bambda site map filter can match content instead (source; not run). |
| IN-6 | partial | seen | Burp driven (panel): attack runs in a shared, named resource pool (existing or new, with automatic throttling on 429/503). WebProbe has a per-attack pool only. Burp retries 3 times on network failure by default; WebProbe has automatic retries off. |
| DE-1 | partial | driven | Burp 2026.11.3 driven: URL and Base64 output identical to WebProbe on "<a b>&x=1"; Burp HTML-encodes every character, WebProbe only the markup characters. Decoding back was not run in Burp; hex was not compared. |
| DE-5 | partial | driven | WebProbe defect: send-to Decoder while the pane is in Hex shows the old bytes until the view is switched to Text. Burp side only partly run: hex view seen, the edit did not take and send-to was not run. |
| EX-5 | gap | - | Fails on its own in WebProbe: a legacy Python extension loads, but its IHttpListener fails on every message with a NullPointerException and its change never reaches the server. Ruby not tried. Burp not run. |

## Defects in WebProbe (fails on its own)

- Decoder: a value sent to Decoder while the pane is in Hex view shows the old bytes until the view is switched to Text (DE-5).
- A legacy Python extension's `IHttpListener` fails on every message with a `NullPointerException` (`Legacy.java`, the message annotation notes are null) (EX-5, F8.10).
- The server-side prototype pollution replacement finds nothing, and says nothing, when the JSON body is chunked (F8.14).
- Importing Burp settings: self-signed and specific-host certificate modes, and a number of `user_options.misc` settings, are dropped with no message (F1.4, F9.8).

## Differences with no open issue found by search

A 100 Continue is not passed to the client; no "Do intercept, response to this request" in the held-message menu (Burp not run); no shared, named Intruder resource pool; Decoder HTML-encodes markup characters only; listeners have no TLS protocol or cipher choice; no "match and replace" session action, and "add if not present" behaves differently; Burp's `redirect_to_host` and SOCKS `host_bypass_list` are not imported although WebProbe has its own redirect and direct rules; seven Burp issue definitions have no WebProbe definition; the three defects above.

## Seen once, not confirmed (may be the test harness)

An invisible TLS client timed out; platform Digest and NTLM authentication sent nothing; a client certificate gave 502; upstream proxy Basic authentication gave 407; a Java legacy listener added nothing headless. These are not scored.

## Burp 2026.12 features missing or partial (from `docs/parity/BURP-2026.12.md`)

A snapshot of that file at commit 68e59241, the build scored here. It is not current: after that commit, on 2026-12-25, the issues #2092, #2093, #2094, #2095, #2096, #2097, #2098, #2099, #2101, #2103 and #2104 had been closed (not checked in a build). #2100, #2102, #2105 and #1710 were still open.

| Feature | Since | WebProbe | Issue |
|---|---|---|---|
| Choose an agent's tools, look at its calls, pause it | 2026.12.1 | Missing | #2105 |
| Apply authentication: Basic, bearer, API key, OAuth2 (client credentials, password), WS-Security, JWT, ASAP | 2026.12 | Partly: by hand with "set header"; OAuth2 with refresh in the API client only | #2098 |
| Session handling actions in the configuration library | 2026.12 | Missing | #2098 |
| Locator tab with Watch | 2026.12 | Partly: Search window; Find comments, scripts and references | #2092 |
| Response diff in Repeater | 2026.12 | Partly: a menu item opens Comparer with the previous response | #2093 |
| Comparer: inline view, search in the list, Semantic tab, masked responses | 2026.12 | Partly: side by side by words, bytes and characters | #2094 |
| Decoder: recipes, library, keys, encrypt and sign; Smart decode of up to eight layers | 2026.12 | Partly: a stack of stages; Smart decode undoes one layer | #2095 |
| Vertical tool tabs, tabs with icons | 2026.12 | Missing | #2096 |
| Quick search | 2026.12 | Missing: Ctrl+K opens the command palette, which finds commands | #2097 |
| Crawled pages in the site map, with DOM and screenshot | 2026.12 | Partly: the crawler's requests; the page itself is not kept | #2099 |
| Extensions > Installed: drag and drop, `.bapp` from disk, BApp details | 2026.12 | Partly: Add dialog for a file; bundles from the store only | #2100 |
| Reflections in Repeater | 2026.12.1 | Missing | #2101 |
| Clipboard history paste | 2026.12.1 | Missing | #2102 |
| DOM Invader 3 | 2026.12.1 | Missing; waits for the owner | #1710 |
| Follow the system's light or dark mode; message editor theme | 2026.12.4 | Missing | #2103 |
| Filter by method in Proxy history, Site map, Logger, Organizer | 2026.12.4 | Partly: a text field for one method in Proxy history | #2104 |

## Scanner: the 224 labelled rows WebProbe's default run did not report

These are not Burp finds: the stopped Burp scan reported no row that WebProbe lacks. By cause:

| Group | Rows | Note |
|---|---:|---|
| Detected under another name | 12, and at least 2 | 12 "(reflected DOM-based)" rows reported as "(DOM-based)"; `/hh/fwd` and `/deser/php/cart` in a random sample |
| Folded into a common path | up to 5 | `/an/frameable`, `/an/frameable/any-ancestor`, `/an/no-charset`, `/px/autocomplete`, `/px/cleartext` |
| Needs an option that is off | 13 | stored DOM types |
| Needs a request the seeds cannot send | 52 POST rows, and some GET rows | rows needing a request header, a body or TLS are not all identified; 5 rows need HTTPS, 2 a Collaborator |
| True misses confirmed in a sample | 4 | `/ij/dialect/mysql/orders`, `/ij/vehicles`, `/ij/xss/decode/overlong`, `/an/disclosure/dir` |

The groups come from different checks and overlap; they do not sum to 224. The rule-based split of all 224 (`baseline-2026-12-25/misses.md`): 95 GET rows with a check that did not fire (this includes the 12 alias rows and rows needing headers; not investigated one by one), 56 with BurpSy's own issue names, 52 not GET, 13 stored DOM, 5 HTTPS only, 2 Collaborator, 1 excluded by decision.

## WebProbe has, Burp does not (not scored)

SARIF and JUnit reports, `--fail-on` exit codes, an MCP server over its whole tool catalog, its own `.wpdb` project beside Burp's files, a getting-started checklist in Discover, more issue definitions.
