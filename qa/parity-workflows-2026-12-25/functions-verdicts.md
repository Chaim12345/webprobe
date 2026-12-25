# Functions, verdicts (Part C)

WebProbe 68e59241 against Burp Suite Professional 2026.11.3 unless a row names another build. The list is in `functions.md`.
Verdicts: match, partial, gap, better, code only, not checked. match or better needs the behaviour run on both with the same input. partial or gap may also be given when WebProbe lacks the function and Burp has it (control seen, or the option in its export), or when it fails on its own.
"code only" counts as not checked. Area 3 does not include scanner detection, which is reported on its own; nearly all of area 3 is not checked.

## 1 Proxy engine

| Function | Verdict | Evidence and difference |
|---|---|---|
| F1.1 Several listeners at once | not checked |  |
| F1.2 Bind to loopback, all interfaces or one address | not checked |  |
| F1.3 Per-host certificates signed by the CA | not checked |  |
| F1.4 Self-signed, fixed-name and custom PKCS#12 certificate modes | gap | The modes are in Burp's options export. WebProbe's listeners make a per-host certificate only (source: listener settings, TLS server set-up); importing self-signed or specific-host mode gives a CA-signed per-host certificate with no message |
| F1.5 Export and import the CA key pair | not checked |  |
| F1.6 Invisible proxying of a plain request | not checked |  |
| F1.7 Invisible proxying of TLS (SNI) | not checked |  |
| F1.8 Listener redirect to another host and port | not checked | WebProbe has a listener redirect (listener settings and engine tests; source). Not compared with Burp. Importing Burp's `redirect_to_host` is not supported |
| F1.9 HTTP/2 to the client (ALPN) | not checked |  |
| F1.10 Listener TLS protocol and cipher choice | gap | Option in Burp's export. WebProbe says `custom_tls_protocols` is not applied, and accepts a TLS 1.2 client with only TLS 1.3 configured. Source: listeners have no protocol or cipher choice (the settings that exist are for upstream connections) |
| F1.11 Request interception rules | not checked |  |
| F1.12 Response interception rules | not checked |  |
| F1.13 Match and replace: request header and body | not checked |  |
| F1.14 Match and replace: response header and body | not checked |  |
| F1.15 Match and replace: first line, parameter names and values | not checked |  |
| F1.16 Response modification: unhide fields, enable disabled, remove limits and validation | partial | capture burp-captures-2026-12-25/proxy-session (2026.11.3), same client bytes sent to WebProbe: unhide, validation the same; WebProbe also enables disabled select and button and lifts limits on textarea, Burp on inputs only |
| F1.17 Response modification: remove JavaScript and object tags, https to http, secure flag | partial | capture burp-captures-2026-12-25/proxy-session (2026.11.3), same client bytes: WebProbe removes what Burp overwrites with spaces, so the result differs (on purpose) |
| F1.18 TLS pass through by host and port | not checked |  |
| F1.19 WebSocket relay and history | match | capture burp-captures-2026-12-25/proxy-session (2026.11.3), same client bytes sent to WebProbe: echo relayed |
| F1.20 WebSocket match and replace | not checked |  |
| F1.21 Streaming responses pass as they arrive | not checked |  |
| F1.22 Interim 100 and 103 responses | partial | capture burp-captures-2026-12-25/proxy-session (2026.11.3), same client bytes sent to WebProbe: WebProbe does not pass a 100 Continue to the client; its handling of 103 is better (the answer is not held up) |
| F1.23 Error answer to the client when the server cannot be reached | better | capture burp-captures-2026-12-25/proxy-session (2026.11.3), same client bytes sent to WebProbe: Burp answers 200 with an HTML page, WebProbe 502 with plain text so that a script sees an error (on purpose) |
| F1.24 Proxy request headers stripped; unsupported encodings removed | not checked |  |

## 2 Requests and connections

| Function | Verdict | Evidence and difference |
|---|---|---|
| F2.1 HTTP/1.1 send with exact bytes | not checked |  |
| F2.2 HTTP/1.0 to server and to client options | match | capture burp-captures-2026-12-25/proxy-session (2026.11.3), same client bytes sent to WebProbe: HTTP/1.0 to server and to client, same result |
| F2.3 HTTP/2 to server | not checked |  |
| F2.4 HTTP/2 specific requests (pseudo-headers, header injection) | not checked |  |
| F2.5 Connection reuse (keep-alive) | not checked |  |
| F2.6 Redirect following modes | not checked |  |
| F2.7 Upstream HTTP proxy by destination host | not checked |  |
| F2.8 Upstream proxy authentication (Basic) | not checked |  |
| F2.9 Upstream proxy authentication (NTLM or digest) | not checked |  |
| F2.10 SOCKS5 proxy | not checked |  |
| F2.11 SOCKS with remote DNS and bypass list | not checked | Remote DNS seen working. A bypass exists in WebProbe's own form, an upstream proxy rule that sends a destination directly (source). Not compared with Burp. Importing Burp's SOCKS `host_bypass_list` is not supported |
| F2.12 Platform authentication Basic | not checked |  |
| F2.13 Platform authentication NTLMv1 and v2 | not checked |  |
| F2.14 Platform authentication Digest | not checked |  |
| F2.15 Client certificate from PKCS#12 | not checked |  |
| F2.16 Client certificate from PKCS#11 | not checked |  |
| F2.17 Hostname resolution overrides | not checked |  |
| F2.18 DNS lookup policy | not checked |  |
| F2.19 Connect and response timeouts | not checked |  |
| F2.20 Out-of-scope requests dropped | not checked |  |
| F2.21 Server TLS negotiation settings (protocols, ciphers, legacy) | not checked |  |

## 3 Crawler and audit

| Function | Verdict | Evidence and difference |
|---|---|---|
| F3.1 Seed crawl with link following | not checked | waits for the scan pair of this run |
| F3.2 Form submission in crawl | not checked |  |
| F3.3 Login with recorded or given credentials | not checked |  |
| F3.4 Crawl limits (depth, count, time) | not checked |  |
| F3.5 Audit issue selection by type | not checked |  |
| F3.6 Audit speed and accuracy settings | not checked |  |
| F3.7 Insertion points: URL, body, cookie | not checked |  |
| F3.8 Insertion points: JSON, XML, multipart | not checked |  |
| F3.9 Insertion points: path and header | not checked |  |
| F3.10 Insertion points: nested and encoded values | not checked |  |
| F3.11 Ignore insertion point lists | not checked |  |
| F3.12 Stop conditions for errors | not checked |  |
| F3.13 Passive checks | not checked | waits for the scan pair of this run |
| F3.14 Active checks | not checked | waits for the scan pair of this run |
| F3.15 DOM analysis | not checked | waits for the scan pair of this run |
| F3.16 Issue definition coverage | partial | issue definition lists of both (Burp 2026.11.3 export, this run): 183 names in common; in Burp only: 7 (excluding 5 retired), among them HTTP request header injection and PHP remote code execution. Lists only: not evidence that a check raises each |
| F3.17 BChecks | not checked |  |
| F3.18 Bambdas as scan checks | not checked |  |
| F3.19 Live audit from proxy | not checked |  |
| F3.20 Live passive crawl | not checked |  |
| F3.21 Resource pools and auto throttle | not checked |  |
| F3.22 Scan configuration library: save, load, import a Burp configuration | not checked |  |
| F3.23 HTML report | not checked |  |
| F3.24 XML report | not checked |  |
| F3.25 Scheduled tasks | not checked |  |
| F3.26 Audit a single request or insertion point chosen by hand | not checked |  |
| F3.27 API scan from an OpenAPI definition | not checked |  |

## 4 Sessions

| Function | Verdict | Evidence and difference |
|---|---|---|
| F4.1 Cookie jar updated by chosen tools | partial | Burp's export has an option to feed the cookie jar from extension traffic (`monitor_extender`). WebProbe's jar takes cookies from Proxy, Scanner, Repeater, Intruder, Sequencer and Target, not from extension traffic (source) |
| F4.2 Cookie jar editor | not checked |  |
| F4.3 Session rule: use cookies from the jar | not checked |  |
| F4.4 Session rule: set a header or parameter | partial | Source: no match-and-replace session action, so importing one skips it (capture burp-captures-2026-12-24/macro-custom-params, 2026.11.3). Import reads `add_if_not_present` and notes where WebProbe differs: "set header" also adds a header that is off in Burp; "set parameter" never adds a parameter the request lacks (only "set cookie" adds) |
| F4.5 Session rule: check session and run macro | not checked |  |
| F4.6 Session rule: prompt or browser re-login | not checked |  |
| F4.7 Session rule: tool and URL scope | partial | Burp's export has Extensions in a rule's tool scope. WebProbe's rule tools do not include Extensions, and an extension's own send skips session rules (source) |
| F4.8 Macro: record from history, order, test | not checked |  |
| F4.9 Macro: derive parameter from a response | match | capture burp-captures-2026-12-24/macro-custom-params (2026.11.3): same macro, same derived parameters in the bytes sent |
| F4.10 Macro: custom parameter locations | match | capture burp-captures-2026-12-24/macro-custom-params (2026.11.3): same bytes sent |
| F4.11 Session handling tracer | not checked |  |

## 5 Intruder, Sequencer, Decoder, Comparer

| Function | Verdict | Evidence and difference |
|---|---|---|
| F5.1 Intruder attack types (four) | not checked | sniper and cluster bomb match (tab workflows IN-1, IN-2); battering ram and pitchfork not run |
| F5.2 Payload types: lists and files | not checked | a simple list matches (IN-1); loading from a file not run in Burp |
| F5.3 Payload types: numbers, dates, brute forcer, null | not checked | numbers match (IN-3); dates, brute forcer and null not run |
| F5.4 Payload types: character substitution, case, illegal unicode, character blocks, frobber, bit flipper | not checked |  |
| F5.5 Payload types: recursive grep, username generator, ECB shuffler, extension generated, copy other | not checked |  |
| F5.6 Payload processing rules | not checked |  |
| F5.7 Payload encoding of characters | match | capture burp-captures-2026-12-09/intruder-url-encoding.txt (2026.7.3): same default URL encoding |
| F5.8 Grep match, extract and payload grep | not checked |  |
| F5.9 Attack resource pool, pause and resume | partial | driven in both this run (Burp 2026.11.3) (Burp panel): Burp attacks share named resource pools with automatic throttling; WebProbe has a pool per attack |
| F5.10 Save attack and results | not checked |  |
| F5.11 Sequencer live capture | not checked |  |
| F5.12 Sequencer analysis: same tokens, same verdict | match | driven in both this run (Burp 2026.11.3): same 2000-token file, same overall verdict and 114 bits at 1%; base64 decode gives 90 bits in both |
| F5.13 Decoder: same input, same output (URL, HTML, base64, hex, octal, binary, gzip) | partial | driven in both this run (Burp 2026.11.3): URL and Base64 identical; HTML encode differs (Burp encodes every character). Hex, octal, binary, gzip not compared |
| F5.14 Decoder hashes: same digest | not checked |  |
| F5.15 Decoder smart decode | better | driven in both this run (Burp 2026.11.3): WebProbe removes one more layer per click (on purpose, #925, #928) |
| F5.16 Comparer: same difference counts by words | match | driven in both this run (Burp 2026.11.3): same two files, 2 differences by words |
| F5.17 Comparer: same difference counts by bytes | match | driven in both this run (Burp 2026.11.3): same two files, 2 differences by bytes |

## 6 Target

| Function | Verdict | Evidence and difference |
|---|---|---|
| F6.1 Simple scope rules | not checked |  |
| F6.2 Advanced scope rules | not checked |  |
| F6.3 Site map tree and contents | not checked | The Burp site map was looked at while the discarded scan filled it, so it is not used. |
| F6.4 Site map filter | partial | Burp 2026.11.3 filter dialog seen: it has a content search term. WebProbe's filter settings have none (#954); a Bambda site map filter can match content instead (source; not run) |
| F6.5 Issue list and advisory data | not checked |  |
| F6.6 Set issue severity, confidence, delete | not checked |  |
| F6.7 Compare site maps | not checked |  |
| F6.8 Content discovery | not checked |  |
| F6.9 Find comments and scripts | not checked |  |
| F6.10 Find references | not checked |  |
| F6.11 Analyze target | not checked |  |
| F6.12 Generate CSRF PoC | not checked |  |
| F6.13 Search across the project | not checked |  |
| F6.14 Save and import site map items | not checked |  |

## 7 Collaborator (private server)

| Function | Verdict | Evidence and difference |
|---|---|---|
| F7.1 Configure private server with custom location | not checked |  |
| F7.2 Health check | not checked |  |
| F7.3 Generate payloads | not checked |  |
| F7.4 HTTP interaction | not checked |  |
| F7.5 HTTPS interaction | not checked |  |
| F7.6 DNS interaction | not checked |  |
| F7.7 SMTP interaction | not checked |  |
| F7.8 Scanner uses the private server | not checked |  |
| F7.9 Polling over unencrypted HTTP option | not checked |  |
| F7.10 Run your own server | not checked |  |

## 8 Extensions

| Function | Verdict | Evidence and difference |
|---|---|---|
| F8.1 Montoya: proxy handlers | not checked |  |
| F8.2 Montoya: HTTP handlers | not checked |  |
| F8.3 Montoya: scanner checks and issues | not checked |  |
| F8.4 Montoya: UI (tabs, menus, editors, settings) | not checked |  |
| F8.5 Montoya: utilities, persistence, logging | not checked |  |
| F8.6 Montoya: Intruder, Comparer, Decoder, Organizer hooks | not checked |  |
| F8.7 Montoya: Collaborator, scope, site map | not checked |  |
| F8.8 Montoya: WebSockets | not checked |  |
| F8.9 Legacy extender API (jar) | not checked |  |
| F8.10 Python extensions | gap | Fails on its own: a legacy Python extension's IHttpListener fails on every message with a NullPointerException. Burp not run; Ruby not tried |
| F8.11 Ruby extensions | not checked |  |
| F8.12 BApp Store install | not checked |  |
| F8.13 Unload, reload and order | not checked |  |
| F8.14 Native replacements for popular BApps | partial | Fails on its own: with a chunked JSON body the server-side prototype pollution replacement finds nothing and says nothing. Burp and the BApp not run |

## 9 Project files and settings

| Function | Verdict | Evidence and difference |
|---|---|---|
| F9.1 Open a Burp project file | partial | The project of the stopped Burp 2026.11.3 scan, read on a copy by WebProbe: 301 issues, no exchanges, Burp's detail text not imported |
| F9.2 Write a Burp project file | not checked |  |
| F9.3 Own project format save and reopen | not checked |  |
| F9.4 Import Burp project options | partial | project options exported by Burp with 330 changed keys, imported one by one: 108 show in WebProbe's export, 175 named as unsupported, 47 neither |
| F9.5 Import Burp user options | partial | user options changed in Burp's export (77 keys), imported one by one: 36 named in the log; several of the rest are dropped without a message |
| F9.6 Export project options | partial | WebProbe's Burp-format project export holds 160 of the 330 keys changed in Burp's export |
| F9.7 Export user options | code only | WebProbe's user options export is built from the REST API setting only |
| F9.8 Every changed option is taken or reported (none silently dropped) | gap | settings from Burp's own export are dropped with no message (user_options.misc among them) |
| F9.9 Configuration library | not checked |  |
| F9.10 Automatic backup | not checked |  |

## 10 Automation

| Function | Verdict | Evidence and difference |
|---|---|---|
| F10.1 REST API: start scan and poll (Burp-compatible v0.1) | not checked | both answer POST /v0.1/scan with a task and GET with task_id, scan_status and issue_events; the full field set not yet compared |
| F10.2 REST API: issue definitions | not checked |  |
| F10.3 REST API: key authentication | not checked |  |
| F10.4 Command line: config files and project file | not checked |  |
| F10.5 Command line: unpause flags and data folder | not checked |  |
| F10.6 Headless operation without a display | not checked |  |
| F10.7 Machine-readable results and exit code | not checked |  |
| F10.8 MCP server for agents | not checked |  |

## 11 Speed and size

| Function | Verdict | Evidence and difference |
|---|---|---|
| F11.1 Start-up time | not checked |  |
| F11.2 Memory idle | not checked |  |
| F11.3 Memory after 10,000 proxied requests | not checked |  |
| F11.4 Proxy throughput | not checked |  |
| F11.5 Proxy latency | not checked |  |
| F11.6 Project file size | not checked |  |
| F11.7 Time to open the project | not checked |  |

## 12 Platforms and accessibility

| Function | Verdict | Evidence and difference |
|---|---|---|
| F12.1 Linux | not checked |  |
| F12.2 Windows | not checked |  |
| F12.3 macOS | not checked |  |
| F12.4 Installers or packages | not checked |  |
| F12.5 Keyboard only operation | not checked |  |
| F12.6 Screen reader access | not checked |  |
| F12.7 High contrast or theme choice | not checked |  |
| F12.8 UI scaling | not checked |  |
