# Functions, parity run 2026-12-25 (Part C)

Written before WebProbe was run for these rows (the branch was squashed before it was published). The function list comes from
Burp Suite Professional 2026.11.3 (its options export, menus, Montoya API and the captures in
`qa/burp-captures-2026-12-*`). Pass, unless a row says otherwise: the same input to both gives the
same observable result (wire bytes, output, or file content).
Verdicts: match, partial, gap, better, code only (source read, not run), not checked.
Area 12 states what exists and is not scored without a test.

## 1 Proxy engine

- F1.1 Several listeners at once
- F1.2 Bind to loopback, all interfaces or one address
- F1.3 Per-host certificates signed by the CA
- F1.4 Self-signed, fixed-name and custom PKCS#12 certificate modes
- F1.5 Export and import the CA key pair
- F1.6 Invisible proxying of a plain request
- F1.7 Invisible proxying of TLS (SNI)
- F1.8 Listener redirect to another host and port
- F1.9 HTTP/2 to the client (ALPN)
- F1.10 Listener TLS protocol and cipher choice
- F1.11 Request interception rules
- F1.12 Response interception rules
- F1.13 Match and replace: request header and body
- F1.14 Match and replace: response header and body
- F1.15 Match and replace: first line, parameter names and values
- F1.16 Response modification: unhide fields, enable disabled, remove limits and validation
- F1.17 Response modification: remove JavaScript and object tags, https to http, secure flag
- F1.18 TLS pass through by host and port
- F1.19 WebSocket relay and history
- F1.20 WebSocket match and replace
- F1.21 Streaming responses pass as they arrive
- F1.22 Interim 100 and 103 responses
- F1.23 Error answer to the client when the server cannot be reached
- F1.24 Proxy request headers stripped; unsupported encodings removed

## 2 Requests and connections

- F2.1 HTTP/1.1 send with exact bytes
- F2.2 HTTP/1.0 to server and to client options
- F2.3 HTTP/2 to server
- F2.4 HTTP/2 specific requests (pseudo-headers, header injection)
- F2.5 Connection reuse (keep-alive)
- F2.6 Redirect following modes
- F2.7 Upstream HTTP proxy by destination host
- F2.8 Upstream proxy authentication (Basic)
- F2.9 Upstream proxy authentication (NTLM or digest)
- F2.10 SOCKS5 proxy
- F2.11 SOCKS with remote DNS and bypass list
- F2.12 Platform authentication Basic
- F2.13 Platform authentication NTLMv1 and v2
- F2.14 Platform authentication Digest
- F2.15 Client certificate from PKCS#12
- F2.16 Client certificate from PKCS#11
- F2.17 Hostname resolution overrides
- F2.18 DNS lookup policy
- F2.19 Connect and response timeouts
- F2.20 Out-of-scope requests dropped
- F2.21 Server TLS negotiation settings (protocols, ciphers, legacy)

## 3 Crawler and audit

- F3.1 Seed crawl with link following
- F3.2 Form submission in crawl
- F3.3 Login with recorded or given credentials
- F3.4 Crawl limits (depth, count, time)
- F3.5 Audit issue selection by type
- F3.6 Audit speed and accuracy settings
- F3.7 Insertion points: URL, body, cookie
- F3.8 Insertion points: JSON, XML, multipart
- F3.9 Insertion points: path and header
- F3.10 Insertion points: nested and encoded values
- F3.11 Ignore insertion point lists
- F3.12 Stop conditions for errors
- F3.13 Passive checks
- F3.14 Active checks
- F3.15 DOM analysis
- F3.16 Issue definition coverage
- F3.17 BChecks
- F3.18 Bambdas as scan checks
- F3.19 Live audit from proxy
- F3.20 Live passive crawl
- F3.21 Resource pools and auto throttle
- F3.22 Scan configuration library: save, load, import a Burp configuration
- F3.23 HTML report
- F3.24 XML report
- F3.25 Scheduled tasks
- F3.26 Audit a single request or insertion point chosen by hand
- F3.27 API scan from an OpenAPI definition

## 4 Sessions

- F4.1 Cookie jar updated by chosen tools
- F4.2 Cookie jar editor
- F4.3 Session rule: use cookies from the jar
- F4.4 Session rule: set a header or parameter
- F4.5 Session rule: check session and run macro
- F4.6 Session rule: prompt or browser re-login
- F4.7 Session rule: tool and URL scope
- F4.8 Macro: record from history, order, test
- F4.9 Macro: derive parameter from a response
- F4.10 Macro: custom parameter locations
- F4.11 Session handling tracer

## 5 Intruder, Sequencer, Decoder, Comparer

- F5.1 Intruder attack types (four)
- F5.2 Payload types: lists and files
- F5.3 Payload types: numbers, dates, brute forcer, null
- F5.4 Payload types: character substitution, case, illegal unicode, character blocks, frobber, bit flipper
- F5.5 Payload types: recursive grep, username generator, ECB shuffler, extension generated, copy other
- F5.6 Payload processing rules
- F5.7 Payload encoding of characters
- F5.8 Grep match, extract and payload grep
- F5.9 Attack resource pool, pause and resume
- F5.10 Save attack and results
- F5.11 Sequencer live capture
- F5.12 Sequencer analysis: same tokens, same verdict
- F5.13 Decoder: same input, same output (URL, HTML, base64, hex, octal, binary, gzip)
- F5.14 Decoder hashes: same digest
- F5.15 Decoder smart decode
- F5.16 Comparer: same difference counts by words
- F5.17 Comparer: same difference counts by bytes

## 6 Target

- F6.1 Simple scope rules
- F6.2 Advanced scope rules
- F6.3 Site map tree and contents
- F6.4 Site map filter
- F6.5 Issue list and advisory data
- F6.6 Set issue severity, confidence, delete
- F6.7 Compare site maps
- F6.8 Content discovery
- F6.9 Find comments and scripts
- F6.10 Find references
- F6.11 Analyze target
- F6.12 Generate CSRF PoC
- F6.13 Search across the project
- F6.14 Save and import site map items

## 7 Collaborator (private server)

- F7.1 Configure private server with custom location
- F7.2 Health check
- F7.3 Generate payloads
- F7.4 HTTP interaction
- F7.5 HTTPS interaction
- F7.6 DNS interaction
- F7.7 SMTP interaction
- F7.8 Scanner uses the private server
- F7.9 Polling over unencrypted HTTP option
- F7.10 Run your own server

## 8 Extensions

- F8.1 Montoya: proxy handlers
- F8.2 Montoya: HTTP handlers
- F8.3 Montoya: scanner checks and issues
- F8.4 Montoya: UI (tabs, menus, editors, settings)
- F8.5 Montoya: utilities, persistence, logging
- F8.6 Montoya: Intruder, Comparer, Decoder, Organizer hooks
- F8.7 Montoya: Collaborator, scope, site map
- F8.8 Montoya: WebSockets
- F8.9 Legacy extender API (jar)
- F8.10 Python extensions
- F8.11 Ruby extensions
- F8.12 BApp Store install
- F8.13 Unload, reload and order
- F8.14 Native replacements for popular BApps

## 9 Project files and settings

- F9.1 Open a Burp project file
- F9.2 Write a Burp project file
- F9.3 Own project format save and reopen
- F9.4 Import Burp project options
- F9.5 Import Burp user options
- F9.6 Export project options
- F9.7 Export user options
- F9.8 Every changed option is taken or reported (none silently dropped)
- F9.9 Configuration library
- F9.10 Automatic backup

## 10 Automation

- F10.1 REST API: start scan and poll (Burp-compatible v0.1)
- F10.2 REST API: issue definitions
- F10.3 REST API: key authentication
- F10.4 Command line: config files and project file
- F10.5 Command line: unpause flags and data folder
- F10.6 Headless operation without a display
- F10.7 Machine-readable results and exit code
- F10.8 MCP server for agents

## 11 Speed and size

- F11.1 Start-up time
- F11.2 Memory idle
- F11.3 Memory after 10,000 proxied requests
- F11.4 Proxy throughput
- F11.5 Proxy latency
- F11.6 Project file size
- F11.7 Time to open the project

## 12 Platforms and accessibility

- F12.1 Linux
- F12.2 Windows
- F12.3 macOS
- F12.4 Installers or packages
- F12.5 Keyboard only operation
- F12.6 Screen reader access
- F12.7 High contrast or theme choice
- F12.8 UI scaling
