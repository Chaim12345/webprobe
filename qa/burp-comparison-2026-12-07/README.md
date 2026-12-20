# Burp-side comparison — 2026-12-07 (issue #613)

Burp Suite Professional v2026.7.3 driven end to end on this host, compared with
the WebProbe drive in `qa/drive-2026-12-07/` (#605, #681–#685) and the tab
scorecard in `qa/parity-scores-2026-12-07.md`. Scanner, Discover and scan
reporting are out of scope: this is the functional proxy and tools comparison.

## Setup

- Burp Suite Professional v2026.7.3, team licence, temporary project, Xvfb
  `:95`, 1600x900 window.
- Burp MCP extension `burp-ai-agent` on `127.0.0.1:8765`, streamable HTTP at
  `/mcp` with a bearer token from Settings → MCP (78 tools). Requests, tool
  calls and proxy/listener options were driven through MCP; UI-only actions
  (payload panel, Comparer buttons, Sequencer dialogs) were driven through an
  OCR label map that clicks by visible text instead of fixed coordinates.
- Origin: raw-request echo server on `127.0.0.1:18765` recording every request
  byte-for-byte (`upstream/`), plus a token server on `127.0.0.1:18766` issuing
  32-hex random tokens for Sequencer.
- WebProbe evidence: `qa/drive-2026-12-07/` (merged in #674) and
  `qa/parity-scores-2026-12-07.md` (R-19 scores).

Every substitution below is verified in the origin captures, not only in the UI.

## Results

| Surface | Burp (this run) | WebProbe (existing evidence) | Verdict |
|---|---|---|---|
| Proxy history | `POST /via-burp-proxy` proxied and listed with method/URL/status/params; upstream capture stored in origin form (`upstream/01`). | HTTP history driven (select, sort, filter); Burp-shaped columns. | Match on workflow |
| Intercept hold/forward | Intercept on → `POST /held` held in the queue; Forward released it and the origin received `x=5&y=6` (`upstream/06`); curl completed. | HTTP and WebSocket intercept hold/forward driven both directions (R-19). | Match |
| Repeater | MCP `repeater_tab` + `editor_send_request`: pasted request sent byte-identically, origin capture `upstream/05`, 200 OK. | Send cycle, response inspector and tab groups driven. | Match |
| Intruder | Sniper with one § position, payloads 7 and 8: three origin captures — an unmodified baseline plus the two payloads (`upstream/02`–`04`), all 200. | All four attack types and seven payload types executed with origin captures. | Match on substitution; Burp adds a baseline request |
| Decoder | UI Base64 decode of `aGVsbG8gd29ybGQ=` → `hello world`; MCP encode/decode and SHA-256 (`b94d27b9…`) match known answers. | Same Base64 value and SHA-256 digest; ~100 hash algorithms listed. | Match, byte-identical values |
| Comparer | Two responses sent via MCP; Words diff rendered with Modified/Deleted/Added highlighting. | Shared item list; Words, Bytes and Character windows; HTML export. | Match |
| Organizer | `organizer_add` → site-map entry; `organizer_list` returns the added URLs. | Collections, move, copy, share/export, highlight (#679). | Match on core; different model (Burp keeps Organizer separate from the Target site map) |
| Logger | Rows for Proxy, Intruder, Repeater and Extensions traffic with status, length and parameter count. | Scored **match** in R-19 (tool attribution, filters, send-tos). | Match |
| Sequencer | Live capture against the token server: 1415 requests, 0 errors, regex token location `"token": "([a-f0-9]+)"`; analysis reports “excellent” randomness and 103 bits effective entropy at 1% (character-level analysis skipped for sample size). | Manual load (20 tokens) and live capture (11,530 tokens) with pooled entropy and chi-square. | Match on capture/entropy; Burp’s statistical suite is deeper |
| Collaborator | Payload generation and polling tools exist; remote registration blocked by sandbox egress. | Loopback HTTP/DNS listeners and interactions verified; remote interactsh blocked (#610). | Equal: remote unverified on both |

## Byte-level notes

- **Proxy request line.** Both tools forward origin-form requests upstream. The
  difference is hop-by-hop headers: Burp adds `Connection: keep-alive`
  (`upstream/01`), while WebProbe sets `Connection: close` and passes the
  client’s `Proxy-Connection: Keep-Alive` through
  (`qa/drive-2026-12-07/25b-match-replace-upstream-capture.bin`). Method,
  target, content headers and body are identical; servers see no functional
  difference, but the captures are not byte-identical.
- **Intruder baseline.** Burp sends one extra unmodified request per attack
  (blank payload row in the results table) before the payload requests; the
  WebProbe runs sent only payload requests (`06c-upstream-sniper-*.bin`).
- **Repeater.** Burp’s send is byte-identical to the editor content —
  `upstream/05` has no headers that were not in the pasted request.

## Verdict

For functional proxy and tools work, WebProbe covers the workflows exercised
here end to end: proxy history, intercept hold/forward, Repeater, Intruder with
payload substitution verified at the origin, Decoder with known-answer values,
Comparer diffs, Organizer, Logger and Sequencer capture plus entropy analysis.

The remaining differences found in this comparison are:

1. Hop-by-hop proxy headers are normalised differently (`Connection` and
   `Proxy-Connection`), so upstream captures differ while behaviour does not.
2. Burp Intruder emits an unmodified baseline request that WebProbe does not.
3. Burp Sequencer has a deeper statistical suite (bit-level analysis, more
   tests) than WebProbe’s entropy/chi-square view.
4. UI layout and option placement, already scored per tab in
   `qa/parity-scores-2026-12-07.md`.

None of these blocks day-to-day hands-on proxy work. Keep Burp for
Sequencer-grade statistical analysis and Collaborator remote testing until those
gaps are closed; everything else in this comparison is replaceable.

## Caveats

- One host, plaintext HTTP/1.1. TLS, HTTP/2 and WebSocket byte comparisons were
  not repeated on the Burp side in this run (WebProbe WebSocket intercept was
  driven in R-19).
- The Burp licence is shared; screenshots are cropped to the client area so no
  licence or host text is included.
- Evidence under `upstream/` is the raw request as the origin received it.

## Evidence index

- `shots/01-proxy-intercept-held.png` — held `POST /held`, Intercept on.
- `shots/02-proxy-history.png` — history rows for proxied traffic.
- `shots/03-intruder-results.png` — Sniper results: baseline, 7, 8.
- `shots/04-repeater-send.png` — Repeater with the sent request.
- `shots/05-decoder-base64.png` — Base64 decode to `hello world`.
- `shots/06-comparer-words.png` — Words diff with modified/deleted/added.
- `shots/07-logger-capture.png` — Logger rows with tool attribution.
- `shots/08-sequencer-live-capture.png` — live capture running, 0 errors.
- `shots/09-sequencer-analysis.png` — summary: excellent, 103 bits.
- `upstream/*.bin` — origin captures (proxy, Intruder baseline/payloads,
  Repeater, intercept-forwarded, logger probe, MCP HTTP/1 request).
- `mcp/*.txt|json` — tool outputs used above (status, decoder, hash, HTTP/1,
  organizer list, Repeater send, listener options).
