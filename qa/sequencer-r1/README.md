# Sequencer — live capture and analysis (part of #605)

Evidence slice for the Sequencer tab, next in the agreed parity
order after the four picked Intruder payload-processing slices
(#892, #905, #908/#917, #918/#921). Both tools are driven live
against the same token server with the same token-location regex;
every claim cites a screenshot (`shots/`) or the request-count
record (`mcp/request-counts.txt`). No decompile-derived material
and no Burp-internal identifiers; screenshots are client-area crops
with the top-right toolbar label area blacked out.

## Setup

- Token server: recording HTTP server on 127.0.0.1:18766 issuing
  JSON `{"token": <32 lowercase hex chars>, "id": <16 hex>}` with
  fresh randomness per request; it counts requests so tool-side
  counts can be cross-checked (`mcp/request-counts.txt`). The kept
  sample in `upstream/` is redacted to the field layout only
  (the live values are single-use random tokens).
- Capture request on both sides: `GET /rand` to that server
  (Burp: pre-existing configured request, reused as-is; WebProbe:
  sent from HTTP history via Send to Sequencer, see below).
- Token location on both sides: Custom location, regex
  `"token": "([a-f0-9]+)"` (first capture group).
- Theoretical ceiling for reference: 32 hex characters carry at
  most 128 bits (32 × log2(16)).

## Burp observations

| Claim | Evidence |
|---|---|
| Live capture tab lists the request (`GET /rand`, host 127.0.0.1:18766) with a “Start live capture” button; Manual load and Sequencer settings subtabs exist | `shots/01` |
| Token location is Custom location showing `From regex group: "token": "([a-f0-9]+)"` next to a Configure button | `shots/01` |
| While capturing, the capture window shows live counts (Requests/Errors), Pause, Copy tokens, Stop, Save tokens and Analyze now controls, an Auto analyze checkbox (labelled with the next analysis point, e.g. “next: 2000”), and a progress bar | `shots/02` |
| Stopped capture: Requests 1926, Errors 0 — the token server's count at that moment was 1927 including one sanity curl before the run, so the capture accounts for every request | `shots/03`, `mcp/request-counts.txt` |
| Analysis (Summary tab): randomness “excellent”; effective entropy 113 bits at the 1% significance level; a note that character-level analysis was not performed because the sample size is too small relative to the character set; an Effective entropy chart with one bar per significance level (>10%, >1%, >0.1%, >0.01%, >0.001%). Character-level analysis, Bit-level analysis and Analysis settings tabs are present | `shots/03` |

## WebProbe observations

| Claim | Evidence |
|---|---|
| Send to Sequencer from HTTP history lands the request (`GET /rand`, http://127.0.0.1:18766) in the Live capture request list; the tab also has Manual load and Sequencer settings subtabs | `shots/04` |
| Token location Custom location is an inline regex field (placeholder “regex with one capture group”); the same regex `"token": "([a-f0-9]+)"` was typed there. The adjacent Configure button only selects the Custom location mode (hover text: “The first capture group of this regular expression is the token”) — `app/src/sequencer_ui.rs` | `shots/04`, code: `app/src/sequencer_ui.rs` |
| While capturing, the button toggles to “Stop live capture (N tokens)” with a live status line (requests/tokens/errors); there is a “Stop after N tokens” field (20000 here) and an Auto analyze checkbox that is on, so the Summary updates during the run; Analyze now and Clear tokens buttons are present | `shots/05` |
| Stopped capture: 11221 tokens, 0 errors; Summary shows Samples 11221, Token length 32, unique tokens 11221, total characters 359072, pooled byte entropy 4.0000 bits/byte, pooled character entropy 4.0000 bits/char (effective alphabet 16.00), chi-square 8.9560 (df 15, p = 0.8798). The token server count moved by exactly 11221 during the capture | `shots/06`, `mcp/request-counts.txt` |
| Bit-level result: overall randomness “excellent”, effective entropy 122 bits at the 1% level — the UI text itself scopes this as a test-pass estimate from monobit, poker, runs and approximate long-run tests, notes spectral/correlation/compression tests are not implemented, and that only the common token prefix is analyzed. The Effective entropy table reads 128 of 128 bits at >0.001%/>0.01%/>0.1%, 122 of 128 at >1% and 82 of 128 at >10%; per-bit-position bars are shown with red marking failures at 1% | `shots/07` |

## Negative control (biased tokens)

Same shape, deliberately weak distribution: a counting server
issuing an incrementing counter zero-padded to 32 hex chars
(`000…000`, `000…001`, …) — almost every character is `0`. Same
capture request and same custom regex on both tools. Burp was
stopped at 3581 requests; WebProbe's “Stop after” was set to
3581 tokens so both analyse the same sample size. Token-server
counts reconcile exactly (3583 incl. 2 sanity curls before Burp;
7165 after WebProbe's 3581 + 1 seed curl — see
`mcp/request-counts.txt`, which also records the epoch timings:
Burp 728 s start-to-stopped including stop-confirmation handling,
WebProbe 43 s including the screenshot step).

| Side | Verdict | Evidence |
|---|---|---|
| Burp | “extremely poor”; effective entropy 0 bits at 1% (character-level again skipped for sample size); Requests 3581, Errors 0 | `shots/08` |
| WebProbe | “extremely poor”; effective entropy 0 bits at 1% (same test-pass scoping text as the random run); pooled character entropy 0.9210 bits/char (effective alphabet 1.89), chi-square 1326286.8679 (df 15, p = 0.0000); stopped by token limit at 3581 tokens | `shots/09`, `shots/10` |

Both tools therefore distinguish this weak distribution from the
uniform-random one above (113 bits / 122 bits at 1%), with the
entropy estimate collapsing to 0 bits on both. A counter is one
kind of weakness; this control does not show sensitivity to
subtler bias.

## Comparison

- Same distribution, same regex: both tools conclude “excellent”
  randomness at the 1% level — Burp 113 bits from 1926 tokens,
  WebProbe 122 bits from 11221 tokens (both below the 128-bit
  ceiling of the format; the estimates use different test suites
  and sample sizes, so the numbers are not directly interchangeable).
- Counts are exact on both sides: each tool's request/token count
  reconciles with the token server's own counter
  (`mcp/request-counts.txt`), with 0 errors reported by both.
- No timing claim is made for the random-token runs above (no
  timestamps were recorded); wall times for the negative-control
  runs below were recorded and are kept in
  `mcp/request-counts.txt`.
- Analysis depth differs as already recorded in #613: Burp adds a
  significance-level chart over all tests plus character-level and
  bit-level tabs (character-level skipped here for sample size);
  WebProbe shows pooled character statistics, chi-square, an
  effective-entropy table and per-bit bars, with its unimplemented
  tests disclosed in the result text itself.
- Control differences are placement-level: Burp offers Pause and
  Copy/Save tokens; WebProbe offers Clear tokens and a
  stop-after-N-tokens limit. Regex entry is an inline field in
  WebProbe vs a Configure dialog in Burp; both end at the same
  configured regex.

## Gaps filed

- None new. The analysis-depth difference above was already
  recorded in #613; the inline-vs-dialog regex entry is functional
  on both sides. The biased-token negative control is driven
  above (both tools: extremely poor, 0 bits).

## Evidence index

- `shots/01` Burp Sequencer Live capture configuration (request,
  Start button, custom-regex token location).
- `shots/02` Burp capture running (1540 tokens, live controls).
- `shots/03` Burp stopped analysis Summary (1926 requests,
  excellent, 113 bits at 1%).
- `shots/04` WebProbe Sequencer configuration (sent request,
  inline custom regex entered).
- `shots/05` WebProbe capture running (live counts, auto-analyze
  Summary appearing).
- `shots/06` WebProbe stopped Summary (11221 tokens).
- `shots/07` WebProbe Overall result, Effective entropy table and
  bit-level bars (scrolled).
- `shots/08` Burp negative-control analysis (extremely poor, 0 bits).
- `shots/09` WebProbe negative-control stopped Summary (3581 tokens).
- `shots/10` WebProbe negative-control Overall result (extremely
  poor, 0 bits; scrolled).
- `upstream/sample-token-response.json` — token-server response
  layout, redacted (`<redacted: 32 lowercase hex chars>`,
  `<redacted: 16 hex chars>`).
- `mcp/request-counts.txt` — token-server counts per stage,
  reconciling both tools' counts, plus epoch timings for the
  negative-control runs.
