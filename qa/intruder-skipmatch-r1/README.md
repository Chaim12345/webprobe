# Intruder payload processing rules — Skip if matches (part of #605)

Fourth slice of the Intruder payload-processing evidence target:
Skip if matches regex. Slice 1 (prefix/suffix + encode, #892),
slice 2 (Hash, #905) and slice 3 (Match/replace, #908/#917)
precede it. Every claim cites a screenshot (`shots/`) or an origin
capture (`upstream/`, the request exactly as the recording origin
received it). No decompile-derived material and no Burp-internal
identifiers; screenshots are client-area crops with the top-right
toolbar label area blacked out.

These are the four slices picked for this evidence target —
prefix/suffix + encode (slice 1), Hash (slice 2), Match/replace
(slice 3), Skip if matches (this slice). Other processors
(Substring, Reverse, Lowercase, Uppercase, Base64 encode/decode,
HTML/Hex encode and others) have no Burp evidence in these slices
yet and are not claimed here.

## Setup

- Burp: the slice-1/2/3 attack lineage (Sniper, one § position in
  `x`, payloads `a b/c` and `hello`), driven through its UI. Origin:
  recording echo server on 127.0.0.1:18765. In the isolated runs only
  the Skip rule is enabled (the Match/replace rule from slice 3 is
  present but disabled, as are the prefix/suffix, encode and hash
  rules); the chained run additionally enables URL-encode all
  characters above the Skip rule in the list.
- WebProbe: same request shape sent to Intruder from HTTP history,
  Payloads panel inspected live.
- Request templates differ as in slices 1–3 (Burp editor-authored;
  WebProbe curl-via-proxy); the payload position and body shape are
  the same, which is what the observations depend on. Burp's separate
  Payload-encoding URL-encoding stage (charset shown in slice 1)
  still applies after processing rules.

## Rule text as typed

Literal Match regex field contents for every run (dialog
screenshots in `shots/`). The rule has this one field only:

| Run | Match regex | Evidence |
|---|---|---|
| Skip `hello` only | `l+` | `shots/01`, `shots/02`, `upstream/01`–`02` |
| Skip `a b/c` only | `^a` | `shots/04`, `shots/05`, `upstream/03`–`04` |
| Skip everything | `.*` | `shots/06`, `shots/07`, `upstream/05` |
| Invalid regex | `[` (typed, then cancelled; never saved) | `shots/08` |
| Chained: URL-encode all, then Skip | `%61` | `shots/10`, `shots/11`, `shots/12`, `upstream/06`–`07` |

## Burp observations

| Claim | Evidence |
|---|---|
| Rule type is labelled “Skip if matches regex” with a single “Match regex:” field; the rules table summarises it as “Skip if matches [l+]” | `shots/01`, `shots/02` |
| A skipped payload is not sent at all and leaves no results row — no skipped row, no error/placeholder row: the results tables contain exactly the sent requests, numbered consecutively from 0. With `l+` that is baseline (Request 0) and `a b/c` (Request 1) only | `shots/03`, `upstream/01`–`02` |
| Matching is unanchored search, not full-match: `l+` skips `hello` (substring `ll`) but not `a b/c` | `shots/01`, `upstream/01`–`02` |
| Anchors are honoured: `^a` skips `a b/c` (starts with `a`) and sends `hello` | `shots/04`, `shots/05`, `upstream/03`–`04` |
| The baseline request is sent regardless of skipping: with `.*` every payload is skipped and the only request on the wire is the unprocessed baseline (`x=1&y=2`) | `shots/06`, `shots/07`, `upstream/05` |
| The skip rule sees the processed value at its position in the list, not the raw payload: with URL-encode-all enabled above a Skip `%61` rule, `a b/c` is skipped (its encoded form `%61%20%62%2f%63` contains `%61`; the raw payload does not) and `hello` is sent as `%68%65%6c%6c%6f`. The results table again shows exactly two rows (baseline + that encoded payload), with no row for the skipped `a b/c` | `shots/10`, `shots/11`, `shots/12`, `upstream/06`–`07` |
| An invalid regex cannot be saved: typing `[` disables OK in the dialog (no inline message is shown for this rule type, unlike the Match/replace dialog in slice 3); the rule was cancelled, not run | `shots/08` |

## WebProbe observations

| Claim | Evidence |
|---|---|
| No skip (or any processing) rule can be configured: the Payloads panel ends after the payload list editor; widget-tree searches for “processing” and “Skip if matches” in this view (dock open, § set) return no nodes | `shots/09`, `mcp/webprobe-tree-searches.txt` |
| The engine already implements it: `Processor::SkipIfMatches { regex }` makes `process()` return `None` when the compiled pattern matches, and `process_set()` drops those payloads from the set (`app/intruder/src/intruder.rs`, covered by `skip_rule_drops_the_payload`); but no production caller applies user rules and there is no UI — same unwired state as slices 1–3 | code: `app/intruder/src/intruder.rs` |

Dialect/handling notes for the eventual wiring (code-level, not
live-probed in WebProbe — there is no UI to type a rule into):
unanchored search semantics agree (`is_match` searches anywhere in
the string, anchors such as `^` keep their meaning), and list-order
processing agrees (the engine applies rules in order, so a skip
rule evaluates the value produced by earlier rules, as in the
chained probe above). Invalid-regex handling differs: Burp refuses
to save the rule, while the engine's `process()` treats a
non-compiling pattern as “does not match” and passes the payload
through — the wiring will need to pick which surface validates
(slice 3's Match/replace note applies likewise).

## Gaps filed

- #891 (slice 1) covers this slice too: no payload processing rules
  UI or wiring. No new issue for Skip if matches.

## Evidence index

- `shots/01` Burp Skip-if-matches dialog filled (`l+`).
- `shots/02` Burp rules table (Skip enabled, other rules disabled).
- `shots/03` Burp `l+` run results (baseline + `a b/c` only).
- `shots/04` Burp Skip dialog (`^a`).
- `shots/05` Burp `^a` run results (baseline + `hello` only).
- `shots/06` Burp Skip dialog (`.*`).
- `shots/07` Burp `.*` run results (baseline only).
- `shots/08` Burp invalid-regex dialog (`[`, OK disabled).
- `shots/09` WebProbe Payloads panel (no processing section).
- `shots/10` Burp chained-run rules table (URL-encode all + Skip enabled).
- `shots/11` Burp chained-run Skip dialog (`%61`).
- `shots/12` Burp chained-run results (baseline + encoded `hello` only).
- `upstream/01`–`07` origin captures: `l+` run (`a b/c` + baseline),
  `^a` run (baseline + `hello`), `.*` run (baseline only), chained
  encode→skip run (baseline + encoded `hello`). Arrival order
  within a run varies by threading; the invalid-regex probe has no
  capture because the rule cannot be saved.
- `mcp/webprobe-tree-searches.txt` — widget-tree searches with their
  exact queries recorded; both return no nodes.
