# Intruder payload processing rules — prefix/suffix + encode (part of #605)

First slice of the Intruder payload-processing evidence target: Add
prefix, Add suffix, and Encode. Hash, Match/replace and Skip-if-matches
follow in sibling slices. Every claim cites a screenshot (`shots/`) or
an origin capture (`upstream/`, the request exactly as the recording
origin received it). No decompile-derived material; screenshots are
client-area crops with the top-right toolbar label area blacked out.

## Setup

- Burp: existing Sniper attack on `POST /two` with one § position
  around the `x` value, Simple list payloads, driven through its UI.
- WebProbe: same request shape sent to Intruder, Auto § positions,
  driven through rerun's in-process `egui_mcp`.
- Origin: recording echo server on 127.0.0.1:18765 for both runs.
- Request templates differ by construction, stated here so the captures
  are not misread: Burp's attack template was authored in its editor
  during the #613 drive (`POST /two` with Host, Content-Type and
  Content-Length only — `upstream/01-burp-baseline.bin`), while
  WebProbe's template was a curl POST proxied through WebProbe and sent
  to Intruder from HTTP history (curl User-Agent, Accept and
  `Connection: close` headers — `upstream/10-webprobe-raw-x-a-b-c.bin`).
  Both place the single payload position in the `x` value of the same
  form body shape, which is the only part the processing observations
  depend on.

## Burp observations

| Claim | Evidence |
|---|---|
| Every payload set has a **Payload processing** section: ordered rules with Enabled flags and Add/Edit/Remove/Up/Down | `shots/01` |
| Rule types offered: Add prefix, Add suffix, Match/replace, Substring, Reverse substring, Modify case, Encode, Decode, Hash, Add raw payload, Skip if matches regex, Invoke Burp extension, Replace placeholder with base value, Replace placeholder with collaborator payload | `shots/02` |
| Prefix and suffix are separate rule types with their own text field | `shots/03` |
| Add Suffix `-SUF` then Add Prefix `PRE-` (list order): payloads 7/8 go on the wire as `PRE-7-SUF` / `PRE-8-SUF`; the baseline request (position's own value) is sent unmodified; results Payload column shows the processed values | `shots/04`, `upstream/01`–`03` |
| Encode rule types: URL-encode key/all/Unicode, HTML-encode key/all/numeric/hex, Base64-encode, Encode as ASCII hex, JavaScript/SQL constructed strings | `shots/05` (dialog list) |
| Base64-encode: `a b/c` → `YSBiL2M=`, `hello` → `aGVsbG8=`; at the origin the `=` arrives as `%3d` because Burp's separate Payload encoding charset URL-encodes `=` in the final payload | `shots/05`, `upstream/04`–`06` |
| URL-encode all characters encodes **every** byte, lowercase hex (`a b/c` → `%61%20%62%2f%63`) | `shots/06`, `upstream/07`–`09` |

## WebProbe observations

| Claim | Evidence |
|---|---|
| The Payloads panel has **no Payload processing section**: position/type/count, payload configuration, list editor, Add-from-list — then the panel ends. Widget-tree searches for “processing” and “prefix” in this view return no nodes | `shots/07`, `mcp/webprobe-tree-searches.txt` |
| Attacks therefore send payloads unprocessed (aside from the insertion-level URL encoding of form values, uppercase hex): `a b/c` arrives as `a%20b%2Fc` | `shots/08`, `upstream/10`–`13` |
| The engine pipeline already exists — `Processor` enum and `process`/`process_set` in `app/intruder/src/intruder.rs` cover prefix/suffix, encodes, hashes, match-replace and skip — but no production code calls it and there is no UI to define rules | code: `app/intruder/src/intruder.rs` (Processor/process/process_set and their tests); no caller in `app/src` or `app/engine/src` |

## Gaps filed

- #891 `intruder(payloads):` no payload processing rules UI or wiring
  (engine pipeline exists, unused).

Byte-level divergences worth noting for the fix: Burp URL-encode-all
emits lowercase hex (`%2f`); WebProbe's `url_encode_all` formats
uppercase (`%2F`).

## Evidence index

- `shots/01` Burp Payloads panel with the processing section.
- `shots/02` Burp rule-type list.
- `shots/03`–`04` prefix/suffix rules added; results with processed
  payloads.
- `shots/05`–`06` encode results (Base64, URL-encode-all).
- `shots/07`–`08` WebProbe panel (no processing section); unprocessed
  results.
- `upstream/01`–`13` origin captures in arrival order (Burp baseline +
  processed runs, then WebProbe unprocessed run).
- `mcp/webprobe-tree-searches.txt` — empty widget-tree searches.
