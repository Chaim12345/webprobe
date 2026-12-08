# Decoder — encode/decode/hash known answers (part of #605)

Evidence slice for the Decoder tab, next in the agreed parity
order after Sequencer (#922). Both tools are driven live on
identical inputs; every expected value below was computed
independently (Python `base64`/`hashlib`) before comparing.
Screenshots are client-area crops with the top-right toolbar
label area blacked out; no decompile-derived material and no
Burp-internal identifiers beyond observed UI text.

## Probes (literal as typed)

| # | Input (top pane) | Operation | Independently computed expected |
|---|---|---|---|
| A | `aGVsbG8=` | Smart decode | `hello` |
| B | `68656c6c6f` | Smart decode | ambiguous: hex pairs → `hello`; Base64 (unpadded) → bytes `eb ce b9 e9 ce 9c e9` |
| C | `68656c6c6f` | Decode as → ASCII hex | `hello` if pairs are ASCII codes |
| D | `68656c6c6f` | Decode as → Hex | `hello` if pairs are bytes; `448378203247` (= 0x68656c6c6f) if treated as a hex integer |
| E | `a%20b%2fc` | Decode as → URL | `a b/c` |
| F | `hello` | Encode as → Base64 | `aGVsbG8=` |
| G | `hello` | Hash → SHA-256 (both tools) | `2cf24dba...9824` |
| H | `!!!not-base64!!!` | Smart decode | no valid decoding exists |
| B2 | `deadbeef` | Smart decode | ambiguous: hex bytes `de ad be ef`, Base64 bytes `75 e6 9d 6d e7 9f`, or hex integer `3735928559` |
| C2 | `776f726c64` | Decode as → ASCII hex | `world` if pairs are ASCII codes |
| D2 | `776f726c64` | Decode as → Hex | `world` if pairs are bytes; `512970878052` (= 0x776f726c64) if treated as a hex integer |
| H2 | `%%%invalid%%%` | Smart decode | no valid decoding exists |
| G2 | `hello` | Hash → Whirlpool (both tools) | `0a25f55d...fd73` |

Note on G: both hash menus are long alphabetical lists (observed
from BLAKE2B through WHIRLPOOL). An earlier WebProbe-only
SHA-224 capture (`shots/16`, `ea09ae9c…4193`) also verifies
against independent computation.

## Burp observations

Layout: two stacked panes; each pane has Text/Hex radios and
Decode as…, Encode as…, Hash… dropdowns plus a Smart decode
button. Operations on the top pane write to the bottom pane;
the applied encoding is colour-highlighted on the input.

| Claim | Evidence |
|---|---|
| Smart decode of `aGVsbG8=` yields `hello` in the lower pane | `shots/01` |
| Smart decode of `68656c6c6f` reads it as Base64: lower pane (Hex view) shows bytes `eb ce b9 e9 ce 9c e9` | `shots/02` |
| Decode as → ASCII hex on `68656c6c6f` yields `hello` (input highlighted green) | `shots/03` |
| Decode as → Hex on `68656c6c6f` yields `448378203247` (input highlighted blue) — the hex integer's decimal value | `shots/04` |
| Decode as → URL on `a%20b%2fc` yields `a b/c` (input highlighted red); the same string under HTML decode is unchanged | `shots/05` |
| Encode as → Base64 on `hello` yields `aGVsbG8=` | `shots/06` |
| Hash → SHA-256 on `hello` yields bytes `2c f2 4d ba … 98 24` in the Hex-view output pane — `2cf24dba...9824`, the known SHA-256 of `hello` | `shots/07` |
| Smart decode of `!!!not-base64!!!` produces no output and no visible error: the lower pane ends up empty | `shots/08` |
| Smart decode of `deadbeef` yields `3735928559` (input highlighted blue) — read as a hex integer, neither Base64 bytes (`75 e6 9d 6d e7 9f`) nor hex bytes | `shots/18` |
| ASCII hex decode of `776f726c64` yields `world` (green highlight) | `shots/19` |
| Hex decode of `776f726c64` yields `512970878052` (blue highlight) | `shots/20` |
| Smart decode of `%%%invalid%%%` shows no error; the lower pane shows a transformed string (`%%%inv1oli13%%%`) | `shots/21` |
| Hash → Whirlpool of `hello` yields `0a25f55d…fd73` (raw bytes in Hex view) | `shots/22` |

Decode-as menu items observed: Plain, URL, HTML, Base64,
ASCII hex, Hex, Octal, Binary, Gzip.

## WebProbe observations

Layout mirrors Burp: two panes after the first operation (the
second appears once an operation runs), each with Text/Hex
radios, Decode as…, Encode as…, Hash… dropdowns, Smart decode,
plus a Clear button that resets to a single empty pane.
Operations on the top pane write to the lower pane.

These observations predate #935 and the #927 fix: ASCII hex
decode now accepts bare pairs, and Hex decode now reads a hex
integer and shows its decimal value, both matching Burp. The
rows below are kept as captured at the time.

| Claim | Evidence |
|---|---|
| Smart decode of `aGVsbG8=` yields `hello` | `shots/09` |
| Smart decode of `68656c6c6f` yields `hello` — read as hex pairs, not Base64 (contrast Burp probe B) | `shots/10` |
| ASCII hex decode of bare `68656c6c6f` fails inline with the red error `expected \xNN at byte 0` and no output pane | `shots/11` |
| ASCII hex decode of `\x68\x65\x6c\x6c\x6f` yields `hello` | `shots/12` |
| Hex decode of `68656c6c6f` yields `hello` (pairs as bytes; contrast Burp probe D) | `shots/13` |
| URL decode of `a%20b%2fc` yields `a b/c` | `shots/14` |
| Base64 encode of `hello` yields `aGVsbG8=` | `shots/15` |
| Hash → SHA-224 of `hello` yields `ea09ae9c...4193`, the known SHA-224 of `hello` | `shots/16` |
| Smart decode of `!!!not-base64!!!` shows the red inline error `no decoder layer recognised in "!!!not-base64!!!"` and no output pane | `shots/17` |
| Smart decode of `deadbeef` shows the red inline error `no decoder layer recognised in "deadbeef"` and no output pane | `shots/23` |
| ASCII hex decode of bare `776f726c64` fails with `expected \xNN at byte 0` | `shots/24` |
| ASCII hex decode of `\x77\x6f\x72\x6c\x64` yields `world` | `shots/25` |
| Hex decode of `776f726c64` yields `world` (pairs as bytes) | `shots/26` |
| Smart decode of `%%%invalid%%%` shows the red inline error `no decoder layer recognised in "%%%invalid%%%"` | `shots/27` |
| Hash → SHA-256 of `hello` yields `2cf24dba...9824` as hex text — the same digest as Burp's | `shots/28` |
| Hash → Whirlpool of `hello` yields `0a25f55d…fd73` as hex text — the same digest as Burp's | `shots/29` |

Decode-as menu items observed: URL decode, HTML decode, Base64
decode, ASCII hex decode, Hex decode, Octal decode, Binary
decode (list scrolls; further items below). Hash menu observed
to run from BLAKE2B-160 through WHIRLPOOL and dotted-OID entries.

## Comparison

Matches (same output both tools): Smart decode of a Base64
string, Base64 encode, URL decode, SHA-256 of `hello`
(identical digest), and Whirlpool of `hello` (identical digest).

Divergences — each now confirmed on two inputs, filed
separately as #925–#928 (owner decision per item: match Burp or
keep WebProbe's behaviour as an intended difference):

1. Smart-decode heuristic on ambiguous strings (#925):
   `68656c6c6f` — Burp reads Base64, WebProbe reads hex;
   `deadbeef` — Burp reads hex integer, WebProbe rejects it.
2. ASCII hex decode input format (#926): Burp bare hex pairs →
   ASCII codes (both strings); WebProbe `\xNN` escapes (both
   bare strings error, both escaped strings decode). Resolved
   in #935: WebProbe accepts bare pairs.
3. Hex decode semantics (#927): Burp hex integer → decimal
   string (both strings); WebProbe hex pairs → bytes. Resolved:
   WebProbe reads a hex integer and shows its decimal value.
4. Invalid Smart decode handling (#928): Burp shows no error
   (empty output for `!!!not-base64!!!`, a transformed string
   for `%%%invalid%%%`); WebProbe shows an inline error for
   both.

## Gaps filed

- #925 — Smart decode heuristic differs from Burp (owner
  decision: match Burp or keep WebProbe's).
- #926 — ASCII hex decode format differs from Burp (owner
  decision: match Burp). Resolved: ASCII hex decode accepts
  bare pairs (`68656c6c6f` -> `hello`) and keeps `\xNN`
  escapes; mixed forms are rejected.
- #927 — Hex decode semantics differ from Burp (owner
  decision: match Burp). Resolved: Hex decode reads one hex
  integer and shows its decimal value (`68656c6c6f` ->
  `448378203247`); pairs-as-bytes moved to ASCII hex decode.
- #928 — Invalid Smart decode handling differs from Burp
  (owner decision).

## Evidence index

- `shots/01` Burp Smart decode Base64.
- `shots/02` Burp Smart decode of hex string (Base64 reading).
- `shots/03` Burp ASCII hex decode.
- `shots/04` Burp Hex decode (decimal result).
- `shots/05` Burp URL decode.
- `shots/06` Burp Base64 encode.
- `shots/07` Burp SHA-256 hash (Hex view).
- `shots/08` Burp invalid Smart decode (empty output).
- `shots/09` WebProbe Smart decode Base64.
- `shots/10` WebProbe Smart decode of hex string (hex reading).
- `shots/11` WebProbe ASCII hex decode error on bare pairs.
- `shots/12` WebProbe ASCII hex decode of `\xNN` escapes.
- `shots/13` WebProbe Hex decode.
- `shots/14` WebProbe URL decode.
- `shots/15` WebProbe Base64 encode.
- `shots/16` WebProbe SHA-224 hash.
- `shots/17` WebProbe invalid Smart decode (inline error).
- `shots/18` Burp Smart decode of `deadbeef` (hex-integer result).
- `shots/19` Burp ASCII hex decode of `776f726c64` (`world`).
- `shots/20` Burp Hex decode of `776f726c64` (decimal result).
- `shots/21` Burp invalid Smart decode #2 (`%%%invalid%%%`).
- `shots/22` Burp Whirlpool hash of `hello`.
- `shots/23` WebProbe Smart decode of `deadbeef` (inline error).
- `shots/24` WebProbe ASCII hex decode of bare `776f726c64`
  (inline error).
- `shots/25` WebProbe ASCII hex decode of `\x77…` (`world`).
- `shots/26` WebProbe Hex decode of `776f726c64` (`world`).
- `shots/27` WebProbe invalid Smart decode #2 (inline error).
- `shots/28` WebProbe SHA-256 hash of `hello`.
- `shots/29` WebProbe Whirlpool hash of `hello`.
