# Decoder — ASCII hex DECODE with separators (part of #605)

Evidence slice r1c, following r1 (#929) and r1b (#936). Direct
observation of the reference product's Decoder **Decode as -> ASCII
hex** operation on inputs containing a regular space and a non-breaking
space (U+00A0). Captured for #926 in the context of #946/#947, whose
interim codec behavior was accepted by the CEO pending this probe of
the reference behavior. Record only what was seen on screen; keep it
versioned.

## Exact baseline

- Same live session as the r1b slice (proposed in #936, not part of
  this branch): official executable JAR of the free desktop edition,
  build `2026.3.3-47134`, downloaded from the same vendor download
  endpoint used for `docs/parity/2026-11-22-real-burp/` (that report
  captured the `2026.11.2` build; this slice's JAR is a different
  download and identifies as a different build — the vendor endpoint
  only serves the latest build, and an in-product prompt offering an
  update to `2026.11.3` was dismissed, not applied). The captured
  build is older than the offered `2026.11.3`; these observations come
  from `2026.3.3-47134` and do not establish behavior on `2026.11.3`.
- Session: temporary project, default settings, hosted on Xvfb
  (`DISPLAY :97`) under Linux with a local JDK 21; terms acceptance and
  usage per the program's existing approval recorded in
  `docs/parity/2026-11-22-real-burp/`. No licence key. The running
  product sent and required no network traffic during capture; only
  the JAR download itself used the network, before the session
  started.
- The vendor JAR is not included in this repository. The reference
  product's strings, decompiled sources, or `re/` material were never
  accessed or used; this slice is screen observation only.
- WebProbe side: not exercised; this slice is reference-product
  observation only.

## Probes (literal, as typed)

| Probe | Input typed | Action | Expectation before capture |
|-------|-------------|--------|-----------------------------|
| A | `4 1` (digit `4`, U+0020 space, digit `1`) | Decode as -> ASCII hex | unknown: are separated digits parsed? |
| B | `41<NBSP>42` (NBSP = U+00A0 between `41` and `42`) | Decode as -> ASCII hex | unknown: is a non-ASCII separator skipped, decoded, or rejected? |
| C | `414` (odd length: one pair plus a trailing digit) | Decode as -> ASCII hex | unknown |
| D | `zz` (non-hex letters, no digits) | Decode as -> ASCII hex | unknown |
| E | `41zz42` (non-hex run between two pairs) | Decode as -> ASCII hex | unknown |
| F | `41 ` (one pair, trailing U+0020 space) | Decode as -> ASCII hex | unknown |
| G | `4z41` (digit, non-hex, then a pair) | Decode as -> ASCII hex | discriminates pairing alignment: greedy rescan gives `4zA`, strict positional pairing gives `4z41` |
| H | `z41` (non-hex, then a pair) | Decode as -> ASCII hex | same discrimination: greedy rescan `zA`, strict positional `z41` |

Probes C-F were requested by the CEO ruling on #926 after the first
push of this slice; probes G-H were requested by the CTO for the #949
rework after the second push.

Reference points under a pair-scan-with-passthrough reading (not a
prior claim, computed after capture): `A` = byte 0x41, `B` = byte 0x42,
`4` = byte 0x34, `z` = byte 0x7a, space = byte 0x20, and U+00A0 is
byte 0xa0 in ISO-8859-1, so `41<NBSP>42` -> bytes `41 a0 42`,
`414` -> `41 34`, `41zz42` -> `41 7a 7a 42`, and `41 ` -> `41 20`
under that reading.

## Observations

1. The `Decode as ...` menu of the Decoder pane contains, in order:
   Plain, URL, HTML, Base64, **ASCII hex**, Hex, Octal, Binary, Gzip —
   the same item list as the Encode-as menu captured in the r1b slice
   (#936, not part of this branch).
   Evidence: `shots/01-burp-decoder-decode-as-menu.png`
2. Probe A (`4 1`): Decode as -> ASCII hex applied (the input took the
   green highlight the product uses to mark an applied ASCII-hex
   operation) and the output pane showed the input **unchanged**:
   `4 1` -> `4 1`. No error dialog, no error styling, no status
   message. The lone digits `4` and `1` do not form hex pairs, and the
   space does not either, so every byte passed through.
   Evidence: `shots/02-burp-decoder-ascii-hex-space.png`
3. Probe B (`41<NBSP>42`): the output pane switched to its **Hex**
   view and showed the bytes `41 a0 42` — `41` decoded to `A`, the
   NBSP passed through as the raw byte 0xa0, and `42` decoded to `B`.
   The pane's ASCII column renders `A B`. No error was surfaced.
   Evidence: `shots/03-burp-decoder-ascii-hex-nbsp.png`
4. Probe C (`414`): output `A4` — the pair `41` decoded to `A` and
   the odd trailing digit `4` passed through as itself (byte 0x34).
   No error.
   Evidence: `shots/04-burp-decoder-ascii-hex-odd-length.png`
5. Probe D (`zz`): output `zz` unchanged — no hex pairs, everything
   passed through. No error.
   Evidence: `shots/05-burp-decoder-ascii-hex-nonhex.png`
6. Probe E (`41zz42`): output `AzzB` — `41` -> `A`, the non-hex run
   `zz` passed through (bytes 0x7a 0x7a), `42` -> `B`. No error.
   Evidence: `shots/06-burp-decoder-ascii-hex-mixed-nonhex.png`
7. Probe F (`41 `, trailing space): output renders as `A` in the
   Text view; switching the output pane to its Hex view shows the
   bytes `41 20` — the trailing space passed through as byte 0x20,
   it was not trimmed.
   Evidence: `shots/07-burp-decoder-ascii-hex-trailing-space.png`,
   `shots/08-burp-decoder-ascii-hex-trailing-space-hexview.png`
8. Probe G (`4z41`): output `4zA` — the lone `4` and the `z` passed
   through singly, and the trailing `41` decoded to `A`.
   Evidence: `shots/09-burp-decoder-ascii-hex-realign.png`
9. Probe H (`z41`): output `zA` — the leading `z` passed through
   singly and `41` decoded to `A`. Strict positional pairing would
   have grouped `z4` and left `1` lone, producing `z41`; the observed
   `zA` shows the scan re-aligns after a non-hex byte.
   Evidence: `shots/10-burp-decoder-ascii-hex-realign-leading.png`

## Findings for the codec (#926 / #946 / #947)

- The reference ASCII-hex *decode* scans the input for hex digit
  pairs, decodes each pair to its byte, and **passes anything else
  through byte-for-byte with no error**: a regular space stays a
  space (leading or trailing, `41 ` -> bytes `41 20`), lone digits
  stay as themselves (`4 1` -> `4 1`, odd trailing digit in `414` ->
  `A4`), non-hex letters pass through (`zz` -> `zz`, `41zz42` ->
  `AzzB`), and a non-breaking space U+00A0 becomes the raw byte 0xa0
  between the decoded pairs (`41<NBSP>42` -> `41 a0 42`). Pairing
  re-aligns after any non-hex byte: pairs are two consecutive hex
  digits wherever they start, not fixed positions (`4z41` -> `4zA`,
  `z41` -> `zA`).
- This is pass-through, not rejection: the reference does not reject
  mixed forms. The interim WebProbe behavior merged via #935 ("ASCII
  hex decode accepts bare pairs, rejects mixed forms") therefore
  diverges from the reference on exactly the inputs this slice
  captures; per #946/#947 that divergence was CEO-accepted pending
  this probe, which now documents the reference side.
- Combined with r1 probe C (`68656c6c6f` -> `hello`), the reference
  rule is: decode every consecutive hex pair; pass through everything
  else.
- This slice does not pin down: uppercase vs lowercase hex digits in
  pairs (r1 used lowercase only), or multi-byte UTF-8 characters other
  than U+00A0. Those remain open reference questions.

## Evidence index

- `shots/01-burp-decoder-decode-as-menu.png` — Decode-as menu open,
  probe A input typed, before applying.
- `shots/02-burp-decoder-ascii-hex-space.png` — probe A: `4 1` ->
  `4 1` (unchanged, no error).
- `shots/03-burp-decoder-ascii-hex-nbsp.png` — probe B:
  `41<NBSP>42` -> bytes `41 a0 42` (output pane in Hex view).
- `shots/04-burp-decoder-ascii-hex-odd-length.png` — probe C:
  `414` -> `A4`.
- `shots/05-burp-decoder-ascii-hex-nonhex.png` — probe D: `zz` -> `zz`.
- `shots/06-burp-decoder-ascii-hex-mixed-nonhex.png` — probe E:
  `41zz42` -> `AzzB`.
- `shots/07-burp-decoder-ascii-hex-trailing-space.png` — probe F:
  `41 ` -> `A` as rendered in the Text view.
- `shots/08-burp-decoder-ascii-hex-trailing-space-hexview.png` —
  probe F, output pane switched to Hex view: bytes `41 20`.
- `shots/09-burp-decoder-ascii-hex-realign.png` — probe G:
  `4z41` -> `4zA`.
- `shots/10-burp-decoder-ascii-hex-realign-leading.png` — probe H:
  `z41` -> `zA`.
- Cross-reference: `qa/decoder-r1/` (decode side, #929),
  `qa/decoder-r1b/` (Hex encode side, proposed in #936; that
  directory is not part of this branch).

Everything above is manual QA-lane observation; nothing here ran in CI
or any automated gate.
