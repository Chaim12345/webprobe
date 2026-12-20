# Decoder — Hex ENCODE known answers (part of #605)

Evidence slice r1b, following r1 (#929). Direct observation of the
reference product's Decoder **Encode as -> Hex** operation, written down
before any `Op::HexEncode` implementation work (the codec assignment is
routed under #927). Record only what was seen on screen; keep it
versioned.

## Exact baseline

- Reference product: official executable JAR of the current free
  desktop edition, build `2026.3.3-47134`, downloaded from the same
  vendor download endpoint used for `docs/parity/2026-11-22-real-burp/`
  (that report captured the `2026.11.2` build; this slice's JAR is a
  different download and identifies as a different build — see the
  version note below).
- Version note: slice r1 was captured against build `2026.11.2`. The
  vendor endpoint only serves the latest build (versioned URLs for
  older builds are not fetchable), so this slice ran on `2026.3.3`, the
  build the endpoint served at capture time. An in-product prompt
  offering an update to `2026.11.3` was dismissed, not applied.
- Session: temporary project, default settings, hosted on Xvfb
  (`DISPLAY :97`) under Linux with a local JDK 21; terms acceptance and
  usage per the program's existing approval recorded in
  `docs/parity/2026-11-22-real-burp/`. No licence key; no network
  traffic was sent or required.
- The vendor JAR is not included in this repository. The reference
  product's strings, decompiled sources, or `re/` material were never
  accessed or used; this slice is screen observation only.
- WebProbe side: not exercised; this slice is reference-product
  observation only.

## Probes (literal, as typed)

| Probe | Input typed | Action | Independently computed expectation |
|-------|-------------|--------|-------------------------------------|
| A | `448378203247` | Encode as -> Hex | `hex(448378203247)` = `0x68656c6c6f` -> `68656c6c6f` |
| B | `hello` | Encode as -> Hex | non-numeric input: unknown before capture |
| C | `12abc` | Encode as -> Hex | if a leading decimal prefix is parsed: `hex(12)` = `0xc` -> `c` + `abc` |
| D | `0x1F` | Encode as -> Hex | if a leading decimal prefix is parsed: `hex(0)` = `0` + `x1F` |
| E | `0` | Encode as -> Hex | `hex(0)` = `0` |
| F | `-5` | Encode as -> Hex | unknown: is a leading minus sign parsed? |
| G | `120abc` | Encode as -> Hex | if a leading decimal prefix is parsed: `hex(120)` = `0x78` -> `78` + `abc` |
| H | `0123` | Encode as -> Hex | `hex(123)` = `0x7b` if parsed as decimal 123 |

Independent computations:

    $ python3 -c "print(hex(448378203247), hex(12), hex(120), hex(123))"
    0x68656c6c6f 0xc 0x78 0x7b

`68656c6c6f` is also the exact input of r1 probe D, whose decode result
was `448378203247` (`qa/decoder-r1/shots/04-burp-decoder-hex-number.png`);
A is its inverse.

## Observations

1. The `Encode as ...` menu of the Decoder pane contains, in order:
   Plain, URL, HTML, Base64, ASCII hex, **Hex**, Octal, Binary, Gzip.
   `Hex` is a separate item from `ASCII hex`.
   Evidence: `shots/01-burp-decoder-encode-as-menu.png`
2. Probe A (`448378203247`, a decimal integer): Encode as -> Hex
   produced `68656c6c6f`, matching `hex(448378203247)` computed
   independently. The input was left with the blue highlight the
   product uses to mark an applied Hex operation. Output is lowercase,
   with no `0x` prefix.
   Evidence: `shots/02-burp-decoder-hex-encode-decimal.png`
3. Probe B (`hello`, no leading digits): the operation applied (blue
   Hex highlight on the input) but the output pane showed the input
   **unchanged** (`hello` -> `hello`). No error dialog, no error
   styling, no status message.
   Evidence: `shots/03-burp-decoder-hex-encode-nonnumeric.png`
4. Probe C (`12abc`): output `cabc` — the leading digit run `12` was
   converted to `c` (= `hex(12)`) and the remainder `abc` passed
   through unchanged.
   Evidence: `shots/04-burp-decoder-hex-encode-mixed-alnum.png`
5. Probe D (`0x1F`): output `0x1F` — the leading digit run is just
   `0`, which converts to `0`, and `x1F` passes through; the string is
   *not* read as a hexadecimal literal.
   Evidence: `shots/05-burp-decoder-hex-encode-hexlike.png`
6. Probe E (`0`): output `0`.
   Evidence: `shots/06-burp-decoder-hex-encode-zero.png`
7. Probe F (`-5`): output `-5` unchanged — a leading minus sign is not
   part of the parsed integer, and with no leading digit run the input
   passes through untouched.
   Evidence: `shots/07-burp-decoder-hex-encode-negative.png`
8. Probe G (`120abc`): output `78abc` — leading run `120` -> `78`
   (= `hex(120)`) plus unchanged remainder, confirming probe C's
   prefix reading at a second value.
   Evidence: `shots/08-burp-decoder-hex-encode-prefix.png`
9. Probe H (`0123`): output `7b` — parsed as decimal 123
   (= `hex(123)`), so leading zeros are accepted and dropped, and the
   run is read as decimal, not octal.
   Evidence: `shots/09-burp-decoder-hex-encode-leading-zeros.png`

## Findings for the codec (#927)

- The reference Hex *encode* scans the **leading run of ASCII digits**
  of its input, parses it as a decimal integer, renders it as a
  lowercase hexadecimal string with no `0x` prefix and no leading
  zeros, and passes any non-digit remainder through unchanged:
  `448378203247` -> `68656c6c6f`, `12abc` -> `cabc`, `120abc` ->
  `78abc`, `0123` -> `7b`, `0` -> `0`.
- With no leading digit run, the input passes through unchanged with
  no error surfaced: `hello` -> `hello`, `-5` -> `-5`. `0x1F` ->
  `0x1F` shows the `0x` prefix is not special-cased.
- For a pure-integer input this is the exact inverse of the r1 decode
  observation (`68656c6c6f` -> `448378203247`), so encode and decode
  form a consistent decimal-string <-> hex-integer pair on that
  domain.
- This slice does not pin down: integers beyond 64 bits, and the
  difference between `Hex` and `ASCII hex` on encode (r1 probe C
  captured ASCII-hex *decode*). Those remain open reference questions,
  not assumptions to bake into `Op::HexEncode`.

## Evidence index

- `shots/01-burp-decoder-encode-as-menu.png` — Encode-as menu open,
  probe A input typed, before applying.
- `shots/02-burp-decoder-hex-encode-decimal.png` — probe A:
  `448378203247` -> `68656c6c6f`.
- `shots/03-burp-decoder-hex-encode-nonnumeric.png` — probe B:
  `hello` -> `hello` (unchanged, no error).
- `shots/04-burp-decoder-hex-encode-mixed-alnum.png` — probe C:
  `12abc` -> `cabc`.
- `shots/05-burp-decoder-hex-encode-hexlike.png` — probe D:
  `0x1F` -> `0x1F`.
- `shots/06-burp-decoder-hex-encode-zero.png` — probe E: `0` -> `0`.
- `shots/07-burp-decoder-hex-encode-negative.png` — probe F:
  `-5` -> `-5`.
- `shots/08-burp-decoder-hex-encode-prefix.png` — probe G:
  `120abc` -> `78abc`.
- `shots/09-burp-decoder-hex-encode-leading-zeros.png` — probe H:
  `0123` -> `7b`.
- Cross-reference: `qa/decoder-r1/` (decode side, #929).

Everything above is manual QA-lane observation; nothing here ran in CI
or any automated gate.
