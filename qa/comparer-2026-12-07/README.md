# Live Burp Comparer + compression check — 2026-12-07

Live Burp Suite Professional v2026.7.3 (build 52685) on `DISPLAY=:95`, driven with
xdotool/scrot (agent-desktop cannot prove Swing windows — see below).

## Comparer — all functions run

Test pair: two 177-byte `POST /api/v1/orders` requests differing in `order_id`,
`qty`, and `Content-Length` (78 vs 79).

- **Words**: ran → "Word compare of #1 and #2 (3 differences)" (`04-word-compare-live.png`)
- **Bytes**: ran → "Byte compare of #1 and #2 (3 differences)" (`05-byte-compare-live.png`)
- There is no third mode: "Compare …" is a label, not a button. WebProbe's
  Characters mode has no live-Burp counterpart.

Item loading paths exercised: Paste (`02-item1-pasted.png`), Load from file
(`03-item2-loaded.png`).

## Compressor — does not exist in Burp; Decompressor checked instead

- No "Compressor" tool or BApp in Burp 52685. The compression-related BApp is
  **Decompressor v1.2** (Antoine Neuenschwander, 2018, old Extender API):
  `11-decompressor-bapp-desc.png`, installed list `12-extensions-installed-list.png`.
- Live check against a local gzip server (`/api/items` → `Content-Encoding: gzip`,
  plain body 882 bytes): Burp **unpacks responses for display by default** —
  `Content-Encoding` stripped, `Content-Length` rewritten to the plain length
  (`07-repeater-gzip-response.png`).
- With Proxy settings "Unpack compressed responses" turned **off**
  (`10-proxy-unpack-setting-off.png`), the Repeater editor **still** showed the
  unpacked body in Pretty and Raw views and no Decompressor tab appeared
  (`08-repeater-response-unpack-off.png`, `09-response-raw-view.png`). The
  extension's edit-compressed-in-place surface does not appear in the current
  editor as observed.

WebProbe parity: `core/src/codec.rs` inflates gzip/deflate/br/zstd,
`src/menus.rs` carries the same "Unpack compressed responses" toggle, and the
Decoder can gzip-encode. Gap vs Decompressor: no edit-and-recompress-in-place
tab that preserves `Content-Encoding` on send.

## GUI automation note

agent-desktop 1.4.0 fails on all Swing apps here with `native_window_unproven`:
java-atk-wrapper reports `GetExtents (-1,-1,-1,-1)` for toplevel frames
(`getParentOrigin()` is null for a toplevel). Filed upstream:
vercel-labs/agent-desktop#838. All evidence here was captured with
xdotool clicks + scrot screenshots on Xvfb `:95`.
