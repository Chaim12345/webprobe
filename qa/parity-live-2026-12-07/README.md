# Live Burp parity checks — 2026-12-07

Live Burp Suite Professional v2026.7.3 (build 52685), DISPLAY :95, driven
with xdotool + scrot; content verified with tesseract OCR (no image reading
in this session). Burp still on its earlier launched instance; "out of date"
notice dismissed.

## Driven this round (for #605)

- **Target**: Sitemap / Scope / Issues subtabs opened. Target > Issues shows
  Burp Scanner's **Issue definitions** listing (name, typical severity,
  type index, description; "Open in browser"; empty instance findings list
  until a scan runs). Site map empty because no proxy listeners running
  ("No proxy listeners are currently running - Site map will not be
  populated"); needs populating via Burp browser or a scan.
  Shots: `01-target-issues.png`, `02-target-scope.png`, `03-target-sitemap.png`.
- **Intruder**: fresh Intruder shows intro; request send-to-intruder path
  explored. Repeater request context menu (captured OCR): Send to Intruder
  (Ctrl+I), Send to Repeater (Ctrl+R), Send to Sequencer, Send to Comparer,
  Send to Decoder, Send to Organizer, Insert Collaborator payload, Open
  response in browser, Change request method, Change body encoding, Passive
  scan selected message, Active scan selected message, Record an issue,
  Request in browser, Engagement tools, Copy prettified, etc. Context-menu
  **Send to Intruder** confirmed present in live Burp. **Attack-type
  enumeration not completed** in this pass.
- **Comparer**: completed 2026-12-07 morning; see `qa/comparer-2026-12-07`
  (Words + Bytes run; no Characters mode in live Burp; no Compressor BApp;
  Decompressor v1.2 checked).

## What was not verified this round

Proxy match&replace end-to-end, Intruder attack types + payload processing
+ resource pool + settings, Repeater groups, Collaborator DNS/interactsh,
Sequencer manual load, Decoder Encode-as + Hash, Organizer collections /
Move / Copy / Highlight / Delete / Export, Bambda, BCheck loading,
Match-and-Replace, all needing clean GUI driving. Savant-1.4 deep mapping
running; see `docs/parity/SAVANT-GAP-MAP-2026-12-07.md`.
