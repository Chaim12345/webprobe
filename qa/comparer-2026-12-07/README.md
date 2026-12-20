# Live Burp Comparer + compression check — 2026-12-07 (scrubbed -r1)

Live Burp Suite Professional 2026.7.3 (build 52685); screenshots taken on a
temporary project. Product name + version, temporary project, OS window title
retained; **license owner name removed**; no local paths. Screenshots are genuine UI
captures only.

- **Comparer** (`01-*`, `02-*`, `03-*`, `04-*`, `05-*`, `06-*`, `12-*`...):
  Words + Bytes both run live on a test pair; "3 differences" shown;
  Paste + Load from file; item list shown twice (Select item 1 / Select
  item 2); Compare... label + Words/Bytes buttons; per-panel rendering;
  Highlight on / Sync views / Text-Hex; no Characters mode. (An earlier version of
  this line also listed an "Export" affordance. Fresh captures of Burp's compare
  window at the same and at a maximized width show none, and the pane right-click
  menu has only Copy / Send to Decoder / Send to Repeater / Send to Intruder; see
  #1012. The claim is withdrawn.)
  **Duplicate screenshot removed**; all listed shots verified
  non-duplicate.
- **Repeater + compression** (`07-*`, `08-*`, `09-*`, `10-*`, `12-*`...):
  gzip response; Burp unpacks for display by default; with Proxy
  "Unpack compressed responses" off, Repeater editor still showed
  unpacked; `Content-Encoding`/`Content-Length` displayed; **no
  Compressor BApp**; a **decompression** extension was installed and
  checked during the run; installed extensions list.
- **GUI note**: driven with xdotool/scrot on Xvfb; OCR used because this
  session cannot read images.
