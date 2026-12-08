# Extensions — installed, add dialog, store and settings parity (part of #605)

Evidence slice for the Extensions tab, next in series order
after Comparer (#993). The same demo extension jar
(`/tmp/wq-ext/app/sidecar/demo-ext/demo-ext.jar`, the
repository's bundled Montoya demo) is loaded in both tools
through their Add flows, and every Extensions sub-tab is
driven in both: Installed (with Details/Output/Errors),
BApp Store, APIs, Custom scan checks, Bambda library and
Extensions settings. Screenshots are client-area crops with
the main-window title/licence row removed; no
decompile-derived material and no Burp-internal identifiers
beyond observed UI text.

## Probes (literal as typed)

| # | Input | Where |
|---|---|---|
| A | Extension file typed literally: `/tmp/wq-ext/app/sidecar/demo-ext/demo-ext.jar` | Add dialog, both tools |
| B | Extension type `Java` (Burp dropdown default; WebProbe radio "Java (Montoya API, sidecar JVM)") | Both tools |
| C | Output routing left at defaults (Burp: Show in UI for stdout and stderr) | Burp only (WebProbe has no such options) |

## Burp observations

Sub-tabs: Installed / BApp Store / APIs / Custom scan checks
/ Bambda library / Extensions settings.

| Claim | Evidence |
|---|---|
| Installed lists loaded Java extensions (Burp MCP Server, JWT Editor, JSON Web Tokens, Decompressor) with columns Loaded / Type / Name / AI enabled / AI credits used / System impact / Auto-reload, a Search field, Add/Remove/Up/Down buttons and a "Total estimated system impact: Medium" bar | `shots/01` |
| Add opens "Load Burp extension": Extension type dropdown, Extension file (.jar) field with Select file button, "Reload extension automatically when file changes" checkbox, Standard output and Standard error radio groups (console / save to file / Show in UI) | `shots/02` |
| Loading the demo jar succeeds in-dialog: "The extension loaded successfully" with Output lines "DemoExtension initializing: registering Proxy handlers" / "DemoExtension ready (ProxyRequestHandler + ProxyResponseHandler)" and an Errors tab | `shots/03` |
| Details for the loaded demo extension: Name demo-ext.jar, Extension type Java, Filename (typed path), Proxy request handlers 1, Proxy response handlers 1 | `shots/04` |
| BApp Store is a searchable online catalogue (Filter, Name/Author/Rating/Popularity/Installed/Last updated) with a detail pane (description, stars, Version, Updated, Source link, Estimated system impact breakdown, Reinstall, Submit rating) | `shots/05` |
| APIs is a browsable tree (BurpExtension, MontoyaApi, ai, bambda, burpsuite, proxy, repeater, scanner, websocket, …) with a source viewer and "Download starter project" | `shots/06` |
| Custom scan checks is a managed library: New/Import buttons, Name/Author/Tags table, empty-state panel | `shots/07` |
| Bambda library: New/Import, filter summary, Name/Function/Location/Date table, empty-state panel with New script | `shots/08` |
| Extensions settings opens Settings → Extensions → Core extension settings (Startup behavior, Load behavior, Java environment, Python environment (Jython), Ruby environment (JRuby)) | `shots/09` |

## WebProbe observations

Sub-tabs mirror Burp's set. The Installed heading reads
"WebProbe extensions" with intro text naming the JSON-lines
process API (`docs/extensions.md`) and Montoya .jar
extensions through the sidecar JVM.

| Claim | Evidence |
|---|---|
| Installed table columns are Loaded / Type / Name / Hooks, with Add/Remove/Up/Down and "Total estimated system impact: None" when empty; no Search field was observed | `shots/10` |
| Add opens "Load extension": type radios WebProbe (process) / Java (Montoya API, sidecar JVM); process mode shows a Command field (prefilled `python3 -I extensions/examples/marker_reflection.py`), Java mode an "Extension file (.jar)" field | `shots/11`, `shots/12` |
| Loading the same demo jar shows "Loading..." then closes itself; the row appears as "Montoya bridge (demo-ext.jar)", Type Java, Hooks "Montoya HTTP + Proxy handlers (sidecar JVM)", impact becomes Low | `shots/13` (loading), row in `shots/14` |
| Details pane: Extension loaded Yes, Name, Status Running, Hooks registered, Source (Java + typed path), Runtime (java (available)); Output (row selected) shows the load/remove/reload lines ending "Extension loaded: Montoya bridge (demo-ext.jar) (Java /tmp/wq-ext/app/sidecar/demo-ext/demo-ext.jar)" | `shots/14`, `shots/15` |
| BApp Store is a local catalogue ("Customize WebProbe with extensions"): Name / Type / Requires / Detail rows for Marker reflection (example), Security headers review and Montoya demo (Java), each with Install; intro states Burp .jar extensions load through Installed > Add > Java | `shots/16` |
| APIs is two plain paragraphs (JSON-lines API v1, Montoya sidecar, Rust ProxyHooks); no tree, source viewer or download | `shots/17` |
| Custom scan checks has BChecks (File + Load, "No BChecks loaded.") and Bambdas explanatory sections; no library table | `shots/18` |
| Bambda library: typed creators (New filter / New custom column / New passive scan check / New active scan check), Reload library with "0 saved scripts", .bamba import path field, library at /root/.local/share/webprobe/bambda-library | `shots/19` |
| Extensions settings shows one line: "Java runtime for extensions: sidecar JVM against /opt/BurpSuite/burpsuite.jar" | `shots/20` |

## Comparison

Matches (same observed behaviour both tools): identical
sub-tab set (Installed / BApp Store / APIs / Custom scan
checks / Bambda library / Extensions settings);
Details/Output/Errors panes under Installed; Add/Remove/
Up/Down buttons; a total-impact line; the same demo jar
loads successfully in both tools and registers proxy
handlers in both (Burp output lines; WebProbe Hooks
column + Output line); Java is the default/selectable
extension type for .jar loading in both.

Divergences — each filed separately as an owner decision
(match Burp or keep WebProbe's behaviour as an intended
difference):

1. Add dialog (#1002): Burp offers output routing,
   auto-reload and an in-dialog success screen; WebProbe's
   form is minimal and closes on success.
2. Installed columns (#1003): AI/system-impact/auto-reload
   columns and a Search field (Burp) vs Hooks column
   (WebProbe).
3. Details schema (#1004): provider/handler counts (Burp)
   vs status/hooks/runtime (WebProbe).
4. BApp Store (#1005): online catalogue with ratings and
   detail pane (Burp) vs three-item local catalogue
   (WebProbe).
5. APIs tab (#1006): browsable API source tree + starter
   project download (Burp) vs plain text (WebProbe).
6. Custom scan checks (#1007): managed library table with
   New/Import (Burp) vs BChecks file-load sections
   (WebProbe).
7. Bambda library (#1008): single New + Import + table
   (Burp) vs four typed creators + import field
   (WebProbe).
8. Extensions settings (#1009): full settings sections
   (Burp) vs one-line runtime note (WebProbe).

Not driven: WebProbe process-type extension load (dialog
observed only), BApp Store *Install* from the catalogue in
either tool, Burp auto-reload behaviour, extension suite
tabs' window placement (tracked separately from the
scorecard pass), Bambda script creation/compile in either
tool, custom scan check creation/import flows.

## Gaps filed

- #1002 — Add-extension dialog surface differs (owner
  decision).
- #1003 — Installed table columns differ (owner decision).
- #1004 — Details pane schema differs (owner decision).
- #1005 — BApp Store differs (owner decision).
- #1006 — APIs tab differs (owner decision).
- #1007 — Custom scan checks surface differs (owner
  decision).
- #1008 — Bambda library affordances differ (owner
  decision).
- #1009 — Extensions settings surface differs (owner
  decision).

## Evidence index

- `shots/01` Burp Installed list (four loaded extensions).
- `shots/02` Burp Load Burp extension dialog.
- `shots/03` Burp in-dialog load success + output.
- `shots/04` Burp Details for demo-ext.jar.
- `shots/05` Burp BApp Store (Decompressor detail).
- `shots/06` Burp APIs tree + source viewer.
- `shots/07` Burp Custom scan checks (empty library).
- `shots/08` Burp Bambda library (empty).
- `shots/09` Burp Core extension settings.
- `shots/10` WebProbe Installed (empty).
- `shots/11` WebProbe Load extension dialog (process type).
- `shots/12` WebProbe Load extension dialog (Java type).
- `shots/13` WebProbe loading state.
- `shots/14` WebProbe Details for loaded demo extension.
- `shots/15` WebProbe Output for loaded demo extension.
- `shots/16` WebProbe BApp Store (local catalogue).
- `shots/17` WebProbe APIs (plain text).
- `shots/18` WebProbe Custom scan checks sections.
- `shots/19` WebProbe Bambda library.
- `shots/20` WebProbe Extensions settings (one line).
