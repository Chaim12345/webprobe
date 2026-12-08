# Repeater section in project-options export/import (#805) — live proof

Driven through rerun's in-process `egui_mcp` on a `--features mcp` build
(temp project, Xvfb `:95`), same method as
`qa/egui-mcp-drive-2026-12-07/`.

## Export

Project → Project file… → **Save project options** writes a top-level
`repeater` section next to `proxy`/`http`/`target`, in Burp's key names
and shapes (as captured live in `qa/burp-comparison-2026-12-07/`):

```json
{
  "allow_http2_alpn_override": false,
  "enforce_protocol_in_redirections": false,
  "follow_redirections": "never",
  "normalize_line_endings": true,
  "process_cookies_in_redirections": false,
  "strip_connection_header_over_http2": true
}
```

(`shots/01`, `shots/02`.)

## Import

The saved file was edited to `follow_redirections: "always"`,
`process_cookies_in_redirections: true`,
`normalize_line_endings: false` (`options-as-loaded.json`, exactly the
file that was loaded) and re-imported with **Load project options**.
The Repeater settings menu then shows the imported state
(`shots/03`, `shots/04`):

- “Process cookies in redirections” checked.
- Follow redirections submenu: **• Always** selected.

## Scope notes

- Wired into the desktop Project options Save/Load (`app/src/tools.rs`).
  The extension API (`ext_calls`) and `--config-file` startup paths do
  not carry the section yet; they keep their current sections.
- Burp keys with no WebProbe counterpart (`enable_http1_keep_alive`,
  `enable_http2_connection_reuse`, `streaming_response_timeout_millis`,
  `unpack_gzip_deflate`, `update_content_length`) are noted as
  unsupported on import, like `streaming_responses`.
- Only `follow_redirections: "never"` is confirmed from a live Burp
  export; the other follow values are exported in snake_case and
  imported under the common spellings (see `RepeaterFollow`).

## Tests

- Engine: export/import round-trip, live-Burp section shape, follow
  spellings + bad values + both section locations.
- App: `options_snapshot_round_trips_into_state`.
- Full bin suite, clippy `-D warnings`, ADR 0002 arch gate: green.
