# Customizing the interface

Settings > User interface > Appearance holds everything below. The choices
are user settings, saved to `ui.json` next to `hotkeys.json`
(`$XDG_CONFIG_HOME/webprobe/`, else `~/.config/webprobe/`). Starting with
`--use-defaults` (`WEBPROBE_USE_DEFAULTS`) ignores the file. Palette, density
and font size stay project settings, as before.

| Setting | What it does |
| --- | --- |
| Accent | Replaces Burp's orange on primary buttons, selected-tab underlines, links and active widgets. Severity colours are kept. |
| Background, Text, Borders, Selection, Table headers | Override the palette's colours. Each has a check box; unticked keeps the palette's. Buttons, fields and check boxes take shades of the chosen background so they stay readable. |
| Square corners | Draws widgets and windows without rounded corners. |
| Shade alternate table rows | Turns row striping on or off in every table, HTTP history included. |
| Message editor font size | Scales the monospace font of the message editors, hex view and line numbers (0.7x to 2x). |
| Open on | The tool tab shown at start. `WEBPROBE_TAB` still wins in scripted runs. |
| Shown in the tab row | Hides tool tabs you don't use. A hidden tab is still reachable from the command palette (Ctrl+K). One tab always stays shown. |
| Status bar | Chooses which status bar items show: Event log, All issues, Proxy, Scan, Memory. |
| Theme file | Export writes the palette, accent, colours and corner style to a `webprobe-theme` JSON file; Import reads one back, so a team can share a look. |
| Reset all customizations | Returns every setting on this list to its default. |

A theme file looks like this:

```json
{
  "kind": "webprobe-theme",
  "palette": "dark",
  "accent": "#2F80ED",
  "colors": { "background": "#1E2430", "text": "#E6EDF3" },
  "square_corners": true
}
```

The headless binaries have no interface, so these settings only affect the
desktop app.
