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
| Links, Selected text, Row under the pointer, Alternate rows, Editor and field background | More colour overrides, each with its own check box. |
| Issue severity colours | High, Medium, Low and Information colours, used in the issue lists, dashboards and counters. |
| Message syntax colours | Request/status line, header names, header values, parameter names, parameter values and quoted strings in the message editors. |
| Square corners | Draws widgets and windows without rounded corners. |
| Corner radius | Rounding of widgets in pixels (0 to 16); windows and menus get twice as much. |
| Border width | Multiplies every border and outline width (0 to 4x). |
| Spacing | Multiplies the gaps between widgets and the padding inside buttons (0.5 to 2x). |
| Scroll bar width, Scroll bars float over the content | Wider or narrower scroll bars, or bars that overlay the content instead of taking a gutter. |
| Shadows under windows and menus | Turns drop shadows off. |
| Animations | Turns expand, collapse and fade animations off. |
| Tooltip delay | Seconds before a tooltip shows (0 to 3). |
| Blinking text cursor, Text cursor width | Text cursor style. |
| Selected tab underline | Thickness of the selected tab's underline (0 hides it), in the tool row and every sub-tab strip. |
| Selected tab label in the accent colour | Draws the selected tab's name in the accent colour as well. |
| Tab names | Renames tool tabs in the tab row and its overflow menu; blank keeps the default name. |
| Tool bar | Hides the WebProbe AI button, Settings, Search, Command palette or Browser buttons. |
| Hide the status bar | Removes the status bar altogether. |
| Shade alternate table rows | Turns row striping on or off in every table, HTTP history included. |
| Message editor font size | Scales the monospace font of the message editors, hex view and line numbers (0.7x to 2x). |
| Open on | The tool tab shown at start. `WEBPROBE_TAB` still wins in scripted runs. |
| Shown in the tab row | Hides tool tabs you don't use. A hidden tab is still reachable from the command palette (Ctrl+K). One tab always stays shown. |
| Status bar | Chooses which status bar items show: Event log, All issues, Proxy, Scan, Memory. |
| Theme file | Export writes the palette, accent, all colours (severity and syntax included), corner style and shape-and-motion settings to a `webprobe-theme` JSON file; Import reads one back, so a team can share a look. |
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
