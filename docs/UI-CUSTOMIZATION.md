# Customizing the interface

Settings > User interface > Appearance holds everything below. The choices
are user settings, saved to `ui.json` next to `hotkeys.json`
(`$WEBPROBE_CONFIG_DIR`, else `$XDG_CONFIG_HOME/webprobe/`, else
`~/.config/webprobe/`). Starting with
`--use-defaults` (`WEBPROBE_USE_DEFAULTS`) ignores the file. Palette, density
and font size stay project settings, as before.

`ui.json` also remembers the folder a save or export last went to
(`last_save_dir`), where the next one starts. Without one, saves start in the
open project file's folder, else Documents, else Downloads, else the home
folder. "Reset all customizations" keeps it.

Font size (Settings > User interface > Appearance, 0.85x to 1.4x) is applied
as the interface zoom, so it scales everything: all text, icons, table rows
and spacing. It multiplies your own keyboard zoom (Ctrl+Plus, Ctrl+Minus);
Ctrl+0 returns to the font size alone. The table, message editor and
per-style sizes below scale on top of it.

| Setting | What it does |
| --- | --- |
| Accent | Replaces Burp's orange on primary buttons, selected-tab underlines, links and active widgets. Severity colours are kept. |
| Background, Text, Borders, Selection, Table headers | Override the palette's colours. Each has a check box; unticked keeps the palette's. Buttons, fields and check boxes take shades of the chosen background so they stay readable. |
| Links, Selected text, Row under the pointer, Alternate rows, Editor and field background | More colour overrides, each with its own check box. |
| Issue severity colours | High, Medium, Low and Information colours, used in the issue lists, dashboards and counters. |
| Message syntax colours | Request/status line, header names, header values, parameter names, parameter values, quoted strings, tags and selectors, keywords, and comments in the message editors. Bodies are coloured by their type: JSON, XML, HTML, JavaScript, CSS, forms, multipart, server-sent events and GraphQL. An editor colours requests of up to 64 KB. |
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
| Shown in the tab row | Hides tool tabs you don't use. A hidden tab is still reachable from the command palette (Ctrl+Shift+K). One tab always stays shown. |
| Status bar | Chooses which status bar items show: Event log, All issues, Proxy, Scan, Memory. |
| Theme file | Export writes the palette, accent, all colours (severity, syntax and the More colours group included), corner style, shape, motion and controls settings and text sizes to a `webprobe-theme` JSON file; Import reads one back, so a team can share a look. |
| Hints and captions, Secondary labels | Colours of the dimmest text (hints, captions) and of secondary labels and section headings. |
| Menu bar and status bar | Background of the menu bar and the status bar. |
| Success, Warnings, Errors | Colours of success, warning and error messages, notifications and states ("held", "not listening", compile errors). Severity colours are separate. |
| Windows and menus | Background of floating windows, menus and pop-ups. |
| Buttons and controls, Control under the pointer | Fill of buttons, check boxes and fields at rest and under the pointer. |
| Text cursor | Colour of the text cursor. |
| Line numbers, Line number rule, Search matches | Message editor line numbers, the rule beside them and the search match highlight. |
| Tab under the pointer | Shade of a tool tab or sub-tab under the pointer. |
| Reset these colours | Clears the colours in the More colours group only. |
| Hand pointer over buttons and links | Shows a pointing hand over clickable controls. |
| Frames around buttons | Off draws buttons as plain text until the pointer is over them. |
| Fill sliders up to the handle | Fills a slider's track from its start to the handle. |
| Smooth scrolling | Off makes the mouse wheel and jumps scroll instantly. |
| Check box size | Size of check boxes and radio buttons (10 to 28 px). |
| Indent of nested items | Indentation of trees and collapsing sections (0 to 40 px). |
| Hover growth | How many pixels a control grows under the pointer (0 to 4). |
| Panel edge grab width | How close to a panel edge a drag resizes the panel (1 to 16 px). |
| Text sizes: Headings, Small text, Buttons | Scale headings, small text and button labels separately (0.7x to 2x), on top of the font size setting. |
| New message editors: Open in | The view a new message editor starts in: Pretty, Raw or Hex. Editors already open keep theirs. |
| Wrap long lines, Show non-printing characters, Case-sensitive search | How a new message editor starts; each editor's own toggles still change it. |
| Tab text size, Tab padding, Tab row height | Size of the tool tab labels (9 to 20 px), the space either side of them (2 to 30 px) and the height of the tab row (24 to 64 px). |
| Shade the tab under the pointer | Turns the tool tab hover shade off. |
| Selected tab marked along the top | Draws the selected tab's underline along its top edge, in the tool row and every sub-tab strip. |
| Tab names in capitals | Shows tool tab names in capitals. |
| Status bar under the tool tabs | Moves the status bar from the bottom of the window to just below the tool tabs. |
| Clock | Shows the local time (hours and minutes) at the right end of the status bar. |
| Status bar height | Height of the status bar (20 to 60 px). |
| Title | The project title in the menu bar; `{project}` is replaced by the project's name and an empty title hides it. |
| Title bar actions | Your own buttons at the right of the menu bar, in your order: any command that can have a hotkey, and separators (at most 20). Those without room are in a "»" menu at the end. |
| Margin around the tools | Space between the window edges and the tool area (0 to 40 px). |
| Target site map Inspector open at start | Whether the Target site map's Inspector starts open. |
| Show notifications | Off stops pop-up notifications; errors still show. |
| Corner | The corner notifications pop up in. |
| Shown for, At most | Seconds a notification stays (1 to 60) and how many show at once (1 to 10). |
| Cell text size, Header text size | Text size of table cells and table headers (9 to 20 px). |
| Shade the row under the pointer | Turns the hover shade of table rows off. |
| Lines between header cells | Hides the column dividers in table headers; they still show under the pointer for resizing. |
| Times | Format of time columns on screen (HTTP history, Logger, Organizer, the task audit log, cookie expiry in Sessions): Burp's, ISO, 12-hour or time only. Exports keep Burp's format. Times on screen are the machine's local time; where the zone cannot be read they are UTC and say so. |
| Reset buttons per group | Shape, motion and controls, text sizes, editor defaults, tab row, status bar, notifications and tables each have their own reset button. |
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
