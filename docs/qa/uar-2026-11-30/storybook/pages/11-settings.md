# 11 Settings

**Purpose.** One window for every preference, reachable from the menu bar.

**Entry points.** `WebProbe > Settings`, `WebProbe > Configuration library`,
gear icon in the top-right.

**States.** 18 pages captured: `settings--appearance.png`, `--hotkeys.png`,
`--proxy.png`, `--scope.png`, `--repeater.png`, `--intruder.png`, `--comparer.png`,
`--sequencer.png`, `--collaborator.png`, `--connections.png`, `--extensions.png`,
`--sessions.png`, `--tasks.png`, `--project-file.png`, `--configuration-library.png`,
plus `settings-window.png`.

**Controls.**
| Control | Behaviour | Test |
|---|---|---|
| Category list | Switches page | inventory |
| `Search` box | Should filter the list | S08 (fails, D-03) |
| Hotkey row `Clear` / `Reset` | Unbind / restore default | S11 |
| Appearance theme/density | Applies immediately | S09, S10 |

**Stories.** US-037, US-040, US-006.
