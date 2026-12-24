# UI gap round, 2026-12-22

A control-by-control comparison of Burp Suite Professional 2026.11.3 with
WebProbe (`parity/2026-11-17`): the menu bar, every main tab and nested
sub-tab, right-click menus, every Settings page and the New scan / New live
task dialogs. It goes deeper than `qa/r19-2026-12-10`, which read each tab's
default view only.

| File | What it is |
|---|---|
| `DeepInventory.java` | A purpose-built Montoya extension (not a BApp). It walks Burp's own Swing tree and writes text: sub-tabs, buttons with tooltips, check boxes, radios, combo options, table columns, menus. Right-click menus are opened with a real mouse click (`java.awt.Robot`), including Burp's custom popups and their submenus. No class names are written. |
| `burp-2026.11.3-inventory.txt` | Its output. The explanatory paragraphs Burp shows on its pages are left out (text only, labels and controls; no images). |
| `../../scripts/uar/inventory.py` | The same walk over WebProbe, through the accessibility tree and the egui MCP server. |
| `webprobe-inventory.txt` | Its output. |
| `compare.py` | Looks every Burp control up in WebProbe: same area, elsewhere, similar name, not found. |
| `GAPS.md` | The result. |
| `triage.rules` | A verdict for each control that has no exact match: present, missing, not planned or not a control. |
| `triage.py` | Applies the rules to `GAPS.md` and fails when a row has no verdict. |
| `TRIAGE.md` | The result, row by row (2026-12-24). The missing ones are task UG-19. |

## How it was run

- Burp: a private Xvfb display, an isolated home directory, a new temporary
  project, a loopback listener on port 6570, ten requests through it to a
  local origin (`scripts/uar/backend.py`). The first request was also sent to
  Repeater, Intruder, Comparer, Decoder and Organizer, so those tabs show
  their full view.
- WebProbe: `scripts/uar/up.sh` (private display, own D-Bus session, port
  6566), the same ten requests.

## Limits

- A control is matched by its text. A WebProbe control that does the same
  under a different name is listed as "similar" or "not found" and needs a
  person's eye.
- Only what a fresh project with ten requests shows was walked: no running
  scan, no intercepted message, no WebSocket traffic, no loaded extension.
- Burp tables whose right-click menu did not open (Target scope, issue
  definitions, Match and replace, Comparer, BApp Store) are marked in the
  inventory as "no context menu".
- WebProbe's icon-only buttons expose their icon glyph, not a name, to
  accessibility clients, so they cannot be matched (a finding of its own).
