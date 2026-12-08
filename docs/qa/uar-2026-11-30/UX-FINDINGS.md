# WebProbe UI/UX findings — UAR 2026-11-30

Heuristic review of the live app, walking each screen as a Burp user and then as
a first-time user. Severity is about the cost to the user, not the size of the
change. Defect ids match `QA-REPORT.md` where the finding is a functional bug.

## What works well

- **Burp-shaped layout.** Tab row, tool sub-tabs, left/centre/right panes,
  Inspector on the right and the `Event log` / `All issues` dock at the bottom
  are where a Burp user expects them. Nothing has to be re-learned.
- **Honest disabled state.** Every command without a backend (`WebProbe
  Infiltrator`, `Rename`, `Open saved attack`, `Unpack compressed responses`,
  `Configure predefined payload lists`) is shown greyed, not hidden, and
  `Help` carries the same rule. MA7, M03.
- **Selection model.** Clicking a history row fills Request, Response and
  Inspector in one go, and the row highlight matches Burp's blue. H02.
- **Hand-offs.** `Ctrl+R`, `Ctrl+I` and the eight-item row menu do exactly what
  Burp's do, including `Send to Organizer` and `Save item`. H09-H12.
- **Empty states.** Empty tables say `no matching entries`; HTTP history is an
  exception: it distinguishes `No HTTP traffic captured yet` (with Open browser)
  from no matches for the current filters (with Show all history). The
  Collaborator tab explains what it is for and what is missing
  (`Collaborator server: not configured`) instead of showing an empty grid. CB01.
- **Filters.** The history filter dialog groups by request type, MIME type,
  search term and extension, with `Show all` / `Hide all` / `Revert changes`,
  and the quick `Search` box filters live. H07, H08.

## Findings

### 1. Sorting was invisible *and* dead (high — D-02, fixed)

The most common table gesture in Burp is clicking a column header. It did
nothing, and there was no other way to sort: no menu item, no shortcut, no
tooltip. A user concluded the table could not be sorted at all, and because
the same `table_body` draws every table, the loss was app-wide. Fixed by
hanging the column chooser on each header cell; the click now sorts and paints
the arrow. Still missing for full parity: Burp's third click state returns the
table to insertion order, WebProbe only toggles ascending/descending.

### 2. The Repeater result line did not answer "did it work?" (medium — D-05, fixed)

`556 bytes | 1 millis | HTTP/1.1` was what the user saw after `Send`; the
status code - the thing being tested - was only in the response pane. It now
reads `Done  HTTP/1.0 200 OK | 296 bytes | 1 millis | HTTP/1.1`, as Burp does.

### 3. Collaborator copies something you cannot see (medium — D-07, #383)

`Copy to clipboard` raises `Copied <payload>` as a toast that fades. The tab
never shows the payload, so a user cannot re-read it, compare it with a
previous one, or confirm what went into a request. Burp keeps it on screen
with the copy button beside it.

### 4. Sorting state is not announced (low — D-09, #385)

The arrow is painted but absent from the accessibility label, so the sorted
column is only conveyed visually.

### 5. Repeater tab affordances are quiet (low — D-06, #382)

Tab labels are `1..N` with a 9 px faint `x`. Burp's tabs are wider, show the
request name and a clearer close control. New users do not discover that
`+` makes a tab until they hover it.

### 6. Consistency: two ways to say the same thing

- The history filter is reached from `Filter settings` (a row above the table)
  and from the `Search` box (`Filter on`). Both are useful; the row is easy to
  miss because it looks like a table header.
- `All issues` in the status bar opens the Scanner, but the same data also
  lives in `Target > Issues` and in `Dashboard > Issues`. Three doors is fine
  for parity, but the labels do not tell you they are the same thing.

### 7. Reopening Settings shows a stale, filtered list (low — D-10, #386)

After searching `hotkey` and closing the window, `WebProbe > Settings` reopens
with the search box still holding `hotkey` and only the Hotkeys category in the
tree. The text explains it, but the empty list looks like missing settings.
Burp opens Settings fresh every time.

### 8. Density and theme behave as advertised (no action)

`S09` and `S10` confirm light/dark and compact/comfortable switch the whole
window immediately, including tables and panes, and revert cleanly.

## Suggested order of work

1. ~~D-02 (sorting)~~ and ~~D-05 (status in the result line)~~ - fixed in this
   branch.
2. D-07 (show the Collaborator payload) - one label beside the copy button.
3. D-10 (reset the Settings search on open), then D-06/D-08/D-09 - polish
   and accessibility.
