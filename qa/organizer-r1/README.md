# Organizer — send-to-organizer, collections, status and notes (part of #605)

Evidence slice for the Organizer tab, next in the agreed parity
order after Decoder (#929). Both tools are driven live: an
HTTP request is sent to Organizer in each tool, then status,
note, collection creation, move, About text and Share are
exercised on inputs that are identical where the comparison
needs them: the note text, the status values chosen, the
collection name and the About text are the same literals in
both tools. The carried requests differ per tool
(`case=alpha` sent via the proxy history in WebProbe,
`case=beta` sent verbatim from Repeater in Burp; see the
probe table). Screenshots are
client-area crops with the main-window title/licence row
removed; no decompile-derived material and no Burp-internal
identifiers beyond observed UI text.

## Probes (literal as typed)

| # | Input | Where typed |
|---|---|---|
| A | Request `POST /org-probe?case=alpha`, Host `127.0.0.1:18765`, `Content-Type: application/x-www-form-urlencoded`, body `org=alpha` (sent via the proxy history; displayed in WebProbe in proxy form) | WebProbe item 1 |
| B | Request (verbatim): `POST /org-probe?case=beta HTTP/1.1`, `Host: 127.0.0.1:18765`, `Content-Type: application/x-www-form-urlencoded`, `Content-Length: 8`, `Connection: close`, body `org=beta` — sent from Repeater with "Send to Organizer" | Burp items 1 and 2 |
| C | `organizer probe note A` | Notes field of the carried item, both tools |
| D | `org-probe-coll` | Inline rename of the new collection, both tools |
| E | `Collection for the organizer parity probe.` | Collection About editor, both tools |
| F | Status `Postponed` chosen for Burp item 2; status `In progress` chosen for the WebProbe item | Status menu, both tools |

Each tool carried two items through Organizer: one item was
taken through status + note + move to collection, and a second
item was used for the status-change probe. Item counts are
therefore matched (2 per tool).

## Burp observations

Layout: Collections rail (Search, Inbox, collections, "+ New"
button) on the left; the selected collection or Inbox on the
right with About/Contents tabs for collections and a Contents
tab for the Inbox. Selecting an item shows Request/Response
panes and a Notes pane below the table.

| Claim | Evidence |
|---|---|
| Item sent from Repeater appears in the Inbox with status `New` (item 2, `POST /org-probe`, query `case=beta`, param count 2, status code 200) | `shots/08` |
| The carried item (item 1) shows status `In progress`, the note text `organizer probe note A` in the Notes pane, and the full request/response below the table | `shots/01` |
| Choosing `Postponed` in the status menu changes item 2's status cell to `Postponed` | `shots/09`, `shots/10` |
| "+ New" creates a collection with inline-editable default name `New collection` in the rail | `shots/02` |
| The item can be moved into the renamed collection `org-probe-coll`; its Contents table lists the item with status `In progress` | `shots/04` |
| The collection About tab shows the typed description `Collection for the organizer parity probe.` under a rich-text toolbar (style dropdown `Normal text`, B/I/U, list and link buttons) | `shots/05` |
| Share offers to encrypt and upload via a confirm dialog (Confirm not clicked; no upload performed): "Share org-probe-coll? This action will encrypt and upload this collection. A shareable link will be generated and copied to the clipboard…" | `shots/06` |
| Rail context menu on a collection: Create collection, Rename collection, Duplicate collection, Share collection, Delete collection | `shots/07` |
| Item context menu includes Move to…, Copy to…, Add notes, Status, Highlight, Delete item, Add to scope, scan entries, Send to Intruder/Repeater/Sequencer/Comparer/Organizer, Open response in browser, Request in browser, Copy URL, Copy as curl command (bash), Export as CSV | `shots/03` |
| Status menu lists five values: New, In progress, Postponed, Done, Ignored | `shots/09` |

## WebProbe observations

Layout mirrors Burp: Collections rail with Search, Inbox and
collections plus a "+ New" button; About/Contents tabs for
collections, Contents for the Inbox. Selecting an item shows
a Notes field and Request/Response panes below the table.

| Claim | Evidence |
|---|---|
| Item sent from the proxy history appears in the Inbox (item 1, `POST /org-probe?case=alpha`); a second send of the same request is also in the collection with status `New` | `shots/11`, `shots/15` |
| The carried item shows status `In progress` and the note text `organizer probe note A` in the Notes field, with request and response panes below | `shots/11` |
| Status submenu lists the same five values: New, In progress, Postponed, Done, Ignored | `shots/12` |
| Item context menu has four submenus: Status, Highlight, Move to collection, Copy to collection | `shots/13` |
| "+ New" creates a collection with inline-editable default name `New collection`; the empty collection shows "New collection is empty / Move or copy messages to this collection from the inbox." | `shots/14` |
| Item 1 moved to `org-probe-coll` is listed in the collection Contents with its status `In progress` and its note `organizer probe note A` preserved; item 2 lists alongside it with status `New` | `shots/15` |
| The collection About tab shows the typed description `Collection for the organizer parity probe.` in a plain multiline editor (no toolbar) | `shots/16` |
| Share opens a "Share collection" modal showing the collection as JSON export text (description and items with request text) with Close and Copy to clipboard buttons | `shots/17` |
| Rail context menu on a collection: Create collection, Rename collection, Duplicate collection, Delete collection | `shots/19` |
| Delete collection asks "Are you sure you want to delete this collection? Its items move to the Inbox." with Cancel/Delete | `shots/18` |

## Comparison

Matches (same observed behaviour both tools): request sent to
Organizer lands in the Inbox; status vocabulary is the same
five values; setting a status persists on the item; the same
note literal persists on the carried item; "+ New" creates a
collection with the inline-editable default name
`New collection`; renaming to the same literal name works;
moving an item into the collection works; the About
description literal is the same; the rail menu offers Create /
Rename / Duplicate / Delete collection.

Divergences — each filed separately as an owner decision
(match Burp or keep WebProbe's behaviour as an intended
difference):

1. Share transport (#930): Burp's Share confirm offers to
   encrypt and upload the collection and copy a shareable
   link to the clipboard (Confirm not clicked); WebProbe
   shows a plain JSON export in a modal. Burp's collection
   rail menu also carries "Share collection"; WebProbe's
   rail menu does not — its Share is the header button only.
2. Contents table columns (#931): Burp shows parsed metadata
   columns (#, Time, Status, Tool, Method, Host, Path, Query,
   Param count, Status code) in both Inbox and collection
   Contents; WebProbe shows #, Time, Item, Status, Notes in
   both.
3. Notes/About editors (#932): Burp shows a rich-text toolbar
   in both the Notes pane and the About editor; WebProbe uses
   a single-line Notes field and a plain multiline About
   editor.
4. Item context menu (#933): Burp's menu carries the full
   send-to/scan/copy/export set; WebProbe's menu is limited to
   Status, Highlight, Move to collection and Copy to
   collection submenus.

Not driven: Burp's Share Confirm (no upload performed),
Burp's delete-collection confirmation flow, highlight colour
behaviour, and the rail search/filter behaviour in either
tool.

## Gaps filed

- #930 — Share transport differs (owner decision: match Burp
  or keep WebProbe's).
- #931 — Contents table columns differ (owner decision).
- #932 — Notes/About editors differ (owner decision).
- #933 — Item context menu surface differs (owner decision).

## Evidence index

- `shots/01` Burp carried item view (status, note, request/response).
- `shots/02` Burp new collection inline rename.
- `shots/03` Burp item context menu.
- `shots/04` Burp collection Contents after move.
- `shots/05` Burp collection About with description.
- `shots/06` Burp Share confirm dialog.
- `shots/07` Burp collection rail menu.
- `shots/08` Burp Inbox with newly sent item (status New).
- `shots/09` Burp status menu (five values).
- `shots/10` Burp Inbox after setting Postponed.
- `shots/11` WebProbe carried item view (status, note, request/response).
- `shots/12` WebProbe status submenu.
- `shots/13` WebProbe item context menu.
- `shots/14` WebProbe new collection empty state.
- `shots/15` WebProbe collection Contents after moving item 1 (status and note preserved).
- `shots/16` WebProbe collection About with description.
- `shots/17` WebProbe Share modal (JSON export).
- `shots/18` WebProbe delete-collection confirmation.
- `shots/19` WebProbe collection rail menu.
