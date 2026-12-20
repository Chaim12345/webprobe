# Comparer: previous/next difference and selection on add (2026-12-09)

Burp side: `/var/tmp/r19/burp-comparer-observed.txt` notes, Burp Suite Professional 2026.7.3:
each pane of the word/byte compare window has previous/next arrows that move to the
previous/next difference; Sync views is off by default. Items sent to Comparer are
selected so the pair is ready to compare (item 1 in list 1, item 2 in list 2).

WebProbe, QA app on :97 driven with egui-mcp (two 400-line files differing at lines 30, 210, 380):

- `cmp-words2.png`: the window opens on the first lines; each pane shows the arrows, previous disabled.
- `cmp-next2.png`: next twice on the left pane scrolls it to line 210 and underlines that difference; the right pane does not move (Sync views off).
- `cmp-sync.png`: with Sync views on, next three times on the right pane brings both panes to line 380; next is disabled on the last difference.
