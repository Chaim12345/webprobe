# WebProbe Clickbandit

**WebProbe > WebProbe Clickbandit** makes a clickjacking proof of concept by
recording clicks. The menu item was shown disabled before.

The window gives a script. You run it in the console of the target page, in
your own browser:

1. **Record.** Click what the victim is to click, in order. With "Stop clicks
   from acting on the page" on (the default), the page does not get the
   clicks, so nothing is deleted or bought while you record.
2. **Review.** The page is shown in a frame under a decoy button. Set the
   transparency of the target, the zoom, the position of the decoy (buttons or
   the arrow keys) and its text, and step through the clicks.
3. **Save as HTML.** One file. It needs nothing but the target page itself: no
   script, style or picture from anywhere else.

**Sandbox the frame** gives the frame a `sandbox` attribute, which stops a
page's frame-busting script. The permissions are yours to tick; the one that
lets a page leave its frame is not offered.

**When the target cannot be framed.** The window reads the newest response for
an address from the history and says whether `X-Frame-Options` or a
`frame-ancestors` policy stops other sites from framing it, and which header
it is. The script says the same in the browser. Nothing is sent from WebProbe
for this.

The issues "Frameable response (potential Clickjacking)" and "Content security
policy: allows clickjacking" have a button that opens the window for their
page.

`webprobe-headless clickbandit` prints the same script, and
`clickbandit --check FILE` reads a saved response
(`docs/HEADLESS-API.md`).

**Limits.** The script asks for the page's own address once more, to read its
headers. A click that loads another page ends the recording, unless clicks are
stopped from acting. Clicks are replayed at the place they were made: a page
that looks different in the victim's browser (another window width, other
content) needs its own recording. A page scrolled sideways is not supported.
The proof of concept cannot see a click inside the frame; it goes on to the
next click when the frame takes the focus.

Use it only on targets you are allowed to test.
