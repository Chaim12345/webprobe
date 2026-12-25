# Clickbandit: Burp against WebProbe

Written 2026-12-25 for #2148 (part of #1710).

**How sure this is.** The Burp side is PortSwigger's public documentation of
Burp Clickbandit; no code or text of Burp's was read or used, and Burp's tool
was not run for this. The WebProbe side was run in Chromium against a page on
the loopback address.

| What Burp's documentation describes | WebProbe |
|---|---|
| A menu item that gives a script to paste into the browser's console on the target page | Present: WebProbe > WebProbe Clickbandit, "Copy script" and "Save script"; `webprobe-headless clickbandit` |
| Record mode: clicks are recorded | Present |
| "Disable click actions": record without the page acting on the click | Present, on by default |
| Sandbox the frame, against frame-busting scripts | Present, with the permissions to tick. `allow-top-navigation` is not offered |
| Review mode: transparency | Present (slider) |
| Review mode: zoom in and out | Present (20% to 300%) |
| Review mode: move the decoy with the arrow keys | Present; Shift moves ten times as far |
| Several clicks in a row | Present: the page goes on to the next click when the frame takes the focus |
| Save the proof of concept as one HTML file | Present; no outside resources |
| Says when the target cannot be framed | Present, in the window (from the history, nothing sent) and in the script: `X-Frame-Options`, `frame-ancestors` |
| Offered from the clickjacking issue | Present: a button on both clickjacking issues |

## Differences

- WebProbe does not run the script in the browser it launches: that browser
  has no channel for it. The user pastes the script.
- The script is WebProbe's own, so the look of the bar and of the saved page
  is not Burp's.
- The decoy's text can be changed in the review.

## Not compared

Burp's tool was not run side by side, so how the two differ on pages that
scroll, on pages with their own content security policy, and in browsers other
than Chromium is not known.
