# Part B, WebProbe side, desktop build 68e59241 on a private X display

Status "pass" means the pass criterion in workflows.md was met in WebProbe. It becomes "match" only where the Burp side has evidence.

| Id | WebProbe | Seen |
|---|---|---|
| TG-1 | pass | tree lists the hosts; opening a node shows its files and the requests |
| TG-2 | partial | status, MIME, extension, annotation, in-scope and host/path filters work; the site map filter has no search term over request and response content (typing response text emptied the view) |
| TG-3 | pass | Add to scope and Remove from scope on a path gave an include and an exclude rule. In simple mode the URL field of a scope rule is about 20 px wide, so only "htt" can be read |
| TG-4 | pass | rule with protocol, host, port and file; with drop out-of-scope on, /search went through and /admin was answered by the proxy. Rules made in simple mode are not shown in advanced mode |
| TG-5 | pass | Compare site maps: against a loopback project file it listed 1 added, 5 deleted, 1 unmodified; against a re-request in a session context 1 modified, 5 unmodified. In the re-request mode "Length 2" is the body length only while "Length 1" is the whole response. |
| TG-6 | pass | content discovery found /admin/ and /hidden/ on a planted server |
| TG-7 | pass | Find comments, Find scripts and Find references returned the planted items |
| TG-8 | pass | Site map host 127.0.0.1:18792 > Issues > Report issues wrote an HTML report naming only that host (30 host references, no other host or port). Selecting one issue and reporting it also wrote only that issue. |
| PX-1 | pass | edited request reached the origin (response shows the edit); dropped request gave the client no answer |
| PX-2 | pass | response interception turned on in settings; edited body reached the client. No "intercept response to this request" item on the held request (the held-item menu only copies) |
| PX-3 | pass | text search left 1 of 7 rows; URL header sorts |
| PX-4 | pass | response body rule changed the body the client got |
| PX-7 | pass | highlight stayed on the row; Send to Repeater opened a tab with the same request |
| PX-5 | pass | headless run with two listeners: both answered (listeners table also in Proxy settings; not driven in the window) |
| PX-6 | pass | held WebSocket messages in both directions; edited text reached the server |
| PX-8 | pass | the toolbar globe opened a browser through the proxy and its request is in history |
| IN-1 | pass | sniper with 3 payloads: 4 rows (baseline + 3); Length sorts |
| IN-2 | pass | Cluster bomb with a 3-item list and a numbers payload: 12 attack requests plus the baseline, every combination once. |
| IN-3 | pass | Numbers payload from 5 to 11 step 2 generated 5, 7, 9, 11. Brute forcer not run; it and the other Burp payload types are listed in the type menu. |
| IN-4 | pass | prefix rule applied; "<" sent as %3c |
| IN-5 | pass | Grep match "bb" flagged the four rows with bb; regex grep extract filled a column with the echoed b value. |
| IN-6 | partial | Per-attack pool (1 concurrent, 1500 ms delay); Pause held at 6 of 13 and Resume finished. There is no shared resource pool to assign the attack to ("This attack uses its own pool"), and automatic retries are switched off. |
| IN-7 | pass | Save as CSV wrote every row |
| RP-1 | pass | edited, resent, "<" returned the earlier request and response |
| RP-2 | pass | Edited a query parameter value in the Inspector and applied it; the raw request line changed to the new value. Headers not edited. |
| RP-3 | pass | Changed the target in the target dialog to a loopback TLS server and toggled Inspector protocol; the server logged HTTP/1.1 and then HTTP/2.0 for the same tab. |
| RP-4 | pass | Follow redirection button followed a 302 by hand (Referer added, cookie kept); with Follow redirections = Always the send ended on the 200 and said "followed 1 redirection". |
| RP-5 | pass | Two tabs in a group, Send group (parallel) over one HTTP/2 connection: of 7 sends the server saw the two requests 0.6 to 2 ms apart in 6, 15 ms apart in the first. Sequence modes not run; packet layout not captured. |
| RP-6 | pass | renamed, dragged to reorder, closed, reopened with "Reopen closed tab" |
| RP-7 | pass | on a connection Repeater opened itself the reply frame is listed; on a proxied connection sent to Repeater only the sent line was listed |
| DE-1 | pass | URL, HTML and Base64 encode round trip; html-decode reads numeric references |
| DE-2 | pass | each operation adds a pane below |
| DE-3 | pass | two clicks recover the plain text of a Base64-then-URL value, one layer per click |
| DE-4 | pass | SHA-256 equals sha256sum of the same bytes |
| DE-5 | partial | edited byte 00 kept through the Text view; send-to Decoder from history arrives, but while the pane is in Hex the old bytes stay on screen until the view is switched |
| CM-1 | pass | send-to, Load from file and Paste all added items |
| CM-2 | pass | word compare: 2 differences marked modified |
| CM-3 | pass | byte compare in hex with differences marked |
| CM-4 | pass | Text/Hex switch and Sync views present and switch |
| CM-5 | pass | Remove took one item; Clear asks, then empties |
| LG-1 | pass | Proxy and Repeater rows name their tool (Intruder and Scanner rows not checked) |
| LG-2 | pass | with Proxy unticked in the capture filter a proxied request added no row |
| LG-3 | pass | filter expression method == "POST" left 1 row |
| LG-4 | pass | regex column on response.body showed the captured group |
| LG-5 | pass | context menu Send to Intruder opened the same request |
| OR-1 | pass | sent from Logger; request and response shown |
| OR-2 | pass | status set to In progress and kept; note field accepts text |
| OR-3 | pass | new collection, item moved into it |
| OR-4 | pass | search box hid and showed the item |
| OR-5 | pass | Send to Repeater opened the request; Delete item emptied the collection |
| EX-1 | pass | Added a test Montoya jar: load line in Output, an exception thrown on a background thread shown with its stack in Errors; a second jar that throws in initialize() was refused with the message. |
| EX-2 | pass | Unticking Loaded removed the hook header from the next proxied request, ticking restored it; with two jars, Down changed the order in which their headers were added; Remove works. |
| EX-3 | not checked | BApp Store install needs the PortSwigger store (outbound traffic, not done in this run). |
| EX-4 | pass | Suite tab opened (as a separate window, not in the main tab bar); button logged; context menu item under Extensions on a history row was invoked and logged the tool. |
| EX-5 | gap | Jython 2.7.4 jar set by hand. The .py loaded and printed, but its IHttpListener failed on every message with a NullPointerException (app/sidecar/Legacy.java, edited(): the annotation notes are null) and the header it added never reached the server, in the desktop build and headless. A Java legacy (burp.BurpExtender) listener doing the same also added nothing headless. Ruby not tried. |
| EX-6 | pass | Imported a passive BCheck into the library and ran its test (1 issue); a proxied response with the marker raised it, both with the check loaded into the project and with only the library entry enabled. With a suite scope set, live passive scanning raised nothing for out-of-scope traffic. |
| EX-7 | pass | Imported a VIEW_FILTER .bambda, applied it to HTTP history: 45 rows evaluated, 41 hidden, only the 4 matching rows left. |
| DI-1 | pass | Documentation opens WebProbe guides (shown as raw Markdown text) |
| DI-2 | pass | checklist marks "Traffic is flowing" after traffic through the proxy |
| DI-3 | pass | Export CA certificate wrote a .pem file |
| DI-4 | pass | the toolbar globe opens the browser; the setup help on Discover has no button for it |
| DI-5 | pass | Keyboard shortcuts and Command palette (Ctrl+K) are listed |
| ST-1 | pass | search "upstream" and "hotkey" landed on the section and marked the match |
| ST-2 | pass | each section says "User setting" or "Project setting"; All/User/Project filter |
| ST-3 | pass | Saved settings from one window and loaded the file in a second desktop with its own folders: the enabled match and replace rule arrived enabled. The saved file is a WebProbe project-format file, not Burp's options JSON. |
| ST-4 | pass | changed interception toggle to Ctrl+Shift+Y and used it; a taken combination is refused with the owner named |
| ST-5 | pass | dark theme and 1.3 font size applied at once |
| ST-6 | pass | Restore defaults on the Appearance page, with a confirmation |
| ST-7 | pass | Headless, imported options: an upstream rule for one destination sent that host's request through the upstream proxy and a request for another host went direct. Upstream authentication key not yet verified against Burp. |
| CO-1 | not checked | Not run: WebProbe's client speaks the interactsh protocol and no private interactsh server is installed here; the default server is public and no payload was generated against it. Older WebProbe-only evidence: qa/collab-interactsh-2026-12-11. |
| CO-2 | not checked | Not run: WebProbe's client speaks the interactsh protocol and no private interactsh server is installed here; the default server is public and no payload was generated against it. Older WebProbe-only evidence: qa/collab-interactsh-2026-12-11. |
| CO-3 | not checked | Not run: WebProbe's client speaks the interactsh protocol and no private interactsh server is installed here; the default server is public and no payload was generated against it. Older WebProbe-only evidence: qa/collab-interactsh-2026-12-11. |
| CO-4 | not checked | Not run: WebProbe's client speaks the interactsh protocol and no private interactsh server is installed here; the default server is public and no payload was generated against it. Older WebProbe-only evidence: qa/collab-interactsh-2026-12-11. |
| CO-5 | not checked | Not run: WebProbe's client speaks the interactsh protocol and no private interactsh server is installed here; the default server is public and no payload was generated against it. Older WebProbe-only evidence: qa/collab-interactsh-2026-12-11. |
| SQ-1 | pass | live capture stopped at the chosen 400 tokens |
| SQ-2 | pass | Pause, Resume, Stop worked; Copy, Save and Clear are present (saved file not opened) |
| SQ-3 | pass | loaded a 2000-token file and analysed it |
| SQ-4 | pass | overall quality, effective entropy by significance, reliability, bit chart, character and bit sections. On 2000 pseudo-random 128-bit tokens: excellent, 114 bits at 1% (same file not yet run in Burp) |
| SQ-5 | pass | Base64-decode before analysing changed the estimate from 114 to 90 bits |
