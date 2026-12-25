# A BApp from a file (#2100), 2026-12-25

The desktop app (debug build) on Linux under Xvfb with software rendering, Java
21. Files were dropped with a small X11 drag source, through the protocol a file
manager uses.

| Step | Seen |
|---|---|
| Drag over Extensions > Installed | the page says "Drop an extension's file to add it" |
| Drop | the Add dialog, with the file and its type filled in; nothing loaded |
| Next, for a store bundle without its signature | the question (`question.png`); nothing kept until it is accepted |
| "Install it all the same" | loaded, in `bapp-files`, in the saved list |
| The same for Hackvertor as the store has it (109 MB) | loaded without a question, in the store's folder |
| The same for Add to SiteMap+ (Python), without a Jython JAR set | asked, as Jython 2.7.4 is downloaded first; then loaded |
| Restart of the app | both start; details as in `details.png`, the description below |
| Remove | the extension's folder in `bapp-files` is deleted |

One fault was found and corrected: a long description was drawn over its label.
