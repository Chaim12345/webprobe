# Roadmap decisions, 2026-12-09

The owner asked for these to be decided without waiting ("decide yourself, get everything done"). Each one follows what Burp Suite Professional 2026.7.1 (build 51467) does, read from its code. Extensions come last on the roadmap (owner decision, 2026-12-09), so two of the three land in that phase.

## BApp Store: fetch the online store, as Burp does

Burp's BApp Store tab reads the list from `https://portswigger.net/bappstore/currentlist` and downloads a BApp from `https://portswigger.net/bappstore/DownloadBapp.ashx?uuid=` (`burp.Zm9x`, `burp.Zbx3`).

- WebProbe will do the same, only when the user opens the tab or installs a BApp. Nothing is fetched at startup.
- The local catalogue stays as the fallback when the store cannot be reached.
- Agent and CI sessions do not download or run BApp jars; the BApp sweep runs sandboxed with pinned jars (`qa/bapps/`).
- Phase: extensions (end of the roadmap).

## Python and Ruby extensions: supported through a user-supplied JAR, as Burp does

Burp does not ship Jython or JRuby. It asks for the location of the Jython standalone JAR (and the JRuby JAR) in Settings > Extensions > Core extension settings, and refuses Python extensions until it is set: "To use Python extensions, download the Jython standalone JAR and set its location in Settings > Extensions > Core extension settings > Python environment" (`burp.Zrjq`, `burp.Zrtf`; loader `burp.Zhu4`).

- WebProbe's sidecar will load the user's Jython or JRuby JAR the same way, with the same settings and messages. WebProbe ships neither.
- Phase: extensions (end of the roadmap).

## Burp Infiltrator: after Collaborator

Burp saves an Infiltrator agent JAR for the user to deploy into the application under test (`burp.Zr3l`, "Burp Infiltrator was saved successfully as: %s"), and the agent reports back through Collaborator ("Infiltrator callback", `burp.Zefk`).

- It depends on the Collaborator work, which is deferred with the scanner measurement (#610).
- Until then the menu entry stays visible and disabled, where Burp has it.
- Phase: after #610.

## Burp AI: not reproduced

Burp AI is a PortSwigger service: Burp sends requests to `ai.portswigger.net` against the user's account and AI credits.

- A clone cannot offer PortSwigger's service.
- WebProbe already fills Burp's AI tab slot with its own feature, "WebProbe AI" (`app/src/ui/views.rs`), with "Send to WebProbe AI" in the history menu where Burp has "Send to Burp AI". That stays as it is: it is WebProbe's own feature, not a copy of Burp AI, and it is not scored as parity.
