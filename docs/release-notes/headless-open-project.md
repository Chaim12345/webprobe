# Headless runs open an existing project

`webprobe-headless proxy --project FILE` and `scan --project FILE` now open FILE when it exists, as Burp's `--project-file` does. Before, the file was only written: an existing project was replaced by the run's own history and issues, and its settings and Repeater tabs were lost.

What an opened project gives the run: target scope, match and replace rules, session handling rules and macros, upstream proxy settings, scanner settings, streaming and TLS pass-through lists, WebSocket rules, the cookie jar, and its history, issues, site map and WebSocket history. The run adds to those lists. Everything else in the file (Repeater tabs, Organizer, Intruder, layout) is saved back unchanged.

Options on the command line (`--scan-concurrency`, `--speed`, `--config-file`) win over the project's settings. The proxy listener is still `--port`, not the project's listeners. Interception settings do not apply: a headless proxy never holds a message.

`scan` prints every issue in the project after the run, including those it had before.

A file that exists but is not a WebProbe project stops the run with an error. It is not overwritten.

# Match and replace rule types are saved

A match and replace rule's type (Request body, Request first line, Request param name or value, Response body) is now saved in the project. Before, only the side was saved, so after reopening a project every rule was a header rule. Rules in older project files load as header rules, as before; set their type again once.
