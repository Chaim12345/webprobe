# Headless runs open an existing project

`webprobe-headless proxy --project FILE` and `scan --project FILE` now open FILE when it exists, as Burp's `--project-file` does. Before, the file was only written: an existing project was replaced by the run's own history and issues, and its settings and Repeater tabs were lost.

What an opened project gives the run: target scope, match and replace rules, session handling rules and macros, upstream proxy settings, scanner settings, streaming and TLS pass-through lists, WebSocket rules, the cookie jar, and its history, issues, site map and WebSocket history. The run adds to those lists. Everything else in the file (Repeater tabs, Organizer, Intruder, layout) is saved back unchanged.

Options on the command line (`--scan-concurrency`, `--speed`, `--config-file`) apply to the run and are not written back into the project, and neither is a client certificate used for the run. The proxy listener is still `--port`, not the project's listeners. A `--config-file` does not carry target scope, simple or advanced: its `target` section is ignored and the run says so ("unsupported section `target` ignored"). Scope comes from the opened project, or from extensions that add to it (#737). Interception settings do not apply: a headless proxy never holds a message. Unfinished scan tasks stay in the file.

`scan` prints only the issues this run found. Issues the opened project already held stay in the file and are not printed.

A file that exists but is not a WebProbe project stops the run with an error. It is not overwritten.

# Match and replace rule types are saved

A match and replace rule's type (Request body, Request first line, Request param name or value, Response body) is now saved in the project. Before, only the side was saved, so after reopening a project every rule was a header rule. Rules in older project files load as header rules, as before; set their type again once.
