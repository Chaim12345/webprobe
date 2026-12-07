# Headless runs open an existing project

`webprobe-headless proxy --project FILE` and `scan --project FILE` now open FILE when it exists, as Burp's `--project-file` does. Before, the file was only written: an existing project was replaced by the run's own history and issues, and its settings and Repeater tabs were lost.

What an opened project gives the run: target scope, match and replace rules, session handling rules and macros, upstream proxy settings, scanner settings, streaming and TLS pass-through lists, WebSocket rules, the cookie jar, and its history, issues, site map and WebSocket history. The run adds to those lists. Everything else in the file (Repeater tabs, Organizer, Intruder, layout) is saved back unchanged.

Options on the command line (`--scan-concurrency`, `--speed`, `--config-file`) apply to the run and are not written back into the project, and neither is a client certificate used for the run. The proxy listener is still `--port`, not the project's listeners. A `--config-file` that has a `target.scope` section replaces the project's scope with it, simple or advanced rules (the last file that has one wins), so the scope of a run with `--project` and `--config-file` is the config file's, not the project's. A `target.scope` that cannot be read (for example an `advanced_mode` that is not true or false) is noted on stderr and leaves the scope as it was; a single rule that cannot be read is noted and left out. If the section lists includes and none of them can be read, the whole section is ignored (the scope stays as it was). A section with no enabled include (empty lists, only excludes, or only disabled includes) puts nothing in scope, as in Burp: the file's scope gets an include that matches nothing, and the run prints "target.scope has no enabled include rule: nothing is in scope, as in Burp" to stderr, after the file's name. Before #758 such a file put every URL that was not excluded in scope (#736, #752, #751). An extension that calls `importProjectOptionsFromJson` with such a section gets the same result: it can now clear the scope, so nothing is in scope. Interception settings do not apply: a headless proxy never holds a message. Unfinished scan tasks stay in the file.

`scan` prints only the issues this run found. Issues the opened project already held stay in the file and are not printed.

A file that exists but is not a WebProbe project stops the run with an error. It is not overwritten.

# Match and replace rule types are saved

A match and replace rule's type (Request body, Request first line, Request param name or value, Response body) is now saved in the project. Before, only the side was saved, so after reopening a project every rule was a header rule. Rules in older project files load as header rules, as before; set their type again once.
