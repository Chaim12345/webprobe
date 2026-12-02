# Dashboard task text, Decoder clear, Collaborator notes, Edit target

The Dashboard task card follows the task you selected. The live crawl, the live audit, a direct active scan, and a queued scan each show their own type, scope, and configuration. The Capturing switch stays on the two live proxy tasks.

Decoder has a Clear control on each stage. A transform that fails is shown as an error and is not pushed onto the stage list.

Collaborator shows the comment you type on an interaction, not the interaction's headline. Export copies the table, including those comments, as CSV. Comments last for the session.

Intercept has Edit target for a held request. Apply rewrites the Host header and an absolute-form URL, which is the address the proxy connects to when you forward.

The first WebSocket message in a fresh project is number 1. The connection id and the hidden handshake rows no longer take history numbers.

The desktop build listens for egui-mcp without a cargo feature flag. `--no-default-features` is the way to leave that endpoint out.
