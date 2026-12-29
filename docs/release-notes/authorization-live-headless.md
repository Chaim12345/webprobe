# Authorization: live replay without the desktop

Target > Authorization can test each proxied request as every identity as it
arrives. That now works without the desktop too.

**`webprobe-headless proxy --authz-live`** prints one `authz:` line with the
verdicts for each request, to standard error, and saves the rows with
`--project`. With it go:

- `--identities FILE.json`: who to test as, in the format of `authz`. Without it,
  the identities of the project count.
- `--live-filter EXPRESSION`: which requests it takes, for example
  `path matches /^\/api\//`. Without it, all but scripts, style sheets, fonts and
  pictures.
- `--refused-if EXPRESSION`: what a refusal looks like.
- `--include-state-changing`: also POST, PUT, PATCH, DELETE and the rest.

The target scope must name something (`--project`, `--scope-urls` or a config
file), else the run stops at the start. When the proxy is ended it waits up to 30
seconds for the requests that are left.

**The agent tool `authz_live`** switches it on and off, pauses it, sets the filter
and tells what is waiting. It keeps to the origins the call names, inside the
project's scope. State-changing methods are sent only when that call allows them:
the permission ends with that live replay, and your own "Include state-changing
methods" box and runs are not touched. `authz_results` reads the rows.
