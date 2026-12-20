# Montoya runtime corpus (#635)

`RuntimeCorpus.java` exercises the runtime services an extension reaches
through `MontoyaApi`: `http().sendRequest` / `sendRequests` against a
loopback server, the cookie jar, Organizer, Bambda and BCheck import,
`burpSuite().version()`, options export and import, and `project()`.

`burp-2026.7.1-runtime.txt` is its output inside Burp Suite Professional
2026.7.1 (build 51467): `RuntimeExt.java` loaded as an extension in an
isolated Burp (own home directory, Xvfb, fresh project file `s.burp`), run
twice with identical output, with `srv.py` serving 127.0.0.1:18777 and the
saved BChecks cleared before each run.

What the run shows about Burp:

- `sendRequest` does not follow redirects and does not fill the cookie jar;
  a closed port gives a request-response without a response.
- Null arguments throw `IllegalArgumentException` with one message each
  ("Request cannot be null", "HttpMode cannot be null", "Requests list cannot
  be empty", "HTTP service cannot be null", ...).
- `CookieJar.setCookie(name, value, path, domain, expiration)` replaces a
  cookie with the same name, domain and path.
- Organizer numbers items from 1, each starts as NEW, a request without a
  response is kept; `items(null)` throws a bare NullPointerException.
- `importBambda` with text that is not a Bambda file reports the four missing
  fields; BCheck import reports the parser's error.
- Options export with an unknown path returns the whole document; the
  options JSON is pretty-printed with four-space indents.

The values that depend on the machine (the project id, the full options
documents) are reduced to their shape. WebProbe runs the same corpus in
`montoya_runtime_services_match_burp` (engine/src/ext_host.rs) against a
server with the same responses.
