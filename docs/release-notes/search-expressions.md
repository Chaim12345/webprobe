# Search expressions: across lines, and in the message view

- **The message view searches with an expression.** The gear beside the search
  box has a new choice, "Regex". An expression that is not valid is said to be
  so. Settings > HTTP message search sets how a new view starts. A match is
  looked for line by line.
- **`.` also stands for a line end** in the search over messages (HTTP and
  WebSockets history, site map, Search), in the Logger and Intruder capture
  filters, in a macro's expression that takes a value from a response, and in
  the session check. `<form.*token` finds a form whose field is some lines
  further down. Begin the expression with `(?-s)` to stay within a line.
- **"Match and replace" in a session rule no longer minds upper and lower
  case**, as in the Proxy's rules. Begin the expression with `(?-i)` if it
  should. There `.` still stops at the end of a line, so `X-Id: .*` is one
  header and not the rest of the request. A rule read from a Burp settings
  file, where `.` goes on, keeps its meaning in both directions.
- **The message editor's settings of a Burp user options file are read and
  written**: how a search starts (case, expression, scroll to the match),
  highlighting of requests and responses, the pretty view as the first one,
  and decoded text on hover.
