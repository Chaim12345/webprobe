# Macro custom parameters and session handling actions, as Burp writes them

Burp Suite Professional 2026.11.3, 2026-12-24, for #1770. Every value was
entered in Burp's own dialogs (Settings, Sessions and Proxy) and exported with
`exportProjectOptionsAsJson`. The target is a loopback server.

`project-options.json` holds:

- a macro of two items. The first has four custom parameters: after an
  expression, at an offset, by regex, and between a header and `\r\n`; the
  second derives a form field from each.
- session handling rules with all nine action types, both ways to pick names
  (`all_except`, `specified`), all three `add_as` values, both `pass_back`
  values, both validation and both recovery actions, and the three kinds of
  URL scope: `all`, `suite`, `custom`.
- two listeners, one of them not running, and a response interception rule of
  our own after Burp's five.

What Burp does with a custom parameter, from its highlight in the dialog and
from a run of the macro ("Test macro") against the server:

| Setting | Behaviour |
|---|---|
| Start after expression | literal text, case-sensitive |
| End at delimiter | literal, but `\r\n` stands for a line end; one that never comes: the value runs to the end |
| Start at offset | from 0, counted from the start of the whole response, also with "Exclude HTTP headers" |
| Exclude HTTP headers | an expression that stands in the headers is not found |
| Regex | the first group; an expression without a group is refused |
| Extracted value is URL-encoded | decoded when taken; a form field is encoded again: `Ab%2B99` was sent as `Ab%2b99` |
| Prefix, suffix | in the dialog only: `byexpr` had `P-` and `-S`, and the export has neither. The run below was made after this file was loaded again, so it does not show what Burp sends with them |

The macro sent
`byexpr=tok-1234-abcd&bypos=Ab%2b99&byregex=hdr&plain=hdr-5678` after this
response:

    HTTP/1.1 200 OK
    Server: lab
    X-Token: hdr-5678
    Content-Type: text/html; charset=utf-8
    Content-Length: 184

    <html><body><form action="/login" method="post">
    <input type="hidden" name="csrf" value="tok-1234-abcd">
    </form>
    <script>var session = {"sid":"Ab%2B99","n":7};</script>
    </body></html>
