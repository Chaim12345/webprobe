# OS command injection from output

When "WebProbe extra checks" is on, the OS command injection check tries payloads whose output only a shell that ran them can produce: `echo A$(echo B)` (and a back-quote form) for Unix shells, `echo A^B` for Windows cmd.exe. The request carries the two strings apart; a response that contains them joined is reported as OS command injection, High, Certain. An echo of the payload is not a hit. This needs no Collaborator. A default scan does not send them.

It costs up to ten extra requests per insertion point. On a hit the Collaborator payloads are skipped for that point.

These payloads are WebProbe's own; they were not ported from Burp, so they stay off unless extra checks are on. Blind command injection, where the output is not returned, still needs a Collaborator. PowerShell is not covered. An application that itself removes carets from a value and echoes it would read as a hit on the cmd.exe payloads.

When SQL injection or command injection has been reported for an insertion point, the boolean XPath injection test is not run on it.

## Burp's echo-based check (2026-12-07)

A default scan now also runs Burp's own output-based check (`burp.Zx8l.ZO`, the `OS_CMD_ECHO_BASED` part of OS command injection). It appends `|echo A B||a #' |echo A B||a #|" |echo A B||a #` to the value, where A and B are two random 10-character tokens; from Normal speed also `&echo A B&`, `"|echo A B ||` and `'|echo A B #xzwx`; at Thorough speed also `;echo A B;` and the payload on its own line. On a path folder and on the User-Agent and Referer headers only the first payload is sent unless the scan is Thorough. A response that shows `A B` is reported as OS command injection, High, Firm, when the ten bytes before it do not contain `echo` and the payload's own separator does not follow it (`|`, `&`, `#`, `;` or a line break, also as HTML entities). It needs no Collaborator and measures no time.

Two things follow Burp and are worth knowing:

- An application that prints `echo` within ten bytes before the real output is not reported: the rule that keeps a reflected payload from counting also rejects that hit. This is `burp.Zx8l.Zx`'s rule (the constant it looks for is "echo").
- The line-break payload's list of separators was a line break, `&#00;`, `&#x0a;` and `&#X0a;`. The first entity is `&#00;`, not `&#10;`: that is what the class holds (`Zx8l.Za`, read from the loaded class of build 51467), and it is ported as it is. The bare line break was later taken out of the list (see "The line-break payload and a real hit" below).

These are Burp's payloads, so they run by default. WebProbe's own payloads above still need "WebProbe extra checks".

## The echo check: what is not confirmed (#757)

Checked against public documents only (the HTML Standard); real Burp was not run for this, so these are recorded as unconfirmed (the entity list is unchanged; the bare line feed is covered in the next section):

- `&#00;` in the line-break payload's list is the reference for NUL. HTML parsers read a NUL reference as U+FFFD, not as a line feed, and a line feed is `&#10;` or `&#x0a;`. Whether the original list has the same entry is unconfirmed, so it is kept.
- A page that shows the payload's line break as `&#10;` is still rejected when it reflects the whole payload, because the word `echo` then stands within ten bytes before the tokens. A page that prints only the tokens followed by `&#10;` is not rejected by the entity list, since `&#10;` is not in it.
- The ten-byte window for `echo` is taken as it was ported. Its size was not re-checked against public documents or observed behaviour.

## The line-break payload and a real hit (#757)

`echo` ends its output with a line feed (POSIX), so a shell that ran the line-break payload shows the two tokens followed by a line feed. The payload's list of separators that reject a hit used to start with a bare line feed, which rejected exactly that output: the payload only reported when the tokens ended the response or were followed by a carriage return. The bare line feed is no longer in the list; a reflected payload is still rejected by the `echo` in the ten bytes before the tokens, and a line feed shown as an HTML entity is still rejected. Whether the original also rejects a tokens-then-line-feed response is unconfirmed (public documents and observed behaviour do not show it); this follows what `echo` prints. A test runs the payload against a simulated shell.
