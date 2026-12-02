# OS command injection from output

When "WebProbe extra checks" is on, the OS command injection check tries payloads whose output only a shell that ran them can produce: `echo A$(echo B)` (and a back-quote form) for Unix shells, `echo A^B` for Windows cmd.exe. The request carries the two strings apart; a response that contains them joined is reported as OS command injection, High, Certain. An echo of the payload is not a hit. This needs no Collaborator. A default scan does not send them.

It costs up to ten extra requests per insertion point. On a hit the Collaborator payloads are skipped for that point.

These payloads are WebProbe's own; they were not ported from Burp, so they stay off unless extra checks are on. Blind command injection, where the output is not returned, still needs a Collaborator. PowerShell is not covered. An application that itself removes carets from a value and echoes it would read as a hit on the cmd.exe payloads.

When SQL injection or command injection has been reported for an insertion point, the boolean XPath injection test is not run on it.
