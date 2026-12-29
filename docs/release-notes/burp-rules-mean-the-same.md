# Imported Burp rules mean the same in WebProbe

**Match and replace rules now ignore case, and `.` in an expression matches a line end.** This holds for HTTP and WebSocket rules, and also for the rules of existing projects. A rule `^User-Agent.*$` now finds `user-agent:`, and an expression can match over several lines of a body. To go back, start the expression with `(?-i)` for case and `(?-s)` for `.`; a literal rule that has to keep its case becomes an expression.

- A WebSocket rule imported from a current Burp version keeps its type: an expression became literal text, without a message, and a rule for both directions was left out. The export writes Burp's current names.
- `$1abc` in the replacement of a WebSocket expression is group 1 and then `abc`. The text was lost.
- The host of a client certificate takes `*` and `?` as the upstream proxy rules do: `*` is every host, and `*.example.com` is `example.com` and every host below it. A rule covered one level before, so check that no rule now presents a certificate to more hosts than you want. TLS pass through is as before.
- Sequencer judges a token's length by the last ten it accepted, no longer by the first token alone, and says how many it ignored.
