# Pages that only work after a form are audited after that form

Some requests only work once an earlier form was sent, like the second step of a
checkout. By the time the scan attacked one, the server had moved on, and every
attack went to its "start again" answer: nothing was reported, and the scan
looked complete.

The crawl now notes which form led where. Before the audit the scan asks for each
request that a posted form led to. When one now sends the visitor elsewhere, the scan
sends that form, or the last two, again. If this brings the answer back, they are
sent before each request of its audit, which then runs after the others, on its
own. Requests that no form led to cost nothing extra.

Only simple posted forms are sent again, and never one whose address, values or
button suggest that it pays, orders, sends a message, deletes something, or signs
up, in or out. Such a request is audited as it is.

Events: `scan.path.replayed` when a request gets its forms, `scan.path.lost` when
it stopped working and cannot be brought back, `scan.path.stopped` when the forms
no longer work, and `scan.path.limit` after 1,000 repeats for one request.

Session upkeep (*Maintain session*) has to be on. Not covered yet: steps with
one-time tokens, and the later look for stored input.
