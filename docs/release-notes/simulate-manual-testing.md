# Simulate manual testing

Target > Site map > right click > **Engagement tools > Simulate manual
testing** sends requests that look like a tester trying things by hand: a
recorded request of the selected branch, with the value of one of its
parameters replaced by a common test input. One request at a time, at
irregular intervals. It reads no answer and finds nothing by itself; the
traffic is the point, for example to see what a monitoring team or a
web application firewall makes of it.

It sends to the target, so it is held in:

- **Scope.** Only requests the Target scope includes. An empty scope includes
  nothing: set the scope first. The scope is asked again before each request,
  so taking a site out of the scope during a run stops the requests to it.
- **Recorded requests only.** No address is made up. The host, port, method,
  path, parameter names and headers are those of the recorded request. A
  request without a parameter is left out.
- **Safe methods.** GET, HEAD and OPTIONS. Others only with the tick in the
  window, which is off in every new window. The window warns what that means.
- **Harmless inputs.** A fixed list: `'`, `"`, `'"`, `<i>wptest</i>`,
  `<wptest>`, `{{7*7}}`, `${7*7}`, `<%= 7*7 %>`, `../wptest`, `wptest`, `-1`.
  Nothing that runs a command or a script, nothing that waits, no address of
  another server.
- **Stop.** The window has Stop while a run goes; it ends the wait between two
  requests at once. Closing the window, opening another project and closing
  WebProbe end the run too.
- **A cap.** 50 requests unless you choose another number, never more than
  500, and never less than a second between two. A target that does not
  answer five times in a row ends the run.

Before it starts, the window says which hosts it sends to, how many recorded
requests it picks from, and what it leaves out and why. What was sent is in
the Logger with the source "Simulated testing", and the event log has a line
for the start and the end of a run.

`webprobe-headless simulate --project FILE` does the same from a saved
project: it prints the plan and sends nothing, and sends with `--send`
(`docs/HEADLESS-API.md`).

A plan picks from 5,000 different recorded requests at most. The window and
the command say how many more there were; they are no longer counted as "the
same as another".

**Limits of the tool.** Parameters are those of the query string and of a
form body; JSON, XML, multipart bodies, cookies and paths are not written
into. A recorded request is sent as it was: the cookie jar and the session
handling rules do not touch it, so a session that has ended since is not
renewed.
