# A macro step has a server of its own

A macro step was sent to the server in its Host header. A step that tests
another Host header went to the wrong place, and so did one from a Burp options
file whose URL named another server.

- Each step has a "Send to" field for the host and port. Left empty, the step
  goes where its Host header says, as before.
- A step recorded from history goes to the server that the request went to.
- A macro from a Burp options file goes to the server of the item's URL, and is
  written back with that URL.
- In the text form it is `to=10.0.0.5:8443` on the step line. Macros that are
  already in a project work as before.
