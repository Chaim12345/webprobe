# HTTP/2 responses say HTTP/2

The response of an HTTP/2 exchange is now kept with the status line
`HTTP/2 200 OK`. Before, it was kept as `HTTP/1.1 200`. History, Repeater,
the other tools, reports, exports and extensions show the new line.

- A client that speaks HTTP/1.1 to the proxy still gets `HTTP/1.1 200 OK`.
- HTTP/2 sends the code alone. The phrase after it is the usual one for the
  code; a code without one has none.
- Projects saved before keep the lines they have.
- **Rules and searches that look for `HTTP/1.1 200` in a response** no longer
  match an HTTP/2 answer. `HTTP/\S+ 200` matches both.
- HTTP/3 responses still say `HTTP/1.1`.
