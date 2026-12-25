# HTTP/2 and HTTP/3 responses say so

The response of an HTTP/2 exchange is now kept with the status line
`HTTP/2 200 OK`, that of an HTTP/3 exchange with `HTTP/3 200 OK`. Before,
both were kept as `HTTP/1.1 200`. History, Repeater, the other tools, reports,
exports and extensions show the new line.

- A client that speaks HTTP/1.1 to the proxy still gets `HTTP/1.1 200 OK`.
- HTTP/2 and HTTP/3 send the code alone. The phrase after it is the usual one
  for the code; a code without one has none.
- Projects saved before keep the lines they have.
- **Rules and searches that look for `HTTP/1.1 200` in a response** no longer
  match these answers. `HTTP/\S+ 200` matches all.
