# The proxy's target is kept apart from the Host header

The proxy no longer uses the Host header to choose the server. A request goes to the listener's redirect, else to the host of the client's CONNECT, else to the address in its request line. Only a client that knows of no proxy is served by its Host header.

- **Host header tests in Intercept:** change the header and forward. The request still goes to the server the browser asked for.
- **Edit target** moves a held request and leaves its bytes alone. Tick "Update the Host header as well" for what it did before.
- HTTP history, the target scope, session rules and match and replace use the real target, not what the header says.

What to know: a client that opens its tunnel to an IP address is now listed, and compared with the scope, by that address. Before, the Host header inside the tunnel gave the name.
