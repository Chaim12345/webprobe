# Logger: six more columns

The Logger can show the protocol, the port, the whole URL, the file extension, the
server's IP address and the connection. They are off at first: switch them on in the
column chooser. The columns stand in Burp's order.

- **Connection ID** is a number for each connection to a server. Requests with the
  same number went over the same connection: you see whether the requests of a group
  shared one, and which request came after another on it. All requests on an HTTP/2
  connection have its number.
- It is known for the requests of WebProbe's own tools, in this session. A proxied
  request, HTTP/3 and a project that is opened again have none.
- Through an upstream proxy, the address of a tool's request is that of the proxy.
- The timers are filled in for the requests of a Repeater group sent in sequence.
