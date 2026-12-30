# Dropped messages stay in Proxy history

A request or response that you dropped in Intercept left nothing in Proxy
history, even when the server had already received the request and answered it.

- A dropped request has a row without a response and the note
  "Request dropped in interception".
- A dropped response is kept as the server sent it, with the note
  "Response dropped in interception".
- When the browser closed the connection while its request or response was held,
  the note says that instead.
- A request that an extension sent back to the proxy itself has a row, as other
  requests that are refused with an error page have.
- A request that was not sent because a session rule failed, or because it could
  not be signed, has a row with the reason. Before, only the event log had it.
