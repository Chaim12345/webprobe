# Match and replace runs before Intercept

The proxy's match and replace rules for requests now run before a request is held, as they already did for responses and WebSocket messages. Intercept shows the request with the replacements made, and what you edit there is what is sent: a rule no longer changes it afterwards.

What to know:

- Session handling rules run after match and replace. A replacement no longer sees a header or cookie that a session rule adds.
- An extension's "received" handler gets the request with the replacements made.
- HTTP history still has the request as it came, under Original.
