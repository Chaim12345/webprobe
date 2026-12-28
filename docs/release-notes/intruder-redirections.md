# Intruder: redirections, positions and the baseline request

- **Follow redirections** (Settings, "Redirections"): never, on-site only,
  in-scope only or always, with or without the cookies the responses set. The
  result is that of the last response, a "Redirects followed" column counts
  them, and the views show any of the exchanges. The XML export has them all.
- **Make unmodified baseline request** (Settings, "Attack results"): for GET
  and HEAD, as until now, always, or never.
- A sniper attack with several positions says in a **Position** column which
  one the payload was in.
- **Response received** is the time to the first byte; **Response completed**
  the time until all of it was there.
- **Error** says why a request has no response.
