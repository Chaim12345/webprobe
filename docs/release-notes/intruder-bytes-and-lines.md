# Intruder: extracted values, empty lines and Content-Length

- Grep - Extract counts the bytes of the response. "Start at offset" and "End at
  fixed length" were wrong by some places in a response that is not UTF-8, and
  gave nothing where they fell inside a character of several bytes. A value that
  is not text is kept as the bytes it is, also when recursive grep sends it again.
- A payload file that is read during the attack keeps its empty lines: each is an
  empty payload, such as a blank password. An attack with such a file sends more
  requests than before. A simple list still leaves empty lines out.
- "Update Content-Length header" can be switched off in the attack's settings, to
  send the length the template has.
