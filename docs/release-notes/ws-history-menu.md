# WebSockets history: row menu, notes, highlights

- A message's row menu adds its host to the scope, sends it to Repeater,
  Comparer or Decoder as its exact bytes, highlights it, copies its URL or text,
  and clears the history. It had **Send to Repeater** only.
- A message can have **notes** (a field and a column) and a **highlight**, both
  saved with the project. Those that an extension sets are now visible too; they
  were kept and never shown.
- The filter is the same bar as in HTTP history, and can show only the messages
  with notes or a highlight. Burp's two settings for this are read and written.
- **Clear history** leaves the open connections known, so their next messages
  still show their URL.
