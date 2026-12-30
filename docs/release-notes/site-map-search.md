# Site map: search in the messages, and show only some extensions

- "Filter settings" of the site map has a search term. It is looked for in the
  requests and responses of the items, in compressed pages too, as text or as a
  regular expression, with or without regard to case. "Negative search" shows the
  items that do not have it. Items that nobody requested are hidden meanwhile.
- "Show only" shows the items with one of the file extensions you list.
- The field for the host or the path beside it stays as it was.
- Both settings are saved with the project and read from a Burp options file. The
  search term of such a file went into the field for the host and the path before.
