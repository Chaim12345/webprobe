# Decoder: decode or encode a selection

- An operation, or **Smart decode**, now works on the text you select, as in
  Burp. What is around it goes to the next panel as it is, and the part that was
  decoded or encoded is coloured. With nothing selected it works on all of it.
- The panels below follow when you edit the data. They kept showing the result of
  the old text.
- Data sent from another tool no longer appears above the results of what was in
  the Decoder before.
- **Smart decode** sees URL and HTML encoding inside other text, such as one
  parameter of a query string. It needed all of the text to be encoded.
- **HTML decode** knows all named characters of HTML 4, such as `&eacute;` and
  `&copy;`, not six.
