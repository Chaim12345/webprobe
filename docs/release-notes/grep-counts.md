# Intruder: how often an expression is found

The columns of **Grep - Match** and **Grep - Payloads** give the number of
times the expression or the payload is in the response, as in Burp, and sort by
it. They gave `1` for any number. An attack saved by an older version still
shows `1`.

Places that overlap count each. In a regular expression of **Grep - Match** a
dot now also matches a line break, as it already did in **Grep - Extract**.
