# "Copy as curl command" sends the same request

curl changes some requests by itself. The copied command now prevents that:

- A header without a value was left out by curl. It is now sent.
- curl added `User-Agent`, `Accept` and, with a body, a form `Content-Type` to
  a request that did not have them. It no longer does.
- A HEAD request waited for a body and ended with an error.
- Brackets in the address, such as `x[]=1&y={2}`, are not read as a pattern.
- A header that starts with `@`, and a cookie without `=`, are sent and not
  read as a file name.

Intruder and the code window of the API client now use the same command as
Proxy and Repeater. Before, a binary body lost bytes there, and a body that
starts with `@` was read as a file name.
