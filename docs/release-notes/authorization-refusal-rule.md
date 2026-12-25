# Say what a refusal looks like in Target > Authorization

The Authorization matrix takes status 401, 403 and 404, and a redirect, as
"access refused". An application that refuses with status 200 and a page of its
own was shown as "Different", or even as "Same" when the page around the message
is long.

There is now a field **Access is also refused when**. It takes an expression, as
the Logger does:

```
status == 200 AND response.body contains "access denied"
response.header.location contains "/login" OR length < 300
```

- An answer the expression is true of is "Refused", and the cell says that the
  rule decided it.
- Where the expression is true of the original answer too, it decides nothing
  and the cell says so. A rule that is too wide cannot hide a bypass.
- It holds for every identity and for "No credential", in a run and in live
  replay, for requests sent from now on. Rows already in the table keep their
  verdict: run them again.
- It is saved in the project.

Without the desktop: `webprobe-headless authz --refused-if EXPRESSION`, and
`refused_if` of the agent tool `authz_identities_set`.
