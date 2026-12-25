# Choose what live replay takes in Target > Authorization

"Replay proxied requests as they arrive" took every request in scope: the
scripts and pictures of a page as well, until the queue was full.

- Scripts, styles, fonts and pictures are now left out.
- **Replay only when** takes an expression, as the Logger does, and then it alone
  decides:

```
path contains "/api/" AND NOT method == "OPTIONS"
response.header.content-type contains "json"
```

The line beside the switch says how many requests did not match. The expression
is saved in the project.
