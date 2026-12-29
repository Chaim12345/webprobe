# Guessed parameters become issues in two more places

*Guess parameters* on a request in Proxy history or Repeater already recorded
each name it found as an Information issue. Two other ways to run it did not.

- **Site map > Engagement tools > Guess parameters** now records the same
  issues: *Hidden parameter*, with the request and response that showed it.
  A name already recorded for the same page is not added twice.
- **`webprobe-headless params --issues`** prints, after the names, the issue
  each one is recorded as. With `--json` each issue is one JSON object. The
  command has no project, so the issues are printed and not saved.

Nothing extra is sent. Guessing parameters by itself on traffic as it arrives
is still not built: it would send requests nobody asked for.
