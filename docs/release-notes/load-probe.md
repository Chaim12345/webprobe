# Load probe

`webprobe-headless load` finds the request rate at which one endpoint of an
in-scope target starts to slow down.

```
webprobe-headless load https://shop.example/search?q=a --scope-urls scope.txt --rate 20
```

The rate goes up in steps. The run ends by itself at the first sign of strain:
slower answers, failed requests, a 403 or 429 that was not there before, or
requests that pile up. Then it checks whether the target is back to normal, and
says so if it is not.

You set the limits. Without options they are low:

| Option | Default | What it does |
|---|---|---|
| `--rate N` | 20 | highest number of requests a second |
| `--start-rate N`, `--step-rate N` | 2, 2 | the first step, and what each step adds (at most 100) |
| `--step SECONDS` | 5 | length of a step |
| `--in-flight N` | 10 | requests that wait for an answer at the same time (at most 256) |
| `--max-requests N` | 1000 | requests in all |
| `--max-time SECONDS` | 300 | length of the run |
| `--stop-slower TIMES` | 3 | stop when answers take this many times longer (2 to 10) |
| `--stop-failed PERCENT` | 5 | stop at this share of failed requests (1 to 50) |
| `--stop-in-a-row N` | 3 | stop after this many failures in a row (1 to 20) |
| `--answer-limit SECONDS` | 10 | stop when an answer takes this long (1 to 60) |

What stays as it is: nothing is sent without a scope rule that includes the
target, the rate goes up gradually, the run stops at a sign of strain, and only
one run goes at a time. A request that may change something needs
`--include-state-changing`.

Ask the owner of the target before you run it, also with low limits.
