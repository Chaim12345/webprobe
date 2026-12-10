# Montoya request execution engine (Burp Suite Professional 2026.7.1)

`http().createRequestEngine` and its option, pool and source factories, run
inside Burp Suite Professional 2026.7.1 (build 51467) and through WebProbe's
bridge (`montoya_request_engine_arguments_match_burp` in
`app/engine/src/ext_host.rs`, which runs `EngineCorpusExtension`, this
corpus under another class name). The two outputs must match line for line.

## Files

- `EngineCorpus.java`: the corpus.
- `EngineExt.java`: the extension that runs it inside Burp, 15 s after
  loading (Burp is still starting when `initialize` returns), and writes
  `/var/tmp/rqe/burp-out.txt`.
- `srv.py`: the loopback server on 127.0.0.1:18783 (`/ok` answers, `/slow`
  answers after 2 s, `/close` closes without a byte).
- `project.json`: the project options for the run.
- `burp-2026.7.1-request-engine.txt`: the golden output, the same on two runs.

## What Burp 2026.7.1 does when it sends

Nothing reaches the server. On the first `sendAll()` Burp logs a Guice
`NullInjectedIntoNonNullable` error (`burp.Zhsf` launches the run's task
through a factory with null arguments that `burp.Zrb9` refuses), and the
execution stays at `requested=0 completed=0 failed=0 inFlight=0 pending=0`.
After 8 s `finished()` is false; `cancel()` then finishes it with the
same stats. This was the same on two runs with `SEND = true`.

So the golden covers the argument checks only (`SEND = false`). The
sending part of the corpus (results and statuses, stats, a second `sendAll`,
queueing after the end, connection failures, cancel, deadlines, response
handlers, request sources and completion handlers) stays in the file for a
Burp release that sends. Set `SEND = true` and capture again with that
release.

## Run it

```
python3 -I srv.py &
javac -cp montoya-api-2026.7.jar -d cls EngineCorpus.java EngineExt.java
(cd cls && jar cf ../engine-corpus.jar *.class)
java -Duser.home=<fresh home> -jar burpsuite.jar --project-file=<new>.burp \
  --config-file=project.json --user-config-file=<user options loading engine-corpus.jar>
```
