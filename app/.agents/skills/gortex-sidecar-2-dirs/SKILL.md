---
name: gortex-sidecar-2-dirs
description: "Work in the sidecar +2 dirs area — 682 symbols across 20 files (98% cohesion)"
---

# sidecar +2 dirs

682 symbols | 20 files | 98% cohesion

## When to Use

Use this skill when working on files in:
- `sidecar/Api.java`
- `sidecar/BambdaRunner.java`
- `sidecar/Bridge.java`
- `sidecar/Engine.java`
- `sidecar/Factory.java`
- `sidecar/KeywordAnalysis.java`
- `sidecar/Logs.java`
- `sidecar/Messages.java`
- `sidecar/MontoyaBridge.java`
- `sidecar/Persist.java`
- `sidecar/Ui.java`
- `sidecar/Utils.java`
- `sidecar/VariationAnalysis.java`
- `sidecar/Wire.java`
- `sidecar/demo-ext/DemoExtension.java`
- `sidecar/stage-tests/PayloadOptionsExtension.java`
- `sidecar/stage-tests/Stage1Extension.java`
- `sidecar/stage-tests/Stage2Extension.java`
- `sidecar/stage-tests/Stage3Extension.java`
- `sidecar/stage-tests/Stage4Extension.java`

## Key Files

| File | Symbols |
|------|---------|
| `sidecar/Api.java` | as, onDeregister, ifaces, Api, on, ... |
| `sidecar/BambdaRunner.java` | watchParent, exchange, value, expectedPid, args, ... |
| `sidecar/Bridge.java` | Bridge, req, http, name, api, ... |
| `sidecar/Engine.java` | key, wsOpen, m, WS_PROXY_HANDLERS, issueJson, ... |
| `sidecar/Factory.java` | Factory, iface, method, raw, a, ... |
| `sidecar/KeywordAnalysis.java` | Override |
| `sidecar/Logs.java` | s, lines, b, write, trace, ... |
| `sidecar/Messages.java` | many, color, withFirst, dflt, a, ... |
| `sidecar/MontoyaBridge.java` | verdict, color, name, exchange, msg, ... |
| `sidecar/Persist.java` | onChange, storeOf, list, Persist, toJson, ... |
| `sidecar/Ui.java` | original, title, flatten, start, event, ... |
| `sidecar/Utils.java` | L1, bytes, compression, byteUtils, Utils.<init>, ... |
| `sidecar/VariationAnalysis.java` | body, comments, visibleText, body |
| `sidecar/Wire.java` | call, k, out, str, port, ... |
| `sidecar/demo-ext/DemoExtension.java` | api, initialize |
| `sidecar/stage-tests/PayloadOptionsExtension.java` | check, ok, initialize, message, PayloadOptionsExtension, ... |
| `sidecar/stage-tests/Stage1Extension.java` | api, initialize, Stage1Extension |
| `sidecar/stage-tests/Stage2Extension.java` | handleHttpRequestToBeSent, resp, req, Stage2Extension, api, ... |
| `sidecar/stage-tests/Stage3Extension.java` | provideMenuItems, isModified, safe, rr, c, ... |
| `sidecar/stage-tests/Stage4Extension.java` | b, provideMenuItems, a, handleBinaryMessageToBeSent, handleTextMessageToBeSent, ... |

## Entry Points

- `sidecar/MontoyaBridge.java::MontoyaBridge.main`

## Connected Communities

- **sidecar · Entry** (1 cross-edges)
- **sidecar · utils** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-190")
explore(operation:"context", task:"understand sidecar +2 dirs", format:"gcx")
relations(operation:"usages", target:{symbol:"sidecar/MontoyaBridge.java::MontoyaBridge.main"}, format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
