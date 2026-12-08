# BApp exercise harness results

display :97, proxy 127.0.0.1:16566, plant http:17668 ws:17669

| BApp | jar | exercised | result |
|---|---|---|---|
| backslash | backslash.jar | FAIL | planted servers saw no Backslash probe payloads on /reflect within 90s |
| smuggler | smuggler.jar | FAIL | no Extensions flyout on the history row (#622: smuggler contributes no usable items) |
| paramminer | paramminer.jar | FAIL | no 'Guess ...' items in the flyout (#623: editor context missing) |
| turbointruder | turbointruder.jar | FAIL | no Extensions flyout on the history row (#624: legacy context-menu factory not bridged) |
| wsturbointruder | wsturbointruder.jar | FAIL | no Extensions flyout on the history row, and WS history rows expose no context menu (#626) |
| stepper | stepper.jar | FAIL | HARNESS: Stepper sequence run not automated yet (send-to reached; Swing sequence builder pending) |
| reshaper | reshaper.jar | PASS | sidecar-load line in the Event log, Swing UI rendered, no errors at load |
| sharpener | sharpener.jar | FAIL | Sharpener's version/edition gate rejected the bridge identity and it unloaded itself (#627 still open) |
