# 08 Decoder, Comparer, Sequencer

**Purpose.** Transform and analyse data without leaving the app.

**Entry points.** Tab row.

**States.**
| Tool | Screenshot | Notes |
|---|---|---|
| Decoder empty | `tab-decoder.png` | Input + decode panes |
| Decoder menu open | `test-D01-menu.png` | Smart decode, Base64, ... |
| Decoder decoded | `test-D01.png`, `probe-decoder-b64.png` | Second pane holds plaintext |
| Comparer loaded | `test-C01.png` | Two item lists, word/byte diff |
| Sequencer manual load | `test-Q01.png` | Token count + Analyse now |
| Sequencer live capture | `tab-sequencer--live-capture.png` | |

**Controls.**
| Control | Behaviour | Test |
|---|---|---|
| Decoder decode menu | Adds a decode step pane | D01 |
| Comparer `Load` (x2) + item rows | Enables `Words`/`Bytes` | C01 |
| Sequencer `Manual load` + `Analyze now` | Accepts tokens, enables analysis | Q01 |

**Stories.** US-030, US-031, US-032.
