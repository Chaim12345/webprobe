# 06 Intruder

**Purpose.** Turn one request into a parameterised attack.

**Entry points.** Proxy row (`Ctrl+I`), Intruder tab, `Intruder` menu.

**States.** no request (`tab-intruder.png`), request loaded with Positions/Payloads/
Resource pool (`test-I01.png`), results table.

**Controls.**
| Control | Behaviour | Test |
|---|---|---|
| `Start attack` | Enabled once a request is loaded | I02 |
| `Positions` / `Payloads` / `Resource pool` | Sub-tabs | I01 |
| `Intruder` menu | Save/Load/Copy attack config, tab behaviour, payload positions | M03 |
| Disabled menu items | Shown disabled, not hidden | MA7 |

**Stories.** US-022, US-023, US-024, US-025.
