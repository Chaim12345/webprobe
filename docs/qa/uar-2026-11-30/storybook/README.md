# WebProbe storybook (UAR 2026-11-30)

One page per screen. Each page lists what the screen is for, how you get to it,
the states it can be in, its controls, the user stories it serves, and the
screenshots that show it. Screenshots live in `../shots/` and were taken from
the running app (`parity/2026-11-17`) at 1440x900.

| Page | Screen |
|---|---|
| [01-shell](pages/01-shell.md) | Title bar, tab row, status bar, event log dock |
| [02-dashboard](pages/02-dashboard.md) | Dashboard |
| [03-target](pages/03-target.md) | Target: Site map, Scope, Issues |
| [04-proxy](pages/04-proxy.md) | Proxy: Intercept, HTTP history, WebSockets, Match and replace, Proxy settings |
| [05-repeater](pages/05-repeater.md) | Repeater |
| [06-intruder](pages/06-intruder.md) | Intruder |
| [07-scanner](pages/07-scanner.md) | Scanner (All issues) |
| [08-tools](pages/08-tools.md) | Decoder, Comparer, Sequencer |
| [09-worklog](pages/09-worklog.md) | Logger, Organizer |
| [10-external](pages/10-external.md) | Collaborator, Extensions, Discover |
| [11-settings](pages/11-settings.md) | Settings window |
| [12-menus](pages/12-menus.md) | The six top menus |

State legend: **empty** (nothing loaded), **populated** (real traffic or data),
**busy** (a send/scan running), **error** (failed operation).
