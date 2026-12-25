# Burp 2026.12.4: project file, new options, Apply authentication

Taken on 2026-12-25 from Burp Suite Professional 2026.12.4 (build 55559) in a profile of its own, with an
extension that calls `exportProjectOptionsAsJson` and `exportUserOptionsAsJson`. Compared with exports of
2026.11.3. The profile began with older preferences, so the values are those of an updated installation, not
of a new one.

## Files

- `project-options-new.json`: filter by method in Proxy history, site map, Logger and Organizer, at its defaults.
- `user-options-new.json`: tool tabs, theme, MCP server, at their defaults.
- `apply-authentication.json`: one session handling rule with every kind of the action. Secrets are replaced
  by `<name of the field>`.

## Values seen

| Option | Values |
|---|---|
| `display.tool_tabs.style` | `text`, `text_and_icon`, `icon`, `vertical` |
| `display.user_interface.theme_mode` | `follow_os`, `dark`; Light not exported |
| `display.http_message_display.theme` | empty for the theme of the suite, `Burp Classic` |

`display.user_interface.look_and_feel` is no longer exported.

With older preferences Burp keeps the row of text tabs and asks once whether to change to vertical tabs.

## Apply authentication

In the rule editor: Add > Apply authentication, with eight kinds: Bearer token, Basic auth, API key / Custom
token, OAuth2 client credentials, OAuth2 password grant, WS-Security UsernameToken, JWT, ASAP.

- Bearer and API key are fixed or dynamic. Dynamic sends a request of its own (URL, method, headers, body),
  takes the token from "a JSON field name or dot-separated path, an XPath expression, or a header name" (blank:
  the whole body) and sends it again at an interval, or shortly before the token expires.
- The OAuth2 kinds try to fetch a token when they are saved without an interval, and refuse to save when that
  fails.
- JWT goes into a header or a query parameter; the lifetime is 300 seconds. That of ASAP is at most 3600.
- "Sign request actions always run last: after every other action, in every rule, and after any
  authentication a scan adds."
- An action can be saved to the configuration library and taken from there ("From library").

## Project file

New files have schema version 235 (offset 14). A file of version 231 written by WebProbe opened without a
question and was upgraded to 235. WebProbe's import of it was the same before and after: 34 history, 8 site
map, 4 Repeater tabs, 7 issues, 2 scope rules, 4 Organizer items. A new project with five requests through the
proxy was read in full too.

Not checked: writing into a file of version 235, WebSocket messages, Repeater groups.
