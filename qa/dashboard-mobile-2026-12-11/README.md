# F-28 dashboard on a phone viewport (2026-12-11)

This closes the last acceptance point of #1319: the issue detail renders on a mobile viewport.

**Setup** (`drive.sh`):
- `webprobe-headless` built from `parity/2026-11-17` at 2f6d1b48.
- A fast headless scan of the UAT origin (`qa/uat/fixtures/local_origin.py`) saved a project with 3 issues.
- `proxy --project` served that project on the keyed listener. The user options were `misc.api = {enabled, port 11339, keys [random per run], dashboard_only: true}`.
- Chrome 157 headless was driven over the DevTools protocol (`mobile.mjs`):
  - 390 x 844 CSS px, device scale 3;
  - mobile and touch emulation on;
  - an iPhone user agent.

**Result**: all checks pass.

| Check | Result |
|---|---|
| GET /v0.1/dashboard without the key | 403 |
| GET /{key}/v0.1/dashboard | 200 |
| List | "showing 3 of 3 issues"; LOW Unencrypted communications, INFO Robots.txt file, INFO Frameable response. Long names wrap (shot 01). |
| Horizontal overflow, list and detail | 0 px |
| Tap an issue | The detail replaces the list, with severity, name, confidence and time, host and path, the detail text, and the request and response (shot 02) |
| Evidence block | 374 px wide, nothing scrolls sideways (`pre-wrap`) |
| Back button | 59 x 32 CSS px; returns to the list |
| Console errors | none |

Raw output:

```json
{"confidence":"Certain","detail":"The site publishes a /robots.txt file. Its entries may reveal paths the site does not want indexed.","evidence":1,"host":"127.0.0.1","name":"Robots.txt file","path":"/robots.txt","severity":"info","type_id":6292992}
3 issue(s) in 2.0 s
saved the scan to /var/tmp/f28m/p.wpp
unkeyed: 403
keyed:   200
{
 "list_loaded": true,
 "note": "showing 3 of 3 issues",
 "issues": [
  "LOWUnencrypted communications 127.0.0.1/ (Certain) 12/11/2026, 12:07:17 PM",
  "INFORobots.txt file 127.0.0.1/robots.txt (Certain) 12/11/2026, 12:07:18 PM",
  "INFOFrameable response (potential Clickjacking) 127.0.0.1/seed/html (Firm) 12/11/2026, 12:07:17 PM"
 ],
 "inner_width": 390,
 "list_overflow_px": 0,
 "detail_loaded": true,
 "list_hidden_in_detail": true,
 "detail_heading": "Unencrypted communications",
 "evidence_blocks": 1,
 "detail_overflow_px": 0,
 "pre_client_scroll_widths": [
  [
   374,
   374
  ]
 ],
 "back_button": [
  59,
  32
 ],
 "back_returns_to_list": true,
 "console_errors": []
}
```
