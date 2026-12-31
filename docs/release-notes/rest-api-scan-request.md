# REST API: a scan runs with the scope and settings you send

`POST /v0.1/scan` read only `urls`. It now also takes `scope`,
`scan_configurations`, `application_logins`, `resource_pool`, `protocol_option`
and `name`, in the form that Burp uses. A field that is not supported is refused
with the reason, and no scan starts. Before, it was ignored.

Changes to know about if you have scripts for the REST API:

- A scan now crawls from the URLs and audits what it finds. Before, it audited
  only the URLs themselves. Send a `scope` to limit it.
- A second scan no longer gets the answer 409. Scans are tasks on the Dashboard
  and run side by side.
- `scan_status` is `initializing`, `crawling`, `auditing` or `paused` where it
  was `running`. `succeeded` and `failed` are as before.
- An issue's `severity` and `confidence` are written as Burp writes them: `high`,
  `medium`, `low`, `info`, and `certain`, `firm`, `tentative`.

The answer for a scan now has its progress in `scan_metrics`. An issue has its
description, remediation and evidence. `?after=ID` returns only the issue events
after that one.
