# Request smuggling and desync checks are off in scans by default

A scan no longer sends the request smuggling (CL.TE, TE.CL, H2.TE, H2.CL, CL.0)
and client-side desync checks unless you ask for them. On a server that shares
its connections between users, they can make another user's request fail or get
the wrong answer.

- **Turn them on** in the scan configuration, "Request smuggling and desync
  checks", with `webprobe-headless scan --desync-checks`, or with `settings_set`
  and `desync_checks`. The project saves the setting.
- **Older projects** open with them off.
- **Engagement tools > Smuggling probe** and `webprobe-headless smuggling` run on
  the request you choose, as before.
- A scan without them no longer waits about a minute for the desync pause.

Burp's scanner runs its checks for these issues by default.
