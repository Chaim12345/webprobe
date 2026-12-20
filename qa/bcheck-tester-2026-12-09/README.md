# Custom scan check tester, Duplicate, Export (2026-12-09)

Burp Suite Professional (build 51467) has a custom scan check tester (component names
`customScanCheckTester*`: test cases, audit items, issue activity, logger, event log) and
Duplicate / Export actions on each check (`bcheckDuplicateButton`, `bcheckExportButton`).

WebProbe, QA app on :97 driven with egui-mcp, loopback origin on 127.0.0.1:18771 serving
`/.git/config` (`[core]`), Burp's "Host-level" example BCheck imported into the library:

- Run test with `GET / HTTP/1.1` / `Host: 127.0.0.1:18771`: Issues (1); Requests sent (3):
  `GET /` -> 200, `GET /.git/config` -> 200, `GET /.git/config~` -> 404. No issue added to the project.
- Export wrote a file identical to the imported one.
- Duplicate added "Host-level - copy" (file `Host-level---copy.bcheck`).
- `tester-panel.png`: the editor with the tester below it (the tab scrolls).
- `duplicate-export.png`: the library rows with Duplicate and Export.
