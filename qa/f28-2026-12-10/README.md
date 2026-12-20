# F-28 read-only dashboard on a phone viewport (#1319)

WebProbe only (no Burp in this check). `run.sh` does the following:
- starts `fixture.py`, a local page on 127.0.0.1:18791 that reflects `q` unescaped;
- runs `webprobe-headless proxy` with the REST API on 127.0.0.1:18793 (key `f28drivekey`, a throwaway test key);
- starts a scan with `POST /v0.1/scan` and waits for it to finish (`drive.py`);
- opens `/v0.1/dashboard` in headless Chromium at 390×844, mobile, touch, scale 2 (`browse.cjs`, Node Playwright).

Observed on fix/1319-dashboard-rest-scans:
- `wp-f28-mobile-list.png`: the scan started through the REST API is listed ("REST API scan 0 (succeeded)", 5 issues). Before this fix the Scans list was empty, because the dashboard read only the desktop task list. The issue list shows "showing 5 of 5 issues", and the page is 390 px wide with no horizontal scroll.
- `wp-f28-mobile-detail.png`: tapping the first issue opens its detail with the request and response. The reflected `<script>` payload is shown as text, not run. Still 390 px wide.
