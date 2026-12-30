# "Maximum crawl and audit time" ends the page being audited

- When the time is up the task stops, the page being audited included. It used to
  be audited to its end, so a slow page could keep a scan running long past its
  limit. The page shows as stopped, and pages not reached get their passive
  checks.
- The limit now also holds for a task that audits selected items. It had no effect
  there.
- The time a scan is paused does not count.
- What the audit stored on the target is still looked for, or a scan with a limit
  would find no stored input. This takes a tenth of the limit at most, and a
  minute if that is longer; it had no limit before.
