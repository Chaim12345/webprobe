# Scans and content discovery keep to the exclusions

A URL that you excluded, in the Target scope or in a scan's own list, was not
crawled and not picked for the audit. Checks on another page could still ask
for it, for example when they looked for folders and backup files, and so could
content discovery.

- A scan no longer sends any request to an excluded URL that goes through its
  resource pool, also when the path is written in another way
  (`/a/../admin`, `/%61dmin`). The task's log says when it left something out.
- Content discovery skips the names that are excluded, in the scan, on its own
  and from the API.
- When you have an excluded page audited yourself, the rule that excludes it does
  not count for that audit. Your other exclusions do.
