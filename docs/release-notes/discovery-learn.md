# Content discovery: learn names and extensions from the site

Content discovery tried word lists and made little use of what the site
itself shows. It now learns from the site as it goes.

- **Observed extensions.** The extensions of the site map and of this run's
  results are tried with every name, as well as the fixed list. Images, fonts
  and style sheets are left out by default (`png`, `jpg`, `css`, `woff2` and
  so on); the desktop dialog and `--extensions-except` change that list. Of the
  site map's extensions the most used come first, and a version number such as
  `v1.2` counts as none.
- **Names found during the run.** The name of each result is tried in every
  folder, the folders the run has walked already included. A folder that was
  walked before gets only the names and extensions that are new to it.
- **Every entry point.** The options are in the desktop dialog, on
  `webprobe-headless discover` (`--no-learn-names`, `--no-observed-names`,
  `--no-observed-extensions`, `--extensions-except`) and in the
  `discover_content` tool (`learn_names`, `observed_names`,
  `observed_extensions`, `extensions_except`).
- **Known folders.** Folders under the start directory that the site map
  already knows are searched themselves now, not only used for their names.

What it keeps to:

- A path is asked for once per run, and each folder gets each learned name
  once. A run learns at most 200 names and 20 extensions, so it ends.
- Only results are learned from, never a "not found" answer.
- Only folders under the start directory, and nothing excluded from the
  scope; the request cap, the rate limit, the time limit and Stop hold for
  the added requests, which go through the same probe path as every other
  candidate.
