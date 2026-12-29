# The original files of a source map can be taken out (code only)

A *source map* often carries the original source files of a site's scripts: the
names in `sources` and the text in `sourcesContent`. WebProbe reported that a
source map exists, but could not give the files themselves.

There are now two functions for this in
`passive_checks/src/passive/js_mining/source_files.rs`:

- `source_files` reads a source map's JSON text and gives each original file
  with its name, a safe path and its text.
- `write_source_files` writes those files below a folder that the caller names.

The names in a source map come from the site, so they are not trusted. Each
name is turned into a relative path: `..`, leading slashes, drive letters and
unusual characters are removed. At most 2,000 files and 64 MiB of text are
taken from one source map. A file that already exists is not replaced.

Not done yet: no command, agent tool or button uses these functions. A user
cannot write the files out until one of them does.
