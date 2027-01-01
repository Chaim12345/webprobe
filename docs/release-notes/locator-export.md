# Locator: export comments and scripts whole

"Copy all" gives one line for each result, cut after 1,000 characters. For the kinds Comments and Scripts there is now **Export…** beside it, to a file or the clipboard:

- every finding in full, with its line ends, read again from its response;
- **Remove duplicates** (on): a comment that is on 200 pages is written once;
- **Include URLs** (on): the addresses a text was found at, on lines that begin with `# ` above it.

The export says so when the search stopped early, and when only the beginning of a long text is left because its response is gone. The clipboard takes up to 16 MB; a file has no limit.

The agent, API and MCP tool `history_search` does the same with `"whole": true`.

Also fixed: a script that changed only after its first 1,000 characters, as a bundle does when it is built again, was taken for the same script and its second version was not listed.
