# View filters that are scripts come over from a Burp options file

Where a Burp project options file filters HTTP history, WebSockets history,
the site map or the Logger by a script, "Load project options" now chooses
that script in the table's Bambda bar. It is not run until you press Apply,
because a script can read files and use the network; "Show script" beside it
shows its text. Until now the file's
settings filter was used, which is off in Burp.
