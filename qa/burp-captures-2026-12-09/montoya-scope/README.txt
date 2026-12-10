Montoya scope and site map against Burp Suite Professional 2026.7.1 (build 51467), #635.

ScopeCorpus.java   the corpus: includeInScope / excludeFromScope and what
                   isInScope answers for 19 URLs after each step; site map
                   adds of messages and issues and what requestResponses()
                   and issues() return under prefix filters
ScopeExt.java      the extension that runs it inside Burp on a fresh project
burp-2026.7.1-scope.txt its output; two runs were byte-identical

Capture: Burp 2026.7.1 on Xvfb with an isolated profile and a new project
file each run, the extension loaded from a user config file. No traffic is
sent: every message is built locally.

What it shows about Burp:
- includeInScope(url) adds a prefix rule matched without regard to case,
  with the scheme's default port equal to no port; "https://b.test"
  includes every path of that origin.
- An exclude covers its prefix ("/app/admin" also excludes "/app/admin2").
- isInScope(null) "URL cannot be null"; bad URLs "Invalid URL" (include)
  or "URL is invalid" (exclude).
- The site map keeps the first message for a URL; adding a message with a
  query adds a response-less node for its path; prefix filters are
  case-sensitive and a null filter object returns nothing.
- Issues are kept as added, duplicates included.
