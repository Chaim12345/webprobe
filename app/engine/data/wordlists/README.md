# Content discovery word lists

`raft-medium-directories.txt` and `raft-medium-files.txt` come from
[SecLists](https://github.com/danielmiessler/SecLists)
(`Discovery/Web-Content/`, fetched 2026-12-19), under the MIT licence in
`LICENSE-SecLists`. `raft-medium-directories.txt` is feroxbuster's default
word list. Lines that were not printable ASCII were dropped.

WebProbe uses them for content discovery when Burp's own lists
(`PayloadStrings/*.pay`) are not available; Burp's lists win when they are.

`parameter-names.txt` is SecLists' `Discovery/Web-Content/burp-parameter-names.txt`
(fetched 2026-12-19, same licence). Hidden-parameter discovery
(`param_discovery`) guesses these names.

`subdomains-top5000.txt` is SecLists' `Discovery/DNS/subdomains-top1million-5000.txt`
(fetched 2026-12-19, same licence). Virtual-host discovery
(`vhost_discovery`) tries these names.
