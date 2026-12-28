# The scan crawls links that only attacked pages show

Some addresses are linked only from the answer to an attack: an error page, a
debug link, records that a changed value lets out. A crawl and audit now keeps
these links while it audits. When the audit is done it crawls them, submits the
forms it finds there, and audits the new pages.

This happens once per scan, for at most 100 links, within the scope of the crawl
and what its limits leave: a link counts as one step from the page that showed
it. Links the crawl had already seen are left alone, and so are links that only
repeat the attack's own text. A scan whose session has ended leaves this out. The
event `crawl.late.finished` tells how many links and new pages there were.
