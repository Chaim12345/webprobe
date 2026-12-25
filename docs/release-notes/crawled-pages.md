# Crawled pages in the site map

A row of Target > Site map > URL view that is a page a crawl loaded has a
**Page** tab beside its message. It shows:

- the page's title and address, and when it was crawled
- how the crawl got there, step by step from the start URL: links, submitted
  forms, clicked controls
- the requests the page made while it loaded, those to other hosts included
- the DOM after the page's scripts ran, and a picture of the page

The DOM and the picture need a crawl with Chromium. A page crawled without a
browser has the rest. The desktop app and `webprobe-headless scan` both keep
the pages, and the project saves them.

Over the REST API, MCP and the command line, the tool `crawled_pages` lists
them. It gives the DOM or the picture only of one page and only when asked.

**Limits.** 1 MB of DOM a page; 64 MB of DOM and pictures in a project, after
which the oldest pages lose theirs and keep the rest; 10,000 pages; 500
requests a page. A picture can show what the site shows, a signed-in session's
data included, as the responses in the project do.

Older projects open as before. An older WebProbe opens a project with crawled
pages and does not show them. Saving there keeps them in a `.wpdb` project and
loses them in a project that is one JSON file.
