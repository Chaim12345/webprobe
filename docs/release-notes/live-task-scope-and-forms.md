# Live tasks: exclude rules, and POST forms in the site map

**A custom URL scope has the rules of the suite scope.** In "New live task", "Custom scope" now takes include and exclude rules, as URL prefixes or with advanced scope control (protocol, host, port and file as expressions). A task can take `https://shop.example/` and leave out `/logout` below it. The rules are kept in the project and in settings files, and the custom scope of an imported crawl configuration (`crawler.live_passive_crawl.custom_scope`) is applied in full.

- As in the suite scope, a prefix matches the beginning of a path: `/api` takes `/apiary` too. End it with a slash to keep to the folder.
- Without an include rule the task takes nothing.
- Tasks saved with a list of prefixes keep working as they did.

**"Form submissions" adds POST forms too.** With "Add the submissions of forms in its response" on, a page's POST form is listed under "Found but not requested" in the site map, with its method, content type and a body made of the page's own values. Nothing is sent: it goes to Repeater, Intruder or the scanner when you send it there. The same form on several pages is one item, and it leaves the list once it was submitted. Forms pass the same domain and scope choices as links, and are saved with the project.

- A form counts as submitted once a POST went to its address. Where several forms go to one address, all of them leave the list then.
- The site map keeps 10,000 forms. The event log says when it is full.

GET forms now also take the values of text areas, selected options and ticked boxes from the page.
