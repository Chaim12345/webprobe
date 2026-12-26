# Crawl: forms and links on pages the browser does not open

A crawl now goes on from every HTML page it has, and not only from those its browser opened:

- the links on pages that an API definition names are followed
- the forms on them are submitted once, filled in as the browser's crawl fills them, and what the form sends is audited

The same holds for forms on pages that only the crawl without a browser reached. **A scan with the crawl strategy "Fastest", or on a machine without a browser, now submits forms too.** Before, it sent none.

The target scope, the start origin and the crawl's limits apply as before, and a signed-in crawl does not submit a form that logs it out. To keep a form from being submitted, exclude its address from the scope.
