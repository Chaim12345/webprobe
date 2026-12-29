# The browser crawl waits less

With the extended crawl on, the browser fired a page's event handlers, waited, loaded the page again and waited again, also when the page had no handlers and no form or button to go on with. Such a page is now loaded once and left when it has settled.

Buttons on a page with a form are pressed too: the list of them used to be read after the form had led to another page.
