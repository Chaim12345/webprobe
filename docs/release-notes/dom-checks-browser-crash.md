# A page is loaded again when the DOM checks' browser crashes

When the browser of the DOM checks ended while a page was being prepared, the
page was left out of those checks, with a line in the log. It is now loaded once
more in a new browser, as was already done when the browser ended later.
