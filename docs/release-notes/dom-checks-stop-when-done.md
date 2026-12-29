# The DOM checks leave a page when it is done

The DOM checks watched every page in the browser for more than five seconds, also one that had long finished. They now go on to the next page once it has loaded, has been quiet for half a second and has no timer or animation left. A page that still has something planned is watched for up to five seconds after it has loaded, however slow the server is.

A page that waits for something the browser does on the side (a file system, IndexedDB, a cache or a worker) counts as having something planned.
