# Content discovery: fewer false results

Content discovery compared every answer in a folder with the one for a made-up `.html` file. Many sites answer other kinds of names differently: a single-page app gives its start page for every name without a dot, a PHP site sends every unknown `.php` to the login, Apache refuses every name that begins with `.ht`. There every word became a result.

- Made-up names are asked for per kind of name: per extension, without extension, directories, dot files and `.ht` files. They are asked for only when an answer is not 404, so a server that says 404 gets fewer requests than before.
- Answers are compared by status, the target of a redirect, length and the words of the page. A real page as long as the "not found" page is now found, and so is a redirect to another place than the usual one.
- Each result is asked for once more with random letters added to its name. When the server gives that the same answer, it is no result.
- When a server answers all names with one beginning alike (nginx's `location /admin`), that beginning is the one result, not `/administrator`, `/adminpanel` and so on.
- With one request per word, a server that adds a slash to every name no longer hides its directories.
- A folder outside the scope no longer ends the run.
- A linked file is tried even when its folder answers 404.
