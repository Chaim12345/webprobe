# Uploaded PHP files that the server runs are reported

A request that uploads a file is now also tried with a small PHP file. It only
prints the product of two random numbers. When the response says where the file
went, the scan loads it, and reports *PHP code injection* if the product comes
back: the server ran the file, so anyone who can upload can run code on it. If
`.php` is refused, the endings `.phtml`, `.pHp`, `.php5` and `.phar` are tried.

The check is part of `active.uploaded-file` and runs with WebProbe's extra checks.
The test file stays on the server; the report gives its name and location.
