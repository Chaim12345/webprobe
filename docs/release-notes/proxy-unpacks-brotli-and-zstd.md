# The proxy unpacks Brotli and zstd

"Unpack compressed responses" and "Unpack compressed requests" now handle Brotli and zstd as well as gzip and deflate. Many sites answer browsers with one of them. Match and replace rules for bodies, response modification rules, extensions and Intercept now see the text of these messages.

A body that is cut off or damaged is passed on as it came.
