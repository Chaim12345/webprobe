# The audit takes addresses with a number in them earlier

A number in the path (`/orders/1`, `/products/1/reviews`) now counts as a parameter when the scanner picks the next item to audit, so these items come before pages without parameters. Of the items without parameters, those that answered with an error come last: an API often has `/orders/1` and answers `/orders` with an error. A scan that runs into its time limit has then attacked more of what takes a value. A scan that finishes audits the same items as before.
