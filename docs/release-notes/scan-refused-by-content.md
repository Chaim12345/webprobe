# Scans no longer wait for a page that refuses by content

A page that answers 429 gets at most one request a second. Some pages use 429
for one account or code that is locked and answer every other request at once;
waiting gains nothing there, and the scan waited for such a page long after the
rest was done (#2207).

The scan now notices this: the same requests stay refused when they are
repeated, while the page answers others. It then sends at the ordinary pace.
Ten refusals in a row bring the slow pace back, and the question is looked at
anew every minute. A page with a limit on the request rate is slowed as before.

A page that names a long wait in `Retry-After` but answers other requests
within it gets its refused requests repeated a few times, like any other.

A page whose `Retry-After` is not over gets no follow-up pass at the end of the
scan, where it would refuse the same requests again. The log says so.
