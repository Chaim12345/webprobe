# The check for server-side JavaScript injection blocks the target for less time

The check makes the server wait and measures the answer. Node.js runs JavaScript
on one thread, so while it waits it answers nobody. The scan asked for waits of 20
and 22 seconds, several times for each vulnerable value. On a practice app with
four such values, the app was blocked for more than half of the audit.

A page that answers within half a second is now asked for 4 and 6 seconds. If the
page's own time gets in the way, the check starts again with the long waits, and a
slower page gets those from the start. What counts as a finding has not changed:
the longer wait has to show each time, and the shorter one must not.
