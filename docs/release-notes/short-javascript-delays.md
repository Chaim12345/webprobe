# Server-side JavaScript injection: found outside strict mode, and the target is blocked for less time

The check makes the server wait and measures the answer.

**A missed injection.** Each payload sets a variable so that it waits only once. The
scan sent the same payload twice, a first look and then the measurement. Outside
strict mode the variable was still set the second time, the server did not wait, and
nothing was reported. Every request now has a variable of its own.

**Shorter waits.** Node.js runs JavaScript on one thread, so while it waits it
answers nobody. The scan asked for waits of 20 and 22 seconds, several times for each
vulnerable value. On a practice app with four such values, the app was blocked for
more than half of the audit. A page that answers within half a second is now asked
for 4 and 6 seconds, and has to take just that long. If it does not, the check starts
again with the long waits. A slower page gets those from the start.
