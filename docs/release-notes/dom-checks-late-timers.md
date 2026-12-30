# DOM checks wait for a timer that runs late

The DOM checks leave a page when it has nothing left to do. They took a timer
for done 300 ms after it was due. On a busy computer, or in a page that the
browser runs in the background, a timer can come later than that, and what it
wrote into the page was missed. They now wait until the timer has run, for up to
five seconds after the page has loaded, as before.
