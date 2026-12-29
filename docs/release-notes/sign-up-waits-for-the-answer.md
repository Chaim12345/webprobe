# Signing up waits for the site's answer

A scan that signs up in the browser took the sign-up for refused when the page sent its request more than half a second or so after the button was pressed. The account was made, and the scan went on without a session. The request and its answer are now waited for, up to 8 seconds.

An answer also counts when the browser does not hand over its body, and a token is waited for that the page stores a little later. When no session comes of it, the event log says whether the site refused or no answer was seen.
