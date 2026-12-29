# Signing up waits for the site's answer

A scan that signs up in the browser took the sign-up for refused when the page sent its request more than half a second or so after the button was pressed. The account was made, and the scan went on without a session. The request and its answer are now waited for, up to 8 seconds.
