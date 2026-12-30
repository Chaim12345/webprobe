# Traffic from a pause is audited on Resume

WebProbe starts with task execution paused, as Burp does. What you browsed
before you pressed Resume was never checked by the live audit, and nothing
said so. It now waits, shows as "Audit items pending" on the Dashboard, and is
audited when tasks run again. The same goes for live tasks you added. Up to
10,000 items are kept during a pause; what waits is not saved with the project.

Pausing no longer changes the live audit's own "Capturing" switch: one that you
turned off stays off after Resume.
