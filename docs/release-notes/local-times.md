# Times on screen are local time

The time columns, the Dashboard, the event log and the clock in the status bar
show the machine's local time, as Burp does. They showed UTC before.

- Each time has the offset that was in force at that moment, so a time in
  summer and one in winter each read as the clock on the wall did.
- Where the zone of the machine cannot be read, the time is UTC and ends in
  "UTC".
- The setting "Clock (UTC)" is now "Clock".

Not changed, and still UTC, each saying so: the start time of a scheduled scan
("2026-12-24 08:00 UTC", typed and shown), a number that quick search reads as
a Unix time, and the times in exported files and in the traffic log file.
