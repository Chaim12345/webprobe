# Times on screen in local time (#2176)

Taken on 2026-12-25 on Linux with Xvfb, debug build, a home folder made for
the look. The app ran with `TZ='EET-2EEST,M3.5.0/3,M10.5.0/4'` (two hours east
of UTC in winter). `date -u` on the machine said 16:11 when the proxy
listener started; the event log says 18:11:24.
