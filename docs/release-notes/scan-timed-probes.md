# Scans: time-based probes no longer stop the whole host

A time-based probe (SQL, OS command, code injection, Shellshock) used to have
its host to itself while it waited for the answer, as in Burp. One slow page
then held up the audit of every other page.

- **The first probe of a payload goes beside the host's other requests.** When
  its answer is not late, nothing more is sent.
- **What may be a finding is measured alone.** The original request and the
  same probe are sent again with the host to itself, and so are the pairs that
  confirm it. A target that works on one request at a time first gets time to
  finish the probes whose answers were given up.
- **Waiting for a turn no longer counts as delay.** The time of an answer, and
  of the original request it is compared with, begins when the request has its
  place in the resource pool.
- **Load on the target:** the resource pool's limit, delay and back-off hold as
  before. A scan has as many requests in flight as the limit allows more of
  the time than it had. Several probes that make the target sleep or compute
  can run on it at once now. A first probe that is late, gets no answer, or a
  429, 502, 503 or 504, costs two requests more; behind a firewall that drops
  such requests that is every one of them.
- **`webprobe-headless scan --check-stats`** also gives the time of each phase
  and where requests waited.

The setting "Time-based probes beside other requests" stays: with it the
confirming probes go beside other requests as well.
