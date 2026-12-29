# "Drop all out-of-scope requests" covers the port scan and the TLS checks

These open connections of their own and did not ask this setting. With it on, a port scan leaves out the ports that are not in scope, and refuses to start when none is; the scanner's certificate check and its check for deprecated TLS versions do not connect to a host out of scope. The event log says so.
