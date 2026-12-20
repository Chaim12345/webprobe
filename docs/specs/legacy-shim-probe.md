# Legacy entry shim: what real Burp does with a dual-entry extension

Probe: `probe-src/burp/BurpExtender.java` below implements both `burp.IBurpExtender`
and `burp.api.montoya.BurpExtension` and logs each entry with a timestamp and the
calling thread. It was loaded through the extension list of a real Burp Suite
Community Edition (2026.3.3, build 47134, public download) running under Xvfb.

Result (`probe-real-burp-2026.3.3-47134.log`):

```
ctor
registerExtenderCallbacks helpers=true thread=pool-project-thread-7
version=[Burp Suite Community Edition, 2026, 3.3]
initialize thread=pool-project-thread-7 ver=Burp Suite Community Edition 2026.3.3-47134
```

One instance. `registerExtenderCallbacks` runs first, with a non-null helpers
object, then `initialize(MontoyaApi)`, both on the same thread. The bridge
(`MontoyaBridge.main`, `Legacy.java`) does the same. A failure of one entry is
logged and does not stop the other; the bridge exits only when no entry loaded.

No Burp jar is committed or referenced by CI. The legacy interfaces are looked up
by name in the extension's class loader and proxied by reflection.
