# The password for an upstream proxy is no longer sent readable by itself

WebProbe sent the name and password of an HTTP upstream proxy as Basic with the
first request, before the proxy asked for a login, and also to proxies that use
NTLM. Basic is the password itself: whoever can read the traffic to the proxy
can read it.

- Each HTTP proxy has a "Login" setting: As the proxy asks, Basic, Digest,
  NTLMv2 or NTLMv1. With Digest or NTLM the password is never sent as Basic, even
  if the proxy asks for that.
- "As the proxy asks" is what existing projects get. Nothing is sent before the
  proxy wants a login, and then the strongest that it offers is used. If your
  proxy offers only Basic, that is what it gets.
- Digest is new. NTLMv1 is used when you choose it.
- The login of a server in a Burp options file is taken over, and written back.
  Burp has no "As the proxy asks": such a server is written as Basic, with a mark
  by which WebProbe reads it back as it was. In Burp it sends the password as
  Basic, and saving the file says so.
- Project files and options files hold the password as readable text, as before.

If you used a domain password with an upstream proxy before this version, over a
network that others can read, consider changing it.
