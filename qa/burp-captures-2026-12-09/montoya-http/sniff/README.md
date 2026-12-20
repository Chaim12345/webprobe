# Burp content sniffer corpus

`corpus.b64` holds 7,997 response bodies (one base64 line each): hand-written
cases for every rule of Burp's sniffer, two-fragment mixes, and random byte
strings built from the tokens the rules look for. `burp-2026.7.1-sniff.txt`
is what Burp Suite Professional 2026.7.1 (build 51467) returns for each body
(`S <code>`, Burp's internal MIME code), from `SniffProbe.java` run
headless and offline against `burpsuite.jar`.

WebProbe's port is `app/sidecar/MimeSniff.java`. On 2026-12-10 it returned the
same code as Burp for all 7,997 bodies. A sample of 353 bodies is part of the
Montoya HTTP corpus (`sniff[i]` and `sniffPlain[i]` lines), so the
`montoya_http_messages_match_burp` test keeps checking it.

Rerun against Burp:

    javac -cp burpsuite.jar SniffProbe.java
    java -Djava.awt.headless=true -cp burpsuite.jar:. SniffProbe "" corpus.b64 | grep '^S '

The first argument is a list of encrypted-string ids to decode; pass an empty
string to skip it.
