# Burp Intruder rule functions, read by reflection

Outputs of Burp's own encode, decode, case and hash functions, called by
reflection on the Burp Suite Professional 2026.7.1 jar (build 51467), the
build `/root/burp-re` decompiles.

- `enc-7.1.txt`: the 13 Encode functions (`net.portswigger.Zsh`, chosen by
  `burp.Zgze`), on sample payloads and on all 256 single bytes.
- `rules-7.1.txt`: Decode (`burp.Zel_`), Modify case (`burp.Zfl2`) and the
  hash list (`burp.Zbmn`).
- `edge-7.1.txt`, `ent-7.1.txt`: decoder edge cases and the Latin-1 entity table.

Build a probe with `/opt/BurpSuite/jre/bin/javac -cp in/burpsuite.jar X.java`
and run it with `java -Djava.awt.headless=true -cp in/burpsuite.jar:. X`.

A live Burp 2026.7.3 gave the same results for every Encode type captured, and
the brute-forcer order b, a, bb, ab, ba, aa.
