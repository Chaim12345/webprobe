Montoya value objects of the remaining factory groups against Burp Suite Professional 2026.7.1 (build 51467), #635.

MiscCorpus.java    the corpus: AI messages and prompt options, request and
                   engine options, resource pools, sourced requests, session
                   action results, payload processing results, menus, hot
                   keys, selections, crawl and audit configurations, audit
                   results and Collaborator interaction filters; objects are
                   printed through their API interfaces' getters only
BurpMiscProbe.java runs it headless against Burp's own classes (through
                   Burp's object factory set up by Install.java)
burp-2026.7.1-misc.txt its output; two runs were byte-identical

SecretKey is not covered: Burp creates it through its Collaborator runtime,
which a headless probe does not have.

Run: javac -cp burpsuite.jar:. Install.java MiscCorpus.java BurpMiscProbe.java
     java -Djava.awt.headless=true -cp burpsuite.jar:. BurpMiscProbe
