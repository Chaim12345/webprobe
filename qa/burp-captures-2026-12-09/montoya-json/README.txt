Montoya JSON nodes against Burp Suite Professional 2026.7.1 (build 51467), #635.

JsonCorpus.java       the corpus: 180 calls (JsonNode.jsonNode parsing of
                      valid and invalid text, every node factory, object and
                      array editing, typed getters, conversions and
                      serialisation), each printed as its result or the
                      exception it threw; toJsonString newlines are written
                      as \n so each result stays on one line
BurpJsonProbe.java    runs it headless against Burp's own classes (through
                      Burp's object factory set up by Install.java)
burp-2026.7.1-json.txt its output; two runs were byte-identical

Run: javac -cp burpsuite.jar:. Install.java JsonCorpus.java BurpJsonProbe.java
     java -Djava.awt.headless=true -cp burpsuite.jar:. BurpJsonProbe
