Montoya core value types against Burp Suite Professional 2026.7.1 (build 51467), #635.

CoreValuesCorpus.java  the corpus: 71 calls of HttpService, Range, Marker,
                       Annotations, HighlightColor, HttpHeader and
                       HttpParameter (creation, odd arguments, equality,
                       text), each printed as its result or the exception it
                       threw
BurpCoreProbe.java     runs it headless against Burp's own classes (through
                       Burp's object factory set up by Install.java)
burp-2026.7.1-core.txt its output; two runs were byte-identical

Run: javac -cp burpsuite.jar:. Install.java CoreValuesCorpus.java BurpCoreProbe.java
     java -Djava.awt.headless=true -cp burpsuite.jar:. BurpCoreProbe
