Montoya Intruder value types against Burp Suite Professional 2026.7.1 (build 51467), #635.

IntruderCorpus.java   the corpus: 53 calls of HttpRequestTemplate (given
                      offsets, and Burp's automatic insertion points for
                      query, cookie, form, JSON, XML and multipart requests
                      with both generation options), GeneratedPayload and
                      PayloadProcessingResult, each printed as its result or
                      the exception it threw
BurpIntruderProbe.java runs it headless against Burp's own classes (through
                      Burp's object factory set up by Install.java)
burp-2026.7.1-intruder.txt its output; two runs were byte-identical

Run: javac -cp burpsuite.jar:. Install.java IntruderCorpus.java BurpIntruderProbe.java
     java -Djava.awt.headless=true -cp burpsuite.jar:. BurpIntruderProbe
