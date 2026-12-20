Montoya handler action results against Burp Suite Professional 2026.7.1 (build 51467), #635.

ActionsCorpus.java    the corpus: 55 calls of the proxy HTTP and WebSocket
                      action factories, the HTTP handler actions (continue,
                      drop, spoof) and the WebSocket handler actions, each
                      printed as the action, message, annotations and payload
                      it holds, or the exception it threw
BurpActionsProbe.java runs it headless against Burp's own classes (through
                      Burp's object factory set up by Install.java)
burp-2026.7.1-actions.txt its output; two runs were byte-identical

Run: javac -cp burpsuite.jar:. Install.java ActionsCorpus.java BurpActionsProbe.java
     java -Djava.awt.headless=true -cp burpsuite.jar:. BurpActionsProbe
