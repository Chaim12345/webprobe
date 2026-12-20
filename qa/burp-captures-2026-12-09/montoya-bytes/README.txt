Montoya ByteArray against Burp Suite Professional 2026.7.1 (build 51467), #635.

ByteArrayCorpus.java  the corpus: 102 calls of ByteArray (creation, access,
                      setBytes, subArray, every indexOf and countMatches
                      overload, withAppended, toString, equality, iteration),
                      each printed as its result or the exception it threw
BurpBytesProbe.java   runs the corpus headless against Burp's own ByteArray
                      (burp.Zg_d, through Burp's object factory, which
                      Install.java sets up)
burp-2026.7.1-bytes.txt  its output; two runs were byte-identical

Left out: countMatches("") and countMatches(Pattern.compile("")) never return
in Burp 2026.7.1 (its loop does not advance on an empty match). WebProbe
counts no matches there instead of hanging.

Run: javac -cp burpsuite.jar:. Install.java ByteArrayCorpus.java BurpBytesProbe.java
     java -Djava.awt.headless=true -cp burpsuite.jar:. BurpBytesProbe
