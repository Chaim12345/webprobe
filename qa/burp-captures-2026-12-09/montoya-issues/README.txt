Montoya AuditIssue and AuditIssueDefinition against Burp Suite Professional 2026.7.1 (build 51467), #635.

AuditIssueCorpus.java  the corpus: 44 calls (getters, the service parsed from
                       the base URL, null and bad arguments, the array and
                       list overloads, list mutability, equality, the
                       definition and its type index), each printed as its
                       result or the exception it threw
BurpIssueProbe.java    runs it headless against Burp's own classes (burp.Zpwe,
                       burp.Zeko, through Burp's object factory set up by
                       Install.java)
burp-2026.7.1-issues.txt  its output; two runs were byte-identical

Run: javac -cp burpsuite.jar:. Install.java AuditIssueCorpus.java BurpIssueProbe.java
     java -Djava.awt.headless=true -cp burpsuite.jar:. BurpIssueProbe
