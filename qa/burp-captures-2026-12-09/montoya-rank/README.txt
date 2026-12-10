Montoya utilities().rankingUtils() as Burp Suite Professional 2026.7.1
(build 51467) ranks, headless and offline.

RankCorpus.java builds eleven fixed response sets (identical pages, one
outlier among ten, reflected values, a missing response, JSON, redirects and
headers, plain text with colons and lines, markup-only changes, a single
response, only missing responses, and a Turbo-Intruder-like run of twenty),
prints each response's ten ranking attributes (the types burp.Zbrx reads), the
ranks in list order, and the order Collections.sort gives. BurpRankProbe.java
installs Burp's own Montoya factory (burp.Zsdk) and ranks with Burp's
implementation (burp.Zb1o):

  javac -cp burpsuite.jar -d cls RankCorpus.java BurpRankProbe.java
  java -Djava.awt.headless=true -cp burpsuite.jar:cls BurpRankProbe | grep -av RUN-END

burp-2026.7.1-rank.txt is that output; three runs gave the same bytes. The
ext_host test montoya_ranking_matches_burp runs the same corpus in a real JVM
extension on WebProbe's bridge and requires every line to match.

What Burp does (burp.Zbrx, Zs00, Zcr8, Zuy3, Z_f): every distinct value an
attribute takes multiplies that attribute's weight by 0.9; only attributes
with more than one value count; a response scores the sum of weight divided
by how many responses share its value, and its rank is round(score x 10000).
A response that is missing ranks -1. The list keeps its order; compareTo puts
the higher rank first.
