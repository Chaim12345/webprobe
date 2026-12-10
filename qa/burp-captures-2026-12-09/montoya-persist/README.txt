Montoya persistence value types (PersistedObject, PersistedList) as Burp Suite
Professional 2026.7.1 (build 51467) builds them, headless and offline.

PersistCorpus.java makes each call and prints "name = result" or
"name = throws Type: message" (NullPointerException without its message,
which depends on how the class was compiled). BurpPersistProbe.java installs
Burp's own Montoya factory (burp.Zsdk) and runs the corpus:

  javac -cp burpsuite.jar -d cls PersistCorpus.java BurpPersistProbe.java
  java -Djava.awt.headless=true -cp burpsuite.jar:cls BurpPersistProbe | grep -av RUN-END

burp-2026.7.1-persist.txt is that output. The ext_host test
montoya_persistence_values_match_burp runs the same corpus in a real JVM
extension on WebProbe's bridge and requires every line to match.

What it shows, among others: a null key is the key "null"; a null value keeps
its key; key sets are copies in hash order; child objects and lists are stored
by reference; lists not made by the Montoya API are refused; a list's
listIterator, subList and its iterator's remove are not supported, and its
toArray() holds Burp's element holders rather than the values.
