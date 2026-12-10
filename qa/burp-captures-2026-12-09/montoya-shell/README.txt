Montoya shellUtils() against Burp Suite Professional 2026.7.1 (build 51467), #635.

ShellCorpus.java   the corpus: 43 calls of ShellUtils and ExecuteOptions, each
                   printed as its result or the exception it threw
BurpShellProbe.java runs the corpus headless against Burp's own ShellUtilsImpl
                   (burp.Zibs) and ExecuteOptions (burp.Zipx, through Burp's
                   object factory, which Install.java sets up)
burp-2026.7.1-shell.txt  its output; two runs were byte-identical

Two things are left out on purpose because they come from the JVM, not Burp:
the JDK's text for a program that cannot be started (Burp only wraps it), and
ExecuteOptions.toString (a record whose field names are obfuscated in Burp).

Run: javac -cp burpsuite.jar:. Install.java ShellCorpus.java BurpShellProbe.java
     java -Djava.awt.headless=true -cp burpsuite.jar:. BurpShellProbe
Commands used: echo, printf, sh, sleep (sleep 3 at most; a timeout case runs
about 4 s in all).
