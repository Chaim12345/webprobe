# Scope export: a note for each exclude that Burp treats more narrowly

When WebProbe writes `target.scope` (Save project options, `exportProjectOptionsAsJson`), a simple exclude rule that is a literal starting with `http://` or `https://` becomes an anchored prefix, as Burp's simple list only knows prefixes. WebProbe matches such a literal anywhere in the URL, so in Burp the rule excludes less: a URL that only contains the text, for example in its query string, is no longer excluded. The scope is wider on the Burp side. The export now writes one event-log line for each such exclude rule.

Includes get no line: an anchored include can only include less. A rule that was read from a Burp prefix means the same when written back and gets no line. Other simple rules that have no Burp form are still left out without a line, as before.
