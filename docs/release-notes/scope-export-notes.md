# Scope export: a note for each exclude that Burp treats more narrowly

When WebProbe writes `target.scope` (Save project options, `exportProjectOptionsAsJson`), a simple exclude rule that is a literal starting with `http://` or `https://` becomes an anchored prefix, as Burp's simple list only knows prefixes. WebProbe matches such a literal anywhere in the URL, so in Burp the rule excludes less: a URL that only contains the text, for example in its query string, is no longer excluded. The scope is wider on the Burp side. The export now writes one event-log line for each such exclude rule.

Includes get no line: an anchored include can only include less. A rule that was read from a Burp prefix means the same when written back and gets no line.

Fail closed: when an enabled exclude has no Burp form at all (a literal that does not start with a scheme, or a hand-written regex), the export writes no `target.scope` section rather than one that is missing an exclude. An importing Burp then keeps its own scope, and the event log names each such rule and why. A disabled exclude is inert and changes nothing. An enabled include with no Burp form is still left out without a line, as before: dropping it can only narrow what the export includes, except when no include remains, which is the long-standing "no includes means everything" case.
