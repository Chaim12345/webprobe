# Scope export: a note for each exclude that Burp treats more narrowly

When WebProbe writes `target.scope` (Save project options, `exportProjectOptionsAsJson`), a simple exclude rule that is a literal starting with `http://` or `https://` becomes an anchored prefix, as Burp's simple list only knows prefixes. WebProbe matches such a literal anywhere in the URL, so in Burp the rule excludes less: a URL that only contains the text, for example in its query string, is no longer excluded. The scope is wider on the Burp side. The export now writes one event-log line for each such exclude rule.

Includes get no line: an anchored include can only include less. A rule that was read from a Burp prefix means the same when written back and gets no line.

Fail closed: when an enabled rule has no Burp form at all (a literal that does not start with a scheme, or a hand-written regex), the export writes no `target.scope` section rather than one that is missing a rule. An importing Burp then keeps its own scope, and the event log names each such rule and why. This holds for includes too: an include left unwritten can leave no enabled include, which Burp reads as nothing in scope. A disabled rule is inert and changes nothing. A scope imported from an empty include list exports as an empty include list again, so re-importing it still clears the destination scope.
