# Items imported from a Burp project keep their numbers

Burp's item numbers have gaps, and the import numbered the items 1, 2, 3, so
"item 1486" in a report was another item in WebProbe. A project made from a
Burp project now has Burp's numbers. Items added to a project that has a
history of its own come after it; HTTP history then shows the column "Burp #",
and `history_rows` and `history_read` give `burp_number`.
