# Form checks, Refresh headers and imported interception rules

- "Remove JavaScript form validation" removes every event handler of forms and input fields, such as `onblur`, no longer only a form's `onsubmit`. Buttons and other elements keep theirs.
- "Convert HTTPS links to HTTP" also changes the address of a `Refresh` header.
- Interception rules for a header or the body are taken over from a Burp options file. They were left out, with a note, because Burp's names for them were not known; the export writes these names now.
