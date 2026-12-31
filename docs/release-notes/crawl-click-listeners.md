## The crawl clicks what scripts listen on

The crawl's browser clicked buttons, tabs, menu items and elements with an `onclick` attribute. Many pages attach their click handlers in a script instead, also to a plain `div` or a link to `#`, and what those lead to was not found.

- Every visible element that a script gave a click handler is now clicked too, after the real controls and within the same limit of clicks for each page.
- Of rows that are alike in one list, two are clicked.
- An element of this kind whose text says that it deletes or removes something is not clicked.
- "Click everything the mouse pointer shows as clickable" in the scan configuration also clicks elements that only the pointer marks. It is off by default, and Burp's `crawler.customization.allow_all_pointer_cursor_elements` in a configuration file sets it.
