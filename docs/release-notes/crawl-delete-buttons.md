# The browser crawl leaves "Delete" buttons of forms alone

The crawl presses each submit button of a form, but not one that deletes,
removes or cancels something. With the Obscura browser a later step pressed
those as well when the button had no `type` attribute. It no longer does.
