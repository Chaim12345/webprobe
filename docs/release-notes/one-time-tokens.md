# Forms that share one current token are audited together

Some sites keep only the token they handed out last. While the scanner looked at a form of such a site, a page load by another part of the same scan could end the token it was about to send. The form then looked like one that refuses every token, and its fields were attacked with a dead one: no error, no finding. Page loads of a site now wait for the few requests of such a look.
