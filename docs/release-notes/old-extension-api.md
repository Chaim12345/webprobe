# Extensions of the older API reach WebProbe's tools

Extensions written for `IBurpExtender`, every Python and Ruby one among them,
could load but stopped at about thirty calls that WebProbe did not answer. They
now reach Repeater, Intruder, Comparer, the Proxy history, the site map, the
scan issues, the cookie jar, the project options and the Collaborator client,
and can add their own tabs to the message editor, payload generators, session
handling actions and scan listeners.

Two things changed for extensions of both APIs:

- The parts of a message that an extension marks as proof of an issue are
  highlighted in the issue and in its report.
- WebProbe's own scan checks attack the insertion points that an extension
  provides, for example a value inside an encoding only the extension knows.
  Until now only the extension's own checks used them. Checks that need a
  Collaborator payload leave these points out.
