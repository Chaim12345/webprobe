# Blind XXE is found through the Collaborator

*XML external entity injection* was reported only when a file came back in the
response. A parser can fetch what a document names and show none of it, or load
parameter entities although it was told to load no external entities (#2215).

When reading a file shows nothing and a Collaborator server is configured, the
scan now sends the XML body up to three more times. The document names a
Collaborator address as a parameter entity, as an external entity and as its
DTD. The flaw is reported when the server looks the name up, and the report says
which of the three it was.
