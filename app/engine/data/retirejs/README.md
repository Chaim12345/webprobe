# Embedded RetireJS repository

`jsrepository.json` is the vulnerability repository of the open-source
retire.js project (https://github.com/RetireJS/retire.js,
`repository/jsrepository.json`), fetched 2026-12-12. It is licensed under
the Apache License 2.0 (`LICENSE.md`, copied from that project) and is
unmodified.

WebProbe compiles it in as the default repository for the "Vulnerable
JavaScript dependency" check. A `RetireJS/retirejs_repository.json` or
`RetireJS/jsrepository.json` in the WebProbe resource directory still takes
precedence, so a newer repository can be used without a rebuild.
