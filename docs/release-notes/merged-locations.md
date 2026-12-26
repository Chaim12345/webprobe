# Merged findings name their locations

A passive finding at ten or more locations of a host is shown as one entry.
That entry now lists the locations in its text, up to 200 of them, in every
view and report. Before, it held the messages of the first nine and said
nothing about the others (#2209).

The reported path also covers a location that is found later: an entry for
`/shop` becomes one for `/` when `/account` has the same problem.

To list each location as a finding of its own, set
`scanner.audit_optimization.consolidate_passive_issues` to `false` in the scan
configuration.
