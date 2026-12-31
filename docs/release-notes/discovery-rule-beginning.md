# Content discovery: one result for a rule on the beginning of a name

When a server answers every name that begins with `/admin` alike, content
discovery reports `/admin` once. In about one of four such runs it reported
some of the longer names as well, such as `/administrator`: a random name used
to find where the rule begins could happen to match the rule.
