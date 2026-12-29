# Authorization: match and replace for one identity

Target > Authorization > **Session...** of an identity has **Match and replace**:
regular expressions over the URL's path and query, each header line, or the body
of its replays. `$1` stands for a group. A header line replaced by nothing is
taken out, and the length of a changed body follows.

The rules run in their order, after parameters are set and removed and before the
values taken from answers are put in. They do not touch the original request, the
other identities or "No credential". When a rule makes a URL that is out of scope
or cannot be sent, that cell is "Not sent" and says why.

The rules are saved in the project as typed: a secret belongs in the identity's
cookie or header fields. In identities given as JSON it is
`"replace": [{"part": "url|header|body", "find": "...", "with": "..."}]`.
