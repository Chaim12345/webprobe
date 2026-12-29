# Authorization: parameters and a refusal rule for one identity

Target > Authorization > **Session...** of an identity has three things more:

- **Fixed value**, a new kind of rule: the identity's replays carry this value in
  a parameter, for example its own account number. A number in a JSON body stays a
  number.
- **Parameters to remove** from the URL, a form or a JSON body at any depth. The
  request with no credential loses them too.
- **Access is also refused when**: what a refusal looks like for this identity,
  beside the rule for the whole matrix.

A fixed value is saved in the project as you typed it. If the parameter's name says
that it is a secret (`token`, `sid`, `api_key`, `password` and the like), it is not
saved, is hidden in the kept messages, and is asked for again when the project is
opened. In a multipart body parameters are not set or removed, and the row says
so.

In identities given as JSON (`webprobe-headless authz --identities`, the agent tool
`authz_identities_set`): a rule with `"from": "fixed"` and the value in `expr`,
`remove_params` and `refused_if`.
