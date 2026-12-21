# Team server

`webprobe-server` lets several people share one project: each person's
desktop app follows the project on the server, and comments, highlights and
notes from one person reach the others. The server keeps an audit log of
who changed what. Source: `app/teamserver` (server) and `app/teamclient`
(the client the desktop app uses).

## Build

```sh
cd app && cargo build --release -p webprobe-teamserver --bin webprobe-server
```

## Accounts

There is no self-registration. The operator creates each account on the
server machine. `add` and `rotate` print the account's token once; only its
SHA-256 hash is stored.

```sh
webprobe-server account add ana --data-dir /srv/webprobe-team
webprobe-server account add boaz --data-dir /srv/webprobe-team
webprobe-server account list --data-dir /srv/webprobe-team
webprobe-server account rotate boaz --data-dir /srv/webprobe-team   # new token
webprobe-server account revoke boaz --data-dir /srv/webprobe-team
```

A running server picks up account changes without a restart.

## Serving

Without TLS the server serves only on a loopback address (the default is
`127.0.0.1:8722`). To serve other machines, give it a certificate and key in
PEM form. It then speaks HTTPS and may bind any address:

```sh
webprobe-server serve --data-dir /srv/webprobe-team \
  --listen 0.0.0.0:8722 --tls-cert team.pem --tls-key team-key.pem
```

A non-loopback `--listen` without `--tls-cert` and `--tls-key` is refused,
because the API carries history bodies and bearer tokens.

Clients connect to `https://HOST:8722`. The certificate must name `HOST`
(as a DNS name or an IP address in its subject alternative names). A
certificate from a private CA is trusted when that CA's PEM file is named in
the client's `WEBPROBE_EXTRA_CA` environment variable.

## Projects and members

A person uploads a project from the desktop app and becomes its only admin.
Anyone else needs a role on that project before their client can follow it.
Find the project id, then grant the role on the server machine:

```sh
webprobe-server project list --data-dir /srv/webprobe-team
webprobe-server member set PROJECT_ID boaz annotator --data-dir /srv/webprobe-team
webprobe-server member list PROJECT_ID --data-dir /srv/webprobe-team
webprobe-server member remove PROJECT_ID boaz --data-dir /srv/webprobe-team
```

Roles: `viewer` reads, `annotator` also comments, highlights and edits
notes, `admin` also exports. The account must exist and not be revoked.
The last admin of a project can be neither demoted nor removed. Each change
is written to the project's audit log as made by `(operator)`, with the old
and new role, and takes effect on the running server at once.

The member commands are safe to run while the server is running, and two of
them at once are safe too. Each project directory has a lock file,
`project.lock`. The server and the member commands both take an exclusive
lock on it for the moment they append to the audit log or rewrite the member
list, so audit sequence numbers stay unique and no change overwrites
another. A command that finds the lock taken waits for it, normally a few
milliseconds. The audit record is written before the member list: if the
member list cannot be written, the command fails, the role is unchanged, and
the log holds the attempt followed by a `rejected` record that says so.
The lock file is empty; leave it in place. Keep the data directory on a
local filesystem: file locks are not reliable on every network filesystem.

## Data directory

`--data-dir` holds `accounts.json` and one directory per project (its
snapshot, op log, members, audit log and the `project.lock` lock file). Back it up as a whole; stop the
server or take a filesystem snapshot so the files are consistent.
