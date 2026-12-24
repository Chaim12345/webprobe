# Team server

`webprobe-server` lets several people share one project: each person's
desktop app follows the project on the server, and comments, highlights and
notes from one person reach the others. New traffic a member records can be
added to the shared history too. The server keeps an audit log of who
changed what, with a hash chain that shows when the log was altered. Source: `app/teamserver` (server) and `app/teamclient`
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

A server holds 64 projects. To make room, or to end a project, retire it:

```sh
webprobe-server project retire PROJECT_ID --data-dir /srv/webprobe-team
```

This writes a `retire` record to the project's audit log and moves its
directory to `retired/` in the data directory. Nothing is deleted. It takes
effect on the running server at once: requests get 404, and an open live feed
ends at its next message. Export the project first if its members still need
it. To bring it back, move the directory back to `projects/`. `project list`
also names, on the error output, a directory that counts towards the 64 and
holds no readable project; `project retire` moves that away too.

## Shared history

The upload holds the history as it was at that moment. After it, a member
with the `annotator` or `admin` role can add new history items, and every
member receives them: live on the feed while connected, and from the
history endpoint when attaching later. Each item keeps the identity
(`item_uuid`) its recorder gave it; the server stores the first item it
sees under an identity and drops repeats. Shared history is append-only:
there is no delete.

The desktop app does not send new traffic yet. The server and the client
library (`app/teamclient`) do; the wiring into the app is separate work.

| Request | Who | What |
| --- | --- | --- |
| `POST /v1/team/projects/{id}/history` | annotator, admin | Add a batch: `{"op_id": "...", "items": [...]}`. |
| `GET /v1/team/projects/{id}/history?after=SEQ&limit=N` | any member | The added history, as whole batches, oldest first. |

An item is `item_uuid`, `timestamp`, `method`, `host`, `port`, `tls`,
`path`, `status`, `request_b64`, `response_b64` (absent without a
response) and `source` (`proxy`, `scanner` or `crawler`). The message bytes
are exact, base64 in the JSON.

Caps on one batch. A batch past any of them is refused whole with status
413 and a message that names the cap:

| Cap | Value |
| --- | --- |
| Items per batch | 100 |
| Bytes per item (request, response and text fields) | 4 MiB |
| Bytes per batch | 16 MiB |
| Added history per project (`history.log`) | 4 GiB, then 429 |

`GET .../history` answers `{"batches": [{"seq", "ts", "user", "items"}],
"next", "seq"}`. `after` is the `seq` of the last batch already read (0
from the start), `limit` is the most items (1 to 500, default 100; a page
always holds at least one whole batch), and `next` is the `after` for the
following page, null on the last.

The audit log gets one record per accepted batch: who, how many items and
their identities. Bodies never go into the audit log. A refused batch is
recorded as `rejected` with the reason.

Export (`GET .../export`, admins) includes the added history: the items are
merged into the exported project as history rows after the uploaded ones.
A project with added history is therefore written out again by the server
and is not byte-identical to the upload; a project without any is exported
exactly as stored. An export that would pass the project format's 1 GiB
limit fails; read the added history from `GET .../history` in that case.

Everyone who can read the project can read the added history, bodies
included, viewers too. That is the same rule as for the uploaded history.

## Audit log integrity

Each audit record carries `prev`, the SHA-256 of the record before it. The
first record of a project chains from a fixed value that includes the
project id. Changing, removing or inserting a record breaks the link of the
record after it. To check a project's log:

```sh
webprobe-server audit verify PROJECT_ID --data-dir /srv/webprobe-team
```

It prints the number of records, `chain: ok` and the head hash (the hash of
the newest record), and exits 0. At the first broken link it prints the
file, line and sequence number and exits 1. It is safe to run while the
server is running.

A chain alone does not stop someone who can write the data directory from
rewriting the whole log and recomputing every hash, or from cutting records
off the end. The head hash is the protection against that. Keep it
somewhere the server's administrators cannot write (a ticket, another
machine), and give it back on a later run:

```sh
webprobe-server audit verify PROJECT_ID --data-dir /srv/webprobe-team \
  --expect-head 3f1c...
```

This also exits 1 when no record with that hash is in the log any more.
The more often the head is saved, the less can be removed unseen: records
written after the last saved head are not covered.

A log written by an older server has no `prev` fields. It still reads.
The chain starts at the first record written by this version, which chains
from the last old line; `audit verify` says how many old records the chain
does not cover.

## Audit log retention

By default the audit log grows without limit. To cap the live log:

```sh
webprobe-server serve --data-dir /srv/webprobe-team --audit-max-records 100000
```

When a project's `audit.log` holds more than N records, all of them move to
`audit-archive-<first seq>-<last seq>.jsonl` in the project directory, and
`audit.log` starts again with one record (`op` `audit_archive`, user
`(server)`) that names the archive and carries the hash of its last record.
Nothing is deleted, sequence numbers keep counting, and the audit endpoint
and the export still return every record. `audit verify` follows the chain
through the archives. The smallest N is 2.

Leave the archive files in the project directory. If one is moved away,
`audit verify` reports it as missing and exits 1, and the audit endpoint
returns only the records after it. The server checks the cap after a
request that writes audit records; a record written by the `member` command
is counted at the next such request.

## Data directory

`--data-dir` holds `accounts.json` and, in `projects/` (and `retired/`), one
directory per project: its snapshot, op log (`ops.log`), added history (`history.log`), members, audit
log (`audit.log` and any `audit-archive-*.jsonl`) and the `project.lock`
lock file. Back it up as a whole; stop the server or take a filesystem
snapshot so the files are consistent.
