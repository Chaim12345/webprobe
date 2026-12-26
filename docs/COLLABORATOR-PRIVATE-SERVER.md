# Running a private Collaborator server for WebProbe

WebProbe's Collaborator client speaks the interactsh protocol. A private
server is projectdiscovery's `interactsh-server` on a host you control. This
page sets one up and points the desktop app and `webprobe-headless` at it.

Running a server that answers DNS, HTTP and SMTP from the internet is an
operations commitment: you need to patch it, watch it, and decide how long
interactions are kept.

## 1. Host and DNS

- A host with a public IPv4 address (IPv6 optional) and inbound UDP/TCP 53,
  TCP 80, 443, 25 and 587 open.
- A domain you control, for example `oast.example.com`. At the parent zone,
  delegate it to the host:

  ```
  oast.example.com.       NS   ns1.oast.example.com.
  ns1.oast.example.com.   A    203.0.113.10
  ```

  Every name under `oast.example.com` then resolves through the server, which
  is how DNS interactions are seen.

## 2. Install the server

```sh
go install github.com/projectdiscovery/interactsh/cmd/interactsh-server@latest
```

Version 1.4.1 was used in the end-to-end check below. Stop
`systemd-resolved` or any other service on port 53 first.

## 3. Certificates

Either let the server get a Let's Encrypt wildcard certificate itself (it
answers the DNS-01 challenge; leave out `-cert`/`-privkey`), or give it your
own:

```sh
interactsh-server -d oast.example.com -ip 203.0.113.10 \
  -cert /etc/oast/chain.pem -privkey /etc/oast/key.pem \
  -t "$(cat /etc/oast/token)" -eviction 14
```

- `-t` requires a token from clients. Generate one (`openssl rand -hex 24`)
  and keep it out of project files.
- `-eviction N` is the server-side retention: interactions not polled within
  N days are dropped.
  This is the counterpart of Burp's private Collaborator `interactionRetention`
  (Burp 2026.11): Burp's default is 14 days, so `-eviction 14` matches it, and
  `-no-eviction` matches `"unlimited"`. As with Burp, the server may still drop
  interactions under memory pressure.

If the certificate is from a private CA, the WebProbe machine must trust it:
set `WEBPROBE_EXTRA_CA=/path/to/ca.pem` in the environment WebProbe starts
in. WebProbe never turns certificate checks off.

## 4. Point WebProbe at it

- **Desktop:** Collaborator tab > settings (gear) > server
  `oast.example.com` (add `:port` when the API is not on 443) and the token,
  then **Use server**. The same panel sets the poll interval and how long the
  client keeps interactions (retention). Both are saved in the project; the
  token is not.
- **Headless scan:**

  ```sh
  export OAST_TOKEN=...   # the server token
  webprobe-headless scan https://target.example/ --crawl \
    --collaborator oast.example.com --collaborator-token-env OAST_TOKEN \
    --collaborator-wait 30 --report report.html
  ```

- **Headless proxy:** the same `--collaborator` options, or
  `--collaborator-from-project` to use the server saved in `--project FILE`.
  Either way, the project's poll interval and retention apply, as in the
  desktop app.

## Calls that arrive after the scan

A call can come hours after the request that caused it: a queued job, a page
someone opens later. A project keeps what is still waiting, so the next run
that uses the same server collects and reports it:

```sh
webprobe-headless scan https://target.example/ --project app.webprobe \
  --collaborator-from-project --collaborator-wait 30
```

In the desktop app, open the project and click **Use server**. New payloads are
always made with a new session; a saved one is only polled. Sessions are kept
for 30 days, the newest 10, and about 1 KB per waiting id.

The project file holds the keys that read those calls. Anyone who has the file
can read them until the server forgets the session, so treat it like the rest
of the engagement's data. Settings exports and a team server's copy do not
include them.

## 5. Check it works

1. Run `interactsh-client -s oast.example.com -t <token>` from any machine,
   then `nslookup <printed host>`. The client should print a DNS interaction.
2. Scan a deliberately vulnerable target with a blind SSRF or out-of-band
   injection. `External service interaction (DNS)` / `(HTTP)` or the check's
   own issue should be reported.

## Verified so far

`qa/collab-interactsh-2026-12-11/` ran steps 2 to 5 on one machine, with
loopback in place of a public IP and a private mount namespace in place of
DNS delegation. A WebProbe scan reported the target's blind SSRF rows from
real interactsh interactions. That run also found and fixed a bug: WebProbe's
payload ids used characters the server rejects. A public deployment on a
fresh VM (step 1 with real delegation) has not been done yet.
