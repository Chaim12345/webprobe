# Subdomain finder: hosts that can be taken over through a dead alias

"Find subdomains", `webprobe-headless subdomains` and the agent's
`enumerate_subdomains` now mark a name that does not resolve because it is an
alias (CNAME) for a name that no longer exists at a hosting service where
anyone can register that name: Azure App Service, Cloud Services, virtual
machines, Storage, Traffic Manager, CDN and API Management, and AWS Elastic
Beanstalk. Whoever registers the name gets the host.

- The alias of every name that does not resolve is shown (`alias` in the JSON
  output). The mark (`free_at`, the service) is set only when the alias leads
  to one of those services and the target has no address either.
- To learn the alias, WebProbe asks the machine's own DNS servers for the
  name's CNAME record. The question goes to the servers the system resolver
  uses already, and to nobody else.
- On Linux and macOS the DNS servers are read from `/etc/resolv.conf`. On
  Windows the question goes through the system's own DNS client.

The mark says the name is free to register, as far as DNS shows. WebProbe does
not try to register it.
