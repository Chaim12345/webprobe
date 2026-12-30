# Requests per audited item, 2026-12-30 (#1458)

The practice target of `../baseline-2026-12-29` (329 vulnerable rows, 333 safe twins), scanned with a release build of parity `78bd351a`: the 586 GET seeds of the earlier runs, `scan --crawl --check-stats`, default settings, an empty data folder, loopback only.

| | 2026-12-12 | 2026-12-19 | `78bd351a` | with this change |
|---|---:|---:|---:|---:|
| Requests | 251,581 | 242,455 | 95,023 | 91,319 |
| Active audits | 648 | 644 | 609 | 609 |
| Requests per audit | about 388 | about 376 | about 156 | about 150 |

Burp 2026.7.3 sent about 184 per item on 2026-12-07 (117,470 for 637 items, its crawl not counted). WebProbe's figures count everything it sent.

**No browser.** This machine has no Chromium, so the browser crawl and the DOM checks did not run; the runs of 2026-12-12 and 2026-12-19 had them. They send little next to the HTTP checks, but their rows are missing here: 85 vulnerable rows are found. The runs in the tables below differ in nothing else and can be compared with each other.

The target was built without `golang.org/x/net/http2`, which could not be downloaded, so its HTTP/2 smuggling listeners do not answer. No seed uses them.

## Where the saving since 2026-12-19 comes from

From the light audits of insertion points that keep coming back (#2183, #2194). With "Handling frequent insertion points" off, the same build sends 293,030 requests and reports the same 402 issues, one by one.

| Check | Requests | Share | Per run | With light audits off | With extra checks |
|---|---:|---:|---:|---:|---:|
| sql-injection-boolean | 10,559 | 11.6% | 17.0 | 61,409 | 11,142 |
| sql-injection-time | 6,588 | 7.2% | 10.6 | 33,523 | 16,075 |
| backup-file | 5,888 | 6.4% | 9.7 | 5,888 | 5,910 |
| file-path-traversal | 5,199 | 5.7% | 9.0 | 16,674 | 5,583 |
| web-cache-deception | 5,171 | 5.7% | 8.5 | 5,171 | 5,223 |
| os-command-injection-time | 3,103 | 3.4% | 5.1 | 7,737 | 3,281 |
| xpath-injection | 2,719 | 3.0% | 4.4 | 15,541 | 2,893 |
| server-side-template-injection | 2,686 | 2.9% | 4.3 | 8,447 | 2,987 |
| ldap-injection | 2,679 | 2.9% | 4.3 | 10,749 | 2,876 |
| xss-reflected | 2,572 | 2.8% | 4.1 | 8,982 | 5,249 |
| suspicious-input-transformation | 2,118 | 2.3% | 3.4 | 7,913 | 2,215 |
| os-command-injection | 2,106 | 2.3% | 3.5 | 5,920 | 8,805 |
| code-injection-time | 2,052 | 2.2% | 3.3 | 6,481 | 2,173 |
| sql-injection-error | 1,953 | 2.1% | 3.1 | 11,552 | 2,752 |
| http-response-header-injection | 1,485 | 1.6% | 2.4 | 7,883 | 2,251 |
| spoofable-client-ip | 1,336 | 1.5% | 2.2 | 1,336 | 1,342 |

The second column adds up over all checks to 73,390; the other 17,929 are the crawl, the light audits, the stored input stage and what is sent around the checks. "With light audits off" is the build without this change.

## A round that was sent twice

A relay between scanner and target showed 16% identical requests. About half of them came from the stored input stage. It puts every stored value back before it looks at the pages again. Since the pages left out as copies are looked at too (#2259), it did so a second time for those. On a site with too many pages for rounds, both are now looked at after one round.

| Scan | Before | After | Issues |
|---|---:|---:|---|
| Default settings | 95,023 | 91,319 | the same 402 |
| Extra checks | 147,698 | 144,357 | 544 and 544; one passive issue on `/login` names `pass` instead of `user` |

The stage takes 4.6 s instead of 8.4 s.

Pinned by `many_tokens_are_put_back_once_for_audited_pages_and_copies`.

Most other repeats are the base request, about 8 times for an item: baselines that the checks compare with. They stay.

## Still open

Burp's own split by check, which needs a Burp run.
