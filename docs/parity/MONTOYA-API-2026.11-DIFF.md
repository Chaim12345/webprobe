# Montoya API: 2026.7 (WebProbe's pin) against Burp 2026.11.3

Roadmap task RV-10, the API table half. Compared on 2026-12-23.

**Result: no difference.** An extension compiled against the API in Burp 2026.11.3
sees the same types and members as one compiled against `montoya-api` 2026.7.

## What was compared

| Side | File | SHA-256 |
|---|---|---|
| WebProbe's pin | `montoya-api-2026.7.jar` from Maven Central, pinned by URL and hash in `.github/actions/montoya-api/action.yml` | `cb852b7b883290fcc1d21b13d80fa10f5b13a0f57335d710d2b1e5956ecb2a94` |
| Burp Suite Professional 2026.11.3 (build 55239) | `burp/api/montoya/` inside `burpsuite_v2026.11.3.jar` | `2284d7337bc0d3f1189094197720af68a013daab649c02da476559af2c1caec2` (the whole Burp jar) |

Method: `javap -protected -constants` on every class under `burp.api.montoya`,
once plain and once with `-s` (descriptors), compared type by type, plus a
byte comparison of each class file. The same script, run on 2026.4 against
2026.7, does report added and changed types.

| Count | 2026.7 | 2026.11.3 |
|---|---|---|
| Class files | 282 | 282 |
| Interfaces, enums, classes, records | 218, 58, 6, 0 | 218, 58, 6, 0 |
| Members listed by `javap` | 2123 | 2123 |
| Class files that are byte for byte the same | 282 | 282 |

## Types added

None.

## Types removed

None.

## Members added, removed or changed

| Type | Member before | Member after | WebProbe: implemented / not implemented / type absent |
|---|---|---|---|
| (none) | | | |

There are no added or changed members, so there is nothing to look up in the
sidecar (`app/sidecar/*.java`).

## What to do

1. Nothing to port. No member can fail with `AbstractMethodError` or
   `NoSuchMethodError` because an extension was built against 2026.11.3 instead
   of 2026.7, so there is no list to order by use.
2. Keep the 2026.7 pin. Run this comparison again when the Burp build or the
   pinned jar changes.

This says nothing about behaviour: Burp 2026.11.3 can act differently behind the
same signatures, and the corpus half of RV-10 covers that. It also says nothing
about calls WebProbe does not support in either version; those throw
`UnsupportedOperationException` and are listed in
[MONTOYA-COVERAGE.md](../MONTOYA-COVERAGE.md). Jars older than 2026.7 are outside
this table.
