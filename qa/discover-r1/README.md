# Discover — hero, setup checklist and CA actions parity (part of #605)

Evidence slice for the Discover tab. Both tools' Discover
tabs are driven live: Burp's hero/social/feature cards
(scrolled) against WebProbe's hero, link cards and live
"Set up WebProbe" checklist, with WebProbe's Send sample
traffic, Copy CA certificate and Export CA certificate
actions exercised end-to-end (toasts and the written PEM
file verified on disk; the certificate itself is not
committed). Screenshots are client-area crops with the
main-window title/licence row removed; no
decompile-derived material and no Burp-internal identifiers
beyond observed UI text.

## Probes (literal as clicked)

| # | Input | Where |
|---|---|---|
| A | "Send sample traffic" button | WebProbe Discover |
| B | "Copy CA certificate" button | WebProbe Discover |
| C | "Export CA certificate" button (writes `webprobe-ca.pem` in the working directory) | WebProbe Discover |

## Burp observations

Layout: full-width hero ("Burp, redefined." + Burp AT
intro + Launch Burp AT / Learn more), a social-proof card
row, then "Discover more" feature cards. No setup
checklist, sample-traffic action or CA actions.

| Claim | Evidence |
|---|---|
| Hero promotes Burp AT with Launch Burp AT and Learn more buttons ("Live in public beta for Burp Suite Professional users") | `shots/01` |
| Card row: Web Security Academy (274 interactive labs), Documentation (250+ pages), Discord (18,000+ members), LinkedIn (160,000+ followers), YouTube (40,000+ subscribers) | `shots/01`, `shots/02` |
| "Discover more" cards include command palette, Bambda customisation, scanning extension and sharing-findings features | `shots/02` |

## WebProbe observations

Layout: plain "WebProbe" hero ("Intercept, replay, fuzz
and audit HTTP traffic from one window."), three link
cards (Documentation / Keyboard shortcuts / Command
palette), then the live setup checklist and CA actions.

| Claim | Evidence |
|---|---|
| Hero has no promo buttons or social cards | `shots/03` |
| Cards: Documentation ("Burp Suite desktop documentation (opens the browser)"), Keyboard shortcuts ("Settings > Hotkeys"), Command palette ("Ctrl+K") | `shots/03` |
| "Set up WebProbe — 2/4 steps done" checklist with live states: Proxy listener running (OK, 127.0.0.1:18080), HTTPS interception working (--), Traffic is flowing (OK, history count), Intercept holds messages (--, off) | `shots/03` |
| Send sample traffic increments the history count (7 → 8) and toasts "Sample traffic: HTTP/1.1 200 OK" | `shots/04` |
| Copy CA certificate toasts "CA certificate copied (PEM)" | `shots/05` |
| Export CA certificate writes `webprobe-ca.pem` (verified on disk, first line `-----BEGIN CERTIFICATE-----`) and toasts "CA written to /tmp/wq-org/webprobe-ca.pem" | `shots/06` |

## Comparison

Matches (same observed behaviour both tools): a Documentation
entry point exists on both tabs (Burp social card
"Documentation — 250+ pages"; WebProbe card "Documentation —
Burp Suite desktop documentation (opens the browser)").

Divergences — each filed separately as an owner decision
(match Burp or keep WebProbe's behaviour as an intended
difference):

1. Hero/promotional content (#1036): Burp AT hero + social
   proof + feature cards (Burp) vs plain product hero
   (WebProbe).
2. Setup checklist (#1037): live 4-step checklist only in
   WebProbe.
3. CA actions (#1038): Copy/Export CA certificate actions
   exist only in WebProbe's Discover; the Documentation
   entry point is shared (see Matches).
4. Sample traffic (#1039): Send sample traffic action only
   in WebProbe.

Not driven: card/link destinations (external browser),
Burp's Launch Burp AT flow, checklist Hide button.

## Gaps filed

- #1036 — Hero/promotional content differs (owner decision).
- #1037 — Setup checklist exists only in WebProbe (owner
  decision).
- #1038 — CA actions exist only in WebProbe Discover (owner
  decision).
- #1039 — Send sample traffic exists only in WebProbe
  (owner decision).

## Evidence index

- `shots/01` Burp Discover hero + social cards.
- `shots/02` Burp Discover more feature cards.
- `shots/03` WebProbe Discover (hero, cards, checklist).
- `shots/04` WebProbe after Send sample traffic (8 requests, toast).
- `shots/05` WebProbe Copy CA certificate toast.
- `shots/06` WebProbe Export CA certificate toast.
