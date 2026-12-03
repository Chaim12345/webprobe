# WebProbe user-flow maps (UAR 2026-11-30)

Every diagram below was walked in the live app during the UAR run; the test ids
in brackets are the checks in `scripts/uar/suite.py` that exercise the flow.
Screenshots for each stop are in `storybook/shots/`.

## 1. Shell: reach any tool

```mermaid
flowchart LR
    A[App start] --> B[Dashboard]
    B -->|tab row, 13 tools| C[Target / Proxy / Intruder / Repeater ...]
    B -->|View menu| C
    B -->|Ctrl+K palette| C
    C -->|status bar: Event log| D[Event log dock]
    C -->|status bar: All issues| E[Scanner]
    B -->|WebProbe menu| F[Settings]
    B -->|WebProbe menu| G[Configuration library]
```
Tests: S01, S02, S03, S04, M05, S06 (palette, see D-04).

## 2. Intercept and edit a request

```mermaid
flowchart TD
    A[Browser -> 127.0.0.1:6566] --> B{Proxy > Intercept on?}
    B -->|off| H[(HTTP history)]
    B -->|on| C[Request queue in Intercept tab]
    C --> D[Edit raw request]
    D --> E[Forward]
    E --> F{Match/replace rule?}
    F -->|yes| G[Rewritten request]
    F -->|no| H
    H --> I[Response shown in history]
```
Tests: H01, S05; US-010/US-011/US-012.

## 3. History -> Repeater -> Intruder

```mermaid
flowchart LR
    A[Proxy > HTTP history] -->|select row| B[Request / Response / Inspector panes]
    B -->|Ctrl+R or row menu| C[Repeater tab]
    B -->|Ctrl+I or row menu| D[Intruder]
    B -->|row menu Scan| E[Scanner]
    B -->|row menu Send to Organizer| F[Organizer]
    C -->|Send| G[Response + result line]
    G -->|Action > Send to Repeater| C
    D -->|Positions -> Payloads -> Start attack| H[Attack results]
    H -->|Send to Repeater| C
```
Tests: H02, H09, H10, H11, H12, R01, R03, I01, I02.

## 4. Target: scope and site map

```mermaid
flowchart TD
    A[Target > Scope] -->|+ scope rule| B[Rule row + pattern entry]
    B --> C{Show only in-scope}
    C --> D[Proxy history filter]
    A2[Target > Site map] -->|filter box| E[Narrowed tree]
    E -->|click node| F[Request / Response panes]
    E -->|table row| F
    G[Target > Issues] -->|column header right-click| H[Column chooser]
```
Tests: T01, T02, T03, H06.

## 5. Scan -> issues -> report

```mermaid
flowchart LR
    A[Dashboard or Proxy] -->|New scan| B[Scan launcher]
    B --> C[Scanner > Scan queue]
    C --> D[Scanner > Results]
    D -->|issue row| E[Issue detail + evidence]
    E -->|All issues dock| F[Cross-tool issue list]
```
Tests: S05 (All issues), T03.

## 6. Tools that transform data

```mermaid
flowchart LR
    A[Decoder] -->|paste| B[Decode pane]
    B -->|Smart decode / Base64| C[Second pane]
    C -->|Encode as| D[Round trip]
    E[Comparer] -->|load item 1 / item 2| F[Word / byte diff]
    G[Sequencer] -->|Manual load tokens| H[Analyze now -> entropy]
```
Tests: D01, C01, Q01.

## 7. Project lifecycle

```mermaid
flowchart TD
    A[Project menu] -->|New temporary project| B[Unsaved project]
    A -->|New or open project| C[Chooser]
    A -->|Open recent project| C
    A -->|Save copy| D[project-copy.json + toast]
    A -->|Import project file| E[Project file window]
    A -->|Project file| E
    B -->|Exit with changes| F[Save prompt]
```
Tests: MA2, P01.

## 8. Settings and hotkeys

```mermaid
flowchart TD
    A[WebProbe > Settings] --> B[Settings window]
    B --> C[Search box]
    B --> D[Category list: Hotkeys / Appearance / ...]
    D --> E[Hotkey row: capture, Clear, Reset]
    E --> F[Binding applied to shortcuts]
```
Tests: S08 (search, see D-03), S11.

## 9. Out-of-band and extensions

```mermaid
flowchart LR
    A[Collaborator] -->|Get started / Copy to clipboard| B[Payload]
    B --> C[Use in request]
    C -->|Poll now| D[Interactions table]
    E[Extensions > BApp store / Installed / APIs] -->|Install| F[Extension loaded + toast]
    G[Discover] -->|setup actions| H[Guided setup]
```
Tests: CB01, E01, DS01.
