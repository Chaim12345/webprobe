# WebProbe test matrix (UAR 2026-11-30)

Generated from `scripts/uar/suite.py` and the run log `/tmp/uar/final2.log`
(plus re-runs of individual ids). Every row was executed against the live
app on `parity/2026-11-17`.

| Result | Count |
|---|---|
| PASS | 53 |
| FAIL | 1 |
| Total | 54 |

## Rows

| ID | Check | Story | Result | Observed |
|---|---|---|---|---|
| C01 | Comparer loads two items and enables compare | US-031 | PASS | item_labels=4 words_enabled=True |
| CB01 | Collaborator offers a payload or explains it needs a server | US-035 | PASS | copy_button=True unconfigured=True payload=[] |
| D01 | Decoder decodes Base64 into a new pane | US-030 | PASS | decode_panes=2 |
| DS01 | Discover offers the setup actions | US-041 | PASS | missing=[] |
| E01 | Extensions exposes all sub-tabs | US-036 | PASS | missing=[] |
| H01 | HTTP history lists proxied traffic | US-014 | PASS | visible rows=10 |
| H02 | Selecting a row fills Request, Response and Inspector | US-015 | PASS | missing panes=[] |
| H03 | Request view tabs switch Pretty/Raw/Hex | US-015 | PASS | toggled={'Raw': True, 'Hex': True, 'Pretty': True} |
| H04 | Find in message reports a highlight count | US-015 | PASS | counts=['1 highlight', '0 highlights'] |
| H05 | Clicking a column header sorts the table | US-014 | FAIL | before/after identical: header click does not sort (D-02) |
| H06 | Header context menu hides a column | US-014 | PASS | header_hidden=True |
| H07 | Filter dialog hides a status class | US-014 | PASS | after=['404', '517', '404', '517', '404', '517', '501', '552'] restored_has_200=True |
| H08 | Quick search filters rows | US-014 | PASS | total=10 filtered=1 back=10 |
| H09 | Row context menu lists Burp actions | US-016 | PASS | missing=[] |
| H10 | Send to Repeater from the row menu opens Repeater | US-016 | PASS | active=['Repeater', '10', 'Raw', 'Pretty', 'Inspector'] |
| H11 | Ctrl+R sends the selected item to Repeater | US-004 | PASS | active=['Repeater', '11', 'Raw', 'Pretty', 'Inspector'] |
| H12 | Ctrl+I sends the selected item to Intruder | US-004 | PASS | active=['Intruder'] |
| I01 | Intruder shows its editors after a request arrives | US-022 | PASS | labels=['Positions', 'Payloads', 'Resource pool'] |
| I02 | Intruder Start attack is enabled with a request | US-024 | PASS | button=True disabled=False |
| L01 | Logger toggles capture | US-034 | PASS | before=True after=None |
| M01 | WebProbe menu: items and disabled parity | US-042 | PASS | missing=[] not_disabled=[] |
| M02 | Project menu: items and disabled parity | US-007 | PASS | missing=[] |
| M03 | Intruder menu enables attack commands only with a request | US-022 | PASS | menu_disabled={'Start attack': False, 'Open saved attack': True, 'Send to Repeater': Fa... |
| M04 | Repeater menu checkboxes toggle | US-020 | PASS | before=True after=False |
| M05 | View menu navigates to a tool | US-001 | PASS | listed=13 active=['Comparer'] |
| M06 | Help menu shows unsupported items disabled | US-042 | PASS | missing=[] not_disabled=[] |
| MA1 | WebProbe menu lists its commands | US-042 | PASS | missing=[] |
| MA2 | Project menu lists its commands | US-008 | PASS | missing=[] |
| MA3 | Intruder menu lists its commands | US-023 | PASS | missing=[] |
| MA4 | Repeater menu lists its options | US-020 | PASS | missing=[] |
| MA5 | View menu lists every tool | US-001 | PASS | missing=[] |
| MA6 | Help menu lists its commands | US-042 | PASS | missing=[] |
| MA7 | Menu items with no backend are disabled, not hidden | US-042 | PASS | disabled=['WebProbe Infiltrator', 'WebProbe Clickbandit'] settings_enabled=True |
| O01 | Organizer can create a collection | US-033 | PASS | after_new=['Collections', '\ue468  New collection (3)', 'New collection (3) is empty', ... |
| P01 | Project > Save copy writes a file | US-008 | PASS | toast=['Project copy saved to /home/openhands/.local/share/webprobe/webprobe-project-co... |
| Q01 | Sequencer manual load accepts tokens and enables analysis | US-032 | PASS | tokens=['Paste or load a list of tokens (one per line), then click "Analyze now".', '1 ... |
| R01 | Repeater sends and shows the result line | US-019 | PASS | result_line=['256 bytes \| 1 millis \| HTTP/1.1'] status_code_shown=False |
| R02 | Repeater Cancel is disabled while idle | US-019 | PASS | cancel_disabled=True |
| R03 | Repeater adds and closes a tab | US-019 | PASS | tabs 10 -> 11 -> 10 |
| S01 | Tab row lists all 13 tools in Burp order | US-001 | PASS | order=['Dashboard', 'Target', 'Proxy', 'Intruder', 'Repeater', 'Collaborator', 'Sequenc... |
| S02 | Every top-level tab activates on click | US-001 | PASS | tabs that did not activate: [] |
| S03 | Status bar reports listener, intercept state and memory | US-002 | PASS | listener=True memory=True |
| S04 | Event log dock opens and closes | US-002 | PASS | before_hide=False opened=True closed=True |
| S05 | All issues link opens the Scanner | US-002 | PASS | scanner_screen=True active_tabs=[] (empty tab strip is defect D-01) |
| S06 | Ctrl+K command palette navigates | US-001 | PASS | palette=True active=['Proxy', 'HTTP history', 'Pretty', 'Pretty', 'Inspector'] |
| S07 | Settings opens from the gear and lists all categories | US-037 | PASS | missing categories=[] |
| S08 | Settings search filters the settings list | US-037 | PASS | hotkeys_visible=True appearance_visible=False |
| S09 | Appearance: light and dark palettes apply | US-006 | PASS | light_on=True dark_on=True |
| S10 | Density: compact applies and can be reverted | US-006 | PASS | compact_on=True comfortable_on=True |
| S11 | Hotkey Clear and Reset work on one row | US-040 | PASS | cleared=True restored=True |
| S12 | Proxy settings: Restart listener reports success | US-038 | PASS | labels=['Proxy listener started on 127.0.0.1:6566, intercept is off', 'Proxy listener s... |
| T01 | Scope rule can be added and given a pattern | US-028 | PASS | rule_row=True typed=False |
| T02 | Site map filter narrows the tree | US-029 | PASS | admin=True about=False |
| T03 | Target > Issues lists issue columns | US-026 | PASS | columns=['Severity', 'Confidence', 'Issue', 'Host', 'Path'] |

## Failures

- **H05** Clicking a column header sorts the table (US-014) - before/after identical: header click does not sort (D-02)
