# Restart of a saved project (Burp Suite Professional 2026.11.3, build 55239)

Evidence for #1313 (F-19). `RestartProbe.java` is a purpose-built Montoya extension, not a BApp. It reads Burp's own Swing tree: the main tab bar (`burpTabBar`), the "Task execution is paused" bar (`dashboardTasksPausedWarningBar`) and each Dashboard task row (`taskListEntryN`, with its visible Pause or Resume button).

- **Phase 1** (new project file, no marker file): resume task execution, pause task 2 (the live audit), click the Repeater tab with a real mouse click (`java.awt.Robot`), then shut Burp down (`burpSuite().shutdown()`, which saves the project). Output: `burp-2026.11.3-phase1.txt`.
- **Phase 2** (the same project file reopened): read the same state after 10 s and again 15 s later. Output: `burp-2026.11.3-phase2.txt`; with `--unpause-spider-and-scanner` added: `burp-2026.11.3-phase2-unpause-flag.txt`.

Burp was started from the command line on Xvfb (`--project-file`, `--config-file`, `--user-config-file`).

Observed:
- A paused task reopens paused, and a task that was running reopens running (`taskListEntry2 ... button=Resume`, `taskListEntry1 ... button=Pause`).
- The selected main tab is not restored: phase 1 ends on Repeater, phase 2 opens on Dashboard and stays there. An earlier run that selected the tab with `setSelectedIndex` gave the same result.
- Task execution as a whole starts paused at every start ("Task execution is paused" bar shown), for the new project in phase 1 too, and also with `--unpause-spider-and-scanner`. Resuming it in phase 1 does not carry over to phase 2.
