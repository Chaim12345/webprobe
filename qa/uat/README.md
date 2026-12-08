# WebProbe UAT definitions

This directory is the source-mapped, manual UAT catalog for every app surface and user action
identified in the desktop UI. It complements the dated execution record in
`../MCP-UAT-2026-11-29.md`: definitions say what to replay and what to assert; the dated record
says what was actually exercised.

There was no existing UAT-definition schema or runner in the repository. The YAML files here use
the lightweight `webprobe-uat/v1` convention described below. They are **specifications, not
executable automation**. A runner must not infer permission to perform a gated action from a
definition.

## Definition shape

Each `flows/*.yaml` file contains:

- `schema`, `suite`, and `source_files`: version and the UI implementation files inventoried.
- `flows`: logical journeys, each with an entry point, preconditions, and ordered cases.
- Each case has an ID, human replay steps, action-level control inventory, expected observations,
  a risk classification, and current execution status.
- `status` is one of `not_run`, `partially_exercised`, `observed_pass`, `known_failure`, or
  `blocked`. Only update it with a dated evidence reference.

`risk` values:

| Value | Meaning |
|---|---|
| `ui_only` | No network, persistent writes, destructive changes, or code execution. |
| `temporary_project_write` | Changes only the disposable test project; restore/reset after. |
| `localhost_network` | Sends traffic only to a controlled `127.0.0.1` / `::1` fixture. |
| `network_gated` | May contact a target, public service, or external provider. Human approval and an explicitly authorized destination are required. |
| `destructive_gated` | Deletes, clears, overwrites, exits, or resets state. Use an isolated disposable project and confirm before each action. |
| `code_execution_gated` | Loads or evaluates extension, BCheck, Bambda, macro, or other user-provided code. Do not run untrusted code. |

## Replay rules

1. Read `manifest.yaml` before selecting flows.
2. Use a disposable temporary project and isolated user configuration. The current QA runbook's
   port check is mandatory; do not use port `8080` or `8081`.
3. Default allowed network destinations are loopback only. Built-in sample traffic, public
   Collaborator polling, browser navigation to public sites, AI requests, active scans, Intruder
   attacks, discovery, macro execution, and external extension actions are gated and are not
   included in unattended replay.
4. For a network-gated or destructive action, a human must approve the exact action and target;
   the definition alone is not consent.
5. Record result, app revision, environment, destination, and evidence in a separate run record.
   Never overwrite a previous result or mark a case passed because a screen merely opened.

## Coverage and limitations

The catalog maps the user-facing desktop routes in the current source, including controls exposed
by menus, dialogs, keyboard shortcuts, context menus, and secondary tabs. It also lists controls
that are disabled or intentionally gated. Dynamic controls supplied by third-party extensions
cannot be enumerated from WebProbe source; each installed extension needs its own reviewed
definition before its controls are tested.

Definitions are source-derived and not a claim that every case has been executed. The recent live
UAT only covered a subset; cases retain `not_run` unless there is explicit execution evidence.
