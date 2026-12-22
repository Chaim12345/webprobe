# Database projects (`.wpdb`)

A WebProbe project is normally one JSON document. A project whose file
name ends in `.wpdb` is stored as a SQLite database instead. The choice is
made by the file name on save, from every entry point: the desktop app
(New project, Save as), `webprobe-headless proxy|scan|api --project
FILE.wpdb`, and the `project_save` / `project_open` tools. On load the
format is read from the file itself, so a database opens whatever it is
named.

The desktop app's own project (the one it keeps in its data directory when
no file is named) is a database, `webprobe-project.wpdb`, unless a
`webprobe-project.json` from an earlier version is already there; that one
keeps being used. A project named in the start window is a `.wpdb` file
unless "Store a project named here as a single .burp file" is ticked.

## When to use it

| | JSON (`.burp`, any other name) | Database (`.wpdb`) |
|---|---|---|
| A save | rewrites the whole file | writes only history items that are new or changed since this process last saved the file |
| Size limit | 1 GB | none |
| First save, load | faster | slower |
| File size | smaller | about a quarter larger |
| Readable with | a text editor | `sqlite3` |

Measured on one 4-core Linux container (release build, 6 KB responses,
`cargo run --release -p webprobe-engine --example proj_bench -- N DIR`):

| History items | Form | First save | Save after 100 new items | Load | File |
|---:|---|---:|---:|---:|---:|
| 20,000 | JSON | 205 ms | 207 ms | 163 ms | 129 MB |
| 20,000 | database | 346 ms | 31 ms | 200 ms | 165 MB |
| 100,000 | JSON | 877 ms | 1,039 ms | 697 ms | 644 MB |
| 100,000 | database | 1,670 ms | 129 ms | 856 ms | 822 MB |

The database form helps a long session with a large history, where the
once-a-minute autosave otherwise rewrites the whole project, and it is
the only form that holds more than 1 GB. For a small project the JSON
form is as good or better.

## What is in the file

- `meta`: `format`, `document` (the same JSON document as the file form,
  without its history) and `generation`.
- `history`: one row per proxy history item, as the JSON the file form
  writes for it.
- `history_order`: the order of the items.

Only proxy history is stored row by row. Issues, WebSocket history, the
Logger and settings are in `document` and are rewritten on every save.

The rollback journal is used, not WAL, so a closed project is a single
file that can be copied. A save is one transaction: a failed save leaves
the previous project intact.

The first save of a process to an existing database rewrites its history
whole, as does a save after another process wrote the file.

## Converting

Open the project and save it under the other kind of name: Save as in the
desktop app, or `project_open` followed by `project_save` through the API.
