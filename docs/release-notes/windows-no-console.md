# Windows: no console window beside the app

`webprobe.exe` no longer opens a console window beside its own, and neither do
the programs it starts (Java for extensions, `curl`, `taskkill`).

- Started from a terminal, it still writes `--version`, `--help` and errors in
  the command line there. The terminal does not wait for it, so the text can
  come after the next prompt.
- Once the window is open, Ctrl+C in that terminal, or closing it, no longer
  ends WebProbe. Before, both did.
- `webprobe-headless.exe` and `webprobe-mcp.exe` are console programs as before.
