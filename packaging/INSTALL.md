# Installing WebProbe

Three programs come in every package:

| Program | What it is |
|---|---|
| `webprobe` | the desktop app |
| `webprobe-headless` | proxy, scanner and tools on the command line |
| `webprobe-mcp` | the same tools for an AI agent, over MCP |

Each package has a `.sha256` file beside it. Compare it with `sha256sum -c FILE.sha256` (Linux),
`shasum -a 256 -c FILE.sha256` (macOS) or `Get-FileHash FILE` (Windows).

## Linux, x86-64

Debian 12, Ubuntu 22.04 and newer:

```sh
sudo apt install ./webprobe_*_amd64.deb
```

This installs the libraries the window needs too. On other distributions with glibc 2.35 or newer, unpack the
`.tar.gz` and run `./webprobe`. If a library is missing, it says which one.

## Windows, x86-64

Run `webprobe-*-setup.exe`. It installs for your user, without an administrator, in
`%LOCALAPPDATA%\Programs\WebProbe`, and adds WebProbe to the Start menu and to Settings > Apps, where it can be
uninstalled. `/S` installs without questions, and `/D=C:\some\folder` as the last argument installs elsewhere.

To install nothing, unpack the `.zip` instead and start `webprobe.exe`.

The programs are not signed with a certificate, so Windows may show "Windows protected your PC". Check the SHA-256
first, then choose More info > Run anyway.

`webprobe.exe` opens no console window. Started from a terminal it still writes `--version`, `--help` and errors in
its command line there, but the terminal does not wait for it: the text can come after the next prompt. Once the
window is open, nothing more is written to the terminal; to keep the log, send it to a file
(`webprobe.exe 2> webprobe.log` in `cmd`). Scripts are better served by `webprobe-headless.exe`, which is an ordinary
console program.

The window needs OpenGL 2.1 or newer. A remote desktop or a virtual machine without a graphics driver may not have it;
`webprobe-headless.exe` works there.

## macOS 11 and newer, Apple silicon and Intel

Open the `.dmg` and drag `WebProbe.app` to Applications. It is not signed by a registered developer, so macOS
refuses the first start. Check the SHA-256 first, then try to open the app once and choose System Settings > Privacy &
Security > Open Anyway.

The command-line programs are in `WebProbe.app/Contents/MacOS`.

## What it downloads

Nothing at start, unless you switch on "Automatically update installed BApps on startup" in the extension settings.
`curl` is used when you ask for something from the network: the BApp Store, Help > Check for updates, and a Java
runtime for Java extensions when the machine has none.

## Updating

Help > Check for updates says whether there is a newer release. Close WebProbe and install it over the old one.
Projects and settings are kept outside the program's folder, also when you uninstall.

The licences of the components are in `THIRD-PARTY-LICENSES.txt`.
