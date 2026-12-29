# An installer for Windows and a disk image for macOS

- **Windows:** `webprobe-*-setup.exe` installs for the current user without an
  administrator, adds WebProbe to the Start menu and to Settings > Apps, and updates
  an older copy in place. Uninstalling keeps projects and settings. The `.zip` is
  still there for those who want to install nothing.
- **macOS:** WebProbe comes as a `.dmg` instead of a `.zip`: open it and drag
  WebProbe to Applications. It holds both the Apple silicon and the Intel program.
- **Linux:** the `.deb` and the `.tar.gz` are as before, and the `.deb` is now also
  tried on Ubuntu 26.04 and Debian 13.

None of them is signed with a certificate; `README.md` in each package says how to
open it.
