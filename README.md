<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/puakiller-dark.svg">
    <img alt="PUA Killer" src="assets/puakiller.png" width="480">
  </picture>
</h1>

A brainless executable for removing PUAs, made for the brainless masses who install them.

[Download for Windows](https://pua.nep.red/) · [Releases](https://github.com/TOTH-INC/puakiller/releases) · [Add a PUA](library/README.md) · [Logs & builds](rust/README.md)

You clicked **Next** six times without reading. Read this bit, genius.

**Cleanup starts on launch and permanently deletes confirmed PUA executables.** Name matches alone get logged.

**WPS Office users** — From v2.1.11, a normal launch automatically attempts to [uninstall classic WPS Office for the current user](rust/README.md#current-user-wps-uninstall). Close WPS first. No arguments needed.

**Running as SYSTEM?** Both builds can uninstall verified machine-wide WPS Office. From v2.1.7 they also permanently delete verified classic WPS editor EXEs from user profiles, leaving the rest of each per-user install in place. From v2.1.10 they also remove the two verified WPS installer builds under each profile’s Downloads folder. They then [protect missing AppData folders](library/README.md#reinstall-protection-acls) across local profiles.

From v2.1.0, each [release](rust/automation/README.md) includes two unsigned Windows x64 downloads. Check `SHA256SUMS.txt` before running either.

- **`puakiller-l.exe`** works offline with bundled rules. [Source](puakiller-l.rs)
- **`puakiller-o.exe`** v2.1.1+ checks signed rules each time you run it. If the check fails, it only reports detections. [Source](puakiller-o.rs)

Adding a PUA? [Edit one JSON file](library/README.md). From v2.1.12 both releases use the same reviewed rules at publication. Download the newest offline EXE for updates.
