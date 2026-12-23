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

**Running as SYSTEM?** From v2.1.6 both builds can uninstall verified machine-wide WPS Office installations. They then [protect approved AppData paths](rust/README.md) across all local profiles, even on a clean scan.

From v2.1.0, each [release](rust/automation/README.md) includes two unsigned Windows x64 downloads. Check `SHA256SUMS.txt` before running either.

- **`puakiller-l.exe`** works offline with bundled rules. [Source](puakiller-l.rs)
- **`puakiller-o.exe`** v2.1.1+ checks signed rules each time you run it. If the check fails, it only reports detections. [Source](puakiller-o.rs)
