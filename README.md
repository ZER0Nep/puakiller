# PUA Killer

A brainless executable for removing PUAs, made for the brainless masses who install them.

[Download for Windows](https://pua.nep.red/) · [Releases](https://github.com/ZER0Nep/puakiller/releases) · [Add a PUA](library/README.md) · [Logs & builds](rust/README.md)

You clicked **Next** six times without reading. Read this bit, genius.

**Cleanup starts on launch and permanently deletes confirmed PUA executables.** Name matches alone get logged.

From v2.1.0, each [release](.github/automation/README.md) includes two unsigned Windows x64 downloads. Check `SHA256SUMS.txt` before running either.

- **`puakiller-l.exe`** works offline with bundled rules. [Source](puakiller-l.rs)
- **`puakiller-o.exe`** fetches rules from GitHub and falls back to the bundled copy. [Source](puakiller-o.rs)

<details>
<summary>Legacy script fetches</summary>

<!-- stats:start -->
[![Total fetches](https://img.shields.io/badge/total%20fetches-254-2ea44f)](https://script.nep.red/stat)
<!-- stats:end -->

</details>
