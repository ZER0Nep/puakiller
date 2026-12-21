# PUA Killer

A brainless executable for removing PUAs, made for the brainless masses who install them.

[Download for Windows](https://pua.nep.red/) · [Add a PUA](library/README.md) · [Releases](https://github.com/ZER0Nep/puakiller/releases)

| Windows x64 | How it gets its rules | Source |
| --- | --- | --- |
| **puakiller-l.exe** | Uses the library included in the download. Works offline. | [puakiller-l.rs](puakiller-l.rs) |
| **puakiller-o.exe** | Fetches the latest library from GitHub. Falls back to the included copy if needed. | [puakiller-o.rs](puakiller-o.rs) |

The first pair will ship with the next library update. Both builds will be unsigned. Check the SHA-256 against the release’s `SHA256SUMS.txt`.

**Cleanup starts immediately.** Confirmed executable files are permanently deleted. A name match alone is logged for review.

## Add a PUA

Edit [one JSON file per product](library/entries/) and open a pull request. The [contribution guide](library/README.md) has a copyable example. Merged library changes trigger [automatic builds](.github/automation/README.md). Deletion requires a separate [hash approval](rust/approved.json).

[Shared Rust logic, logs and build instructions](rust/README.md) · [Legacy PowerShell files](.github/legacy/)

<details>
<summary>Legacy script fetches</summary>

<!-- stats:start -->
[![Total fetches](https://img.shields.io/badge/total%20fetches-254-2ea44f)](https://script.nep.red/stat)
<!-- stats:end -->

</details>
