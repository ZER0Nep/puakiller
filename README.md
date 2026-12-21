# PUA Killer

A portable Windows x64 scanner for potentially unwanted applications. The Rust scanner uses a community-maintained library of product names, executable paths and SHA-256 indicators.

[Download for Windows](https://pua.nep.red/) · [Contribute a detection](library/README.md) · [Inspect the Rust source](rust/src/) · [GitHub Releases](https://github.com/ZER0Nep/puakiller/releases)

## Choose an edition

| Windows executable | How it gets its rules |
| --- | --- |
| **`puakiller-l.exe`** · Offline | Includes the full library from that release. The scanner makes no update request. |
| **`puakiller-o.exe`** · Online | Fetches the [current JSON library](library/catalog.json) from this repository at launch. If the download fails validation or the network is unavailable, it uses the embedded copy. |

Both editions run as a single file. The first pair will appear on the next merged library update. The website keeps the previous download available until both new files and their checksums have been published. New builds are unsigned. Compare the output of `Get-FileHash .\puakiller-l.exe -Algorithm SHA256` or `Get-FileHash .\puakiller-o.exe -Algorithm SHA256` with that release’s `SHA256SUMS.txt`.

**Running an EXE starts cleanup immediately. Confirmed files are permanently deleted.** The scanner requires an exact SHA-256 match and an independent [removal approval](rust/approved.json). A display name, path or community submission alone can only produce a review finding. Removing a matching executable might leave installed app records or other files behind.

A normal run covers the current user. A LocalSystem run covers registered local user profiles. The scanner writes to an existing console or redirected output and saves [per-run logs](rust/README.md#running).

## Add a detection

Each product has a [small JSON file](library/entries/) with its own source. You can propose a new entry or correct an existing one in GitHub’s web editor. Start with the [contribution guide](library/README.md) or inspect the [Wave Browser example](library/entries/wave-browser.json).

GitHub checks the rules on pull requests. After a library update lands on main, the [release service](automation/README.md) validates it again, builds both executables and refreshes the generated catalog. The online edition can then use the new data without reinstalling. The offline edition needs a new download for updated detections.

## Legacy PowerShell users

The original PowerShell files remain at their existing paths for older integrations. They have different removal behavior. The counter below tracks the legacy script service.

<!-- stats:start -->
[![Total fetches](https://img.shields.io/badge/total%20fetches-254-2ea44f)](https://script.nep.red/stat)
<!-- stats:end -->
