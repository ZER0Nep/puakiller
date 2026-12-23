# Windows scanner

No pop-up. You've clicked enough of those.

Library cleanup **permanently deletes** EXEs that match approved hashes. Name matches get logged. SYSTEM also applies the WPS policy below.

- `-l` uses approvals embedded from the verified release snapshot.
- `-o` v2.1.1+ checks the signed library each run. Look for `Ed25519 verified` and the sequence number. If the feed is missing, invalid, expired or older than the last accepted version, bundled rules run in **detection only** mode.

Starting with v2.1.4, [Authenticode rules](../library/entries/pdf-prime.json) check the exact EXE filename and the trusted signer's common name. Windows uses cached revocation data. A trust failure is logged as `SKIPPED`. A match logs `REVIEW ONLY` with the publisher and SHA-256. A signature alone never authorizes deletion.

### Reviewed cleanup

v2.1.14 reads [v7 registry rules](../library/README.md#registry-checks-in-v2114) and [reviewed cleanup rules](../library/README.md#reviewed-cleanup-in-v2113). A normal launch opens no window. Only SYSTEM scans every local profile. An elevated administrator is a different Windows identity. The per-user WPS vendor uninstall runs only for a non-elevated owner.

After verified removals, SYSTEM checks supported Start Menu links and empty product folders before enforcing ACLs. It reports remaining installed-app entries, WPS Explorer open commands in loaded hives and WPS printer registrations. Settings, shared components, documents and WPS Cloud Files are preserved. Missing registrations alone do not prove a full uninstall.

### Rule conditions in v2.1.8

Both editions validate [JSON rules](../library/README.md#json-rules-in-the-v218). An optional `removeIf` narrows a reviewed hash match by scan location and exact file size. The complete rule must match its approval. A failed condition leaves the file intact.

[Aliases and regex](../library/README.md#match-app-names) match only the Installed Apps display names already read by the scanner. Exact matches take priority. `exclude` filters only the regex in its own rule before overlapping matches are counted. Up to 128 bounded expressions are indexed by their first three characters. Patterns are compiled before scanning. Matches log `REVIEW ONLY` with the match type. They carry no file path or removal permission.

When `detect` rules exist, SYSTEM reads the threat name from up to 1,024 recent Defender events (ID 1116) over seven days. `ALERT HISTORY` shows coverage. A match counts as a review item. A past alert cannot establish what is installed today or trigger file removal.

The online edition uses the signed v4 feed in v2.1.8. From v2.1.9, the online edition uses v5 for a fixed [Kingsoft Antivirus inventory entry](../library/README.md#kingsoft-and-wps-office). It checks only the Installed Apps name. The entry cannot authorize any action. Older editions keep their existing feeds.

### Workstation policy

SYSTEM attempts to uninstall machine-wide WPS Office or Kingsoft Office. It checks the product and publisher, then requires a matching Windows Installer registration or a signed, administrator-controlled WPS uninstaller under Program Files with a registered quiet command. Open editors, unsupported packages and unconfirmed removals are logged.

From v2.1.7, SYSTEM also checks `AppData\Local\Kingsoft\WPS Office\<version>\office6` for `wps.exe`, `et.exe`, `wpp.exe` and `wpspdf.exe` in every validated local profile, including signed-out users. Each file needs a trusted WPS signer, embedded product name `WPS Office`, matching original filename and an unchanged SHA-256 at deletion. Additional WPS layouts include Local/Programs and Apps. Registered locations under those roots may include a vendor directory. Other custom paths are logged for review. Open editors prevent removal. No program from the profile runs as SYSTEM.

`WPS PARTIAL CLEANUP` means editor files were permanently deleted. Registration, updaters and settings can remain. An update could restore the editors. Store packages, user documents and other Kingsoft apps are outside this action.

After cleanup, SYSTEM applies every approved [harden](../library/README.md) path to every validated local profile, including when nothing was removed. The built-in WPS policy covers `AppData\Local\Kingsoft\WPS Office`. If needed, the shared Kingsoft parent is created with ordinary inherited permissions. Other Kingsoft products stay outside the policy. Online fallback skips every removal and ACL action.

A missing target gets an empty directory with a protected Windows ACL. Users can read it. Administrators and SYSTEM retain full control. Existing folder permissions stay untouched, even after partial WPS cleanup. This can prevent a normal reinstall at that path. Someone with sufficient rights on the parent can still replace the directory. Removing a rule leaves existing directories in place.

Look for `UNINSTALLED`, `UNINSTALL FAILED` and `ACL DONE` in the log. Contributed paths need exact review. The release builder synchronizes the offline approval set with the signed feed. The WPS policy is built into both editions.

| Run as | Profiles scanned | Logs |
| --- | --- | --- |
| User or admin | Yours | `%LOCALAPPDATA%\PUA-Killer\Logs` |
| LocalSystem | All registered local profiles, even signed out | `%ProgramData%\PUA-Killer\Logs` |

Debug output is on by default. Launch without arguments for normal cleanup. Both EXEs use an existing console or redirected output and write a local log. Logs may contain usernames in paths.

`DEBUG` counts rules, profiles, EXE candidates, bytes hashed and distinct products found or affected. `DONE` counts files removed, review items, skips, failures and elapsed milliseconds.

SYSTEM scans for EXEs in each registered profile’s local Desktop, Documents, Downloads, Music, Pictures and Videos folders, including subfolders. Other runs check top-level Downloads. Both check listed AppData locations. Only Authenticode rules also check their listed paths in Program Files and Program Files (x86).

SYSTEM uses the loaded HKU hive when available. Otherwise it reads only the installed-app names and publishers in the native and WOW6432Node Uninstall branches of the local profile’s NTUSER.DAT. It never mounts the hive or runs commands from it. Missing, inaccessible, inconsistent and over-limit hives are logged. Profile file scanning continues. Offline checks are bounded to 32 MiB of cell data and 120,000 cell reads per pass.

A `SKIPPED` line gives the path and reason. If Windows cannot list a directory, the directory is the last known path. Temporary locks get two retries. Links, junctions and offline placeholders stay untouched. Default English and French media links in Documents do not count as skips when their hidden and system attributes and exact targets match the profile’s media folders.

Exit codes are `0` complete, `1` partial and `2` setup or logging failure.

<details>
<summary>Build both EXEs on Linux with Docker</summary>

From the repo root, set `PUA_RELEASE` below to the version without the `v`.

```sh
docker build -t pua-builder:1.100.1 rust/build
mkdir -p rust/.cargo-cache rust/target
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" -e CARGO_HOME=/work/rust/.cargo-cache -w /work/rust pua-builder:1.100.1 cargo fetch --locked
docker run --rm --network none --user "$(id -u):$(id -g)" --cap-drop=ALL --security-opt no-new-privileges -v "$PWD:/work" -e CARGO_HOME=/work/rust/.cargo-cache -w /work/rust -e PUA_RELEASE=2.1.8 pua-builder:1.100.1 python3 build/release.py
(cd rust/target/bundle && sha256sum -c SHA256SUMS.txt)
```

</details>

## Current-user WPS uninstall

From v2.1.11, both EXEs automatically attempt to uninstall classic WPS Office during normal cleanup when launched as the non-elevated profile owner. Close WPS first. The online build needs a verified feed. A failed uninstall is logged and the rest of the scan continues.

The registered quiet command must match the signed WPS uninstaller in that user’s Local AppData version folder with the exact `/S` switch. Success requires a zero exit code and disappearance of both the version directory and registration. Settings can remain. For unsupported packages, use [Windows Installed apps](https://www.wps.com/blog/how-to-uninstall-wps-office/).

SYSTEM never launches an AppData uninstaller or changes identities. It retains partial editor cleanup and also removes [approved installer builds](../library/README.md#kingsoft-and-wps-office) under Downloads. For a managed rollout, deploy the same EXE with no arguments in each owner’s user context before SYSTEM cleanup. Signed-out accounts need their own user-context run when they sign in.
