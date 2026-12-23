# Windows scanner

No pop-up. You've clicked enough of those.

Only confirmed EXEs with approved hashes are **permanently deleted**. Name matches get logged.

- `-l` uses [bundled approvals](approved.json) offline.
- `-o` v2.1.1+ checks the signed library each run. Look for `Ed25519 verified` and the sequence number. If the feed is missing, invalid, expired or older than the last accepted version, bundled rules run in **detection only** mode.

Starting with v2.1.4, [Authenticode rules](../library/entries/pdf-prime.json) check the exact EXE filename and the trusted signer's common name. Windows uses cached revocation data. A trust failure is logged as `SKIPPED`. A match logs `REVIEW ONLY` with the publisher and SHA-256. A signature alone never authorizes deletion.

From v2.1.5, SYSTEM can apply a reviewed [harden](../library/README.md) list after removing a confirmed EXE in that profile. Each missing target gets an empty directory with a protected Windows ACL. Users can read it. Administrators and SYSTEM retain full control. Existing paths and parent permissions stay untouched. An account with sufficient rights on the parent can still replace the directory. Removing the rule stops future protection and leaves existing directories in place.

Check `ACL CREATED`, `ACL UNCHANGED` or `ACL FAILED` in the same log. The online version needs approval of the exact rule. Offline protection requires the same rule in [approved.json](approved.json).

| Run as | Profiles scanned | Logs |
| --- | --- | --- |
| User or admin | Yours | `%LOCALAPPDATA%\PUA-Killer\Logs` |
| LocalSystem | All registered local profiles, even signed out | `%ProgramData%\PUA-Killer\Logs` |

Debug output is on by default. Launch without arguments. Both EXEs use an existing console or redirected output and write a local log. Logs may contain usernames in paths.

`DEBUG` counts rules, profiles, EXE candidates, bytes hashed and distinct products found or affected. `DONE` counts files removed, review items, skips, failures and elapsed milliseconds.

SYSTEM scans for EXEs in each registered profile’s local Desktop, Documents, Downloads, Music, Pictures and Videos folders, including subfolders. Other runs check top-level Downloads. Both check listed AppData locations. Only Authenticode rules also check their listed paths in Program Files and Program Files (x86). Only loaded registry hives are checked.

A `SKIPPED` line gives the path and reason. If Windows cannot list a directory, the directory is the last known path. Temporary locks get two retries. Links, junctions and offline placeholders stay untouched. Default English and French media links in Documents do not count as skips when their hidden and system attributes and exact targets match the profile’s media folders.

Exit codes are `0` complete, `1` partial and `2` setup or logging failure.

<details>
<summary>Build both EXEs on Linux with Docker</summary>

From the repo root, set `PUA_RELEASE` below to the version without the `v`.

```sh
docker build -t pua-builder:1.100.1 rust/build
mkdir -p rust/.cargo-cache rust/target
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" -e CARGO_HOME=/work/rust/.cargo-cache -w /work/rust pua-builder:1.100.1 cargo fetch --locked
docker run --rm --network none --user "$(id -u):$(id -g)" --cap-drop=ALL --security-opt no-new-privileges -v "$PWD:/work" -e CARGO_HOME=/work/rust/.cargo-cache -w /work/rust -e PUA_RELEASE=2.1.5 pua-builder:1.100.1 python3 build/release.py
(cd rust/target/bundle && sha256sum -c SHA256SUMS.txt)
```

</details>
