# Windows scanner

The [offline entry point](../puakiller-l.rs) and [online entry point](../puakiller-o.rs) both use the [shared scanner](src/lib.rs). The default build has no update module. The `online` Cargo feature adds [WinHTTP fetching](src/update.rs) from [the generated GitHub catalog](https://raw.githubusercontent.com/ZER0Nep/puakiller/main/library/catalog.json). The client accepts a bounded JSON document, honors OS TLS checks, skips redirects and falls back to its embedded library on failure. It sends no scan results. The short SHA-256 printed in the log identifies the exact library used.

## Running

Running an EXE starts a single scan immediately. **Confirmed executable files are permanently deleted.** The app requests no elevation. It writes to an existing console or redirected output without opening a new window. A name match or installation record alone is advisory. The scanner leaves documents, directories, services, DNS settings and application registrations alone.

| Account | Scope | Logs |
| --- | --- | --- |
| Standard user or administrator | Current profile and machine registrations | `%LOCALAPPDATA%\PUA-Killer\Logs` |
| LocalSystem | Registered local user profiles, including signed-out users, plus machine registrations | `%ProgramData%\PUA-Killer\Logs` |

Only already loaded registry hives are checked. The scanner skips redirected locations, junctions and links. Each location has a scan budget. A run uses up to four workers and two concurrent file removals. Check the log for REVIEW ONLY, PENDING, REMOVED, FAILED and SKIPPED. Logs contain local paths. Exit code 0 means the scan completed, 1 means partial results, and 2 means setup or logging failed.

## Review and release

- The [shared validator](src/library.rs) checks the source entries at build time and network entries at runtime. The [build script](build.rs) sorts records by ID. Both executables embed that exact JSON.
- [approved.json](approved.json) is a separate, reviewed list. The [scanner](src/scan.rs) requires the product ID, label and full SHA-256 to agree across the approval, the embedded release and the active catalog. Product folders and filename constraints apply as well. A new community hash cannot authorize its own removal through a rebuild. The Windows cleanup routine verifies the file again on its exclusive handle.
- Review engine and approval changes separately. The unattended builder checks the Rust directory and both root entry points against locally approved Git IDs. Changes require review before updating the relevant pins.

## Reproduce both builds

Run the following from the repository root on Linux with Docker. Set `PUA_RELEASE` to the version shown on the release, without a leading v.

```sh
docker build -t pua-builder:1.100.1 rust/build
mkdir -p rust/.cargo-cache rust/target
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" -e CARGO_HOME=/work/rust/.cargo-cache -w /work/rust pua-builder:1.100.1 cargo fetch --locked
docker run --rm --network none --user "$(id -u):$(id -g)" --cap-drop=ALL --security-opt no-new-privileges -v "$PWD:/work" -e CARGO_HOME=/work/rust/.cargo-cache -w /work/rust -e PUA_RELEASE=2.1.0 pua-builder:1.100.1 python3 build/release.py
(cd rust/target/bundle && sha256sum -c SHA256SUMS.txt)
```

The [packager](build/release.py) runs both test configurations and verifies the Windows resource metadata, library bytes and WinHTTP imports. The outputs in `rust/target/bundle` are unsigned. SHA-256 verifies that a download matches the published digest. It does not establish a trusted Windows publisher.

For library work, run `cargo test --locked` from this directory. The command `cargo run --locked --quiet --bin catalog` writes the generated JSON to standard output. The release service updates the public file after validation.
