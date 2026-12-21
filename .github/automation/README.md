# Automated releases

The installed [watcher](watch.py) checks the public main branch approximately once a minute. It compares the Git tree for `library/entries` to the last successful release or initial migration baseline. A README edit, generated catalog update or unmerged PR does not trigger a release.

1. Fetch main as Git objects in a bare mirror. Read only the pinned Rust tree, the two pinned Rust entry points and bounded regular JSON entry files. Source links in entries are never fetched.
2. Run the existing pinned Docker builder with a clean copy of its cached dependencies, no network, no GitHub credentials and no Docker socket. Test the offline and online editions. Verify both Windows binaries and their checksums.
3. Publish the exact embedded JSON to `library/catalog.json` through a fast-forward commit. Recheck main to avoid racing a merge.
4. Stage `puakiller-l.exe`, `puakiller-o.exe` and `SHA256SUMS.txt` in a GitHub draft. Check all three server-side asset digests. Only then make it the latest stable release. The website selects a complete stable pair.
5. Record the released tree ID and advance the patch number. A failed operation leaves the change pending for a retry.

The migration baseline is deliberately silent. The first changed library uses v2.1.0. Several edits within one check may be combined. If a change arrives during compilation, the next check builds the newer state.

## Operator checks

Use `systemctl status puakiller-builder.timer` and `journalctl -u puakiller-builder.service` on the build host. The service runs the installed copy. Direct edits to automation in a pull request cannot replace it. The read-only configuration contains a Docker image ID, approved Rust tree ID, both entry point blob IDs and the migration tree ID. The service account needs the existing GitHub CLI login with repository write permission. Keep credentials outside the repository and the Docker build.

The `test` mode runs the pinned build without GitHub writes. The `initialize` mode only accepts the configured baseline and an absent state file. The timer invokes `watch`. Retain the state file across host migrations. To change the engine, review the Rust source and deletion approvals, test the new tree and refresh the corresponding installed pins. To pause publication, stop the timer. Existing releases and embedded copies remain usable.
