# Automatic releases

Mashing Refresh still won't make Rust compile faster.

A [signed push](relay.mjs) to `main` wakes the [listener](listener.py) over an outbound WebSocket. The [builder](watch.py) checks GitHub itself at startup, on push and hourly. Changes to [library/entries](../../library/entries/) trigger automatic releases. For a reviewed engine update with unchanged entries, set `engine_release` in the installed config to the next version without a leading `v`. The usual source pins apply. Successful publication advances the patch number and consumes the request.

1. Test both Windows builds. Sign the validated [catalog](../../library/catalog.json) and approved subset together.
2. Upload `puakiller-l.exe`, `puakiller-o.exe` and `SHA256SUMS.txt` to a draft.
3. Verify all three digests and publish to [Releases](https://github.com/TOTH-INC/puakiller/releases). [pua.nep.red](https://pua.nep.red/) picks up the pair.

**Approvals** require a contributor PR. As `ZER0Nep`, review the hash and scope, approve the final commit, then merge or squash into `main`. Only the exact reviewed file qualifies. Direct edits and unproven changes are detection only. [GitHub blocks self-approval](https://docs.github.com/en/pull-requests/how-tos/review-pull-requests/reviewing-proposed-changes-in-a-pull-request).

From v2.1.14 the publisher signs [v7](../../library/signed-v7.json). Earlier feeds omit entries with registry filters, except for the exact original built-in WPS identity. Feeds before v6 also omit generic cleanup entries. An edited registry condition on a hash rule requires renewed review. The publisher checks offline approvals against the same signed v7 snapshot before uploading.

Before publishing, the builder verifies the local signing ledger, exact source tree, catalog and validity window. It projects the approved entries into the temporary build’s `rust/approved.json`. If those bytes change, it rebuilds and retests the pair and verifies the offline EXE contains the exact subset. The repository copy remains a baseline for local builds. An empty approval set stops publication.

The builder signs all feeds at the same sequence and publishes them in one commit. v2.1.8 uses `library/signed-v4.json`. Update the publisher and verify that feed before distributing the new online EXE. Older feeds omit alert rules and the entire entry and approval for any rule using `removeIf`. This prevents older clients from ignoring a required condition.

The v2.1.9 preview adds `library/signed-v5.json`. The publisher restricts the Kingsoft Antivirus entry to the exact inventory fields and rejects any approval for it. Earlier feeds omit the entry so earlier readers can still validate their catalogs.

Clients on v2.1.5–v2.1.7 use `library/signed-v3.json` with reviewed hardening paths and WPS Office inventory. v2.1.4 uses `library/signed-v2.json` without those additions. Older versions keep `library/signed.json`, which also omits Authenticode rules.

When updating dependencies, refresh the isolated builder's Cargo cache with `cargo fetch --locked` for the pinned Linux and Windows GNU targets. Verify the build offline. The v4 feed carries display aliases, regex and per-rule exclusions. Older feeds keep only the explicit `names` from these rules and omit the rule when no names remain.

The v2.1.7 migration binds 15 approved paths to the 14 previously approved products. The signer checks the exact old and new entry trees, catalog digest and previous signed rules. Later edits need normal PR approval. The WPS path appears in its [source entry](../../library/entries/wps-office.json). The build checks that fixed path and omits it from the v3 and v4 feeds for compatibility with earlier readers.

<details>
<summary>Operator checks</summary>

Use `journalctl -u puakiller-events -u puakiller-builder`. Run `watch.py test` to build without publishing. Review `rust/` and both entry points before updating the installed Git pins. The installed automation runs independently of repository edits.

Back up the private signing key securely along with `state.json` and `signed-state.json`. Keep the key outside Git and Docker. Pin the public key in `catalog_key` and [the scanner](../catalog-key.hex). The builder renews unchanged snapshots after 14 days without a release. They expire after 30 days.

Run `node --test test_relay.mjs` with Node 24 and `python3 -B -m unittest test_listener test_watch test_signing test_reviews` with Python 3.12, cryptography 41+ and websockets 10.4. The listener has no repository or Docker access. It can only request a check through the `puakiller-queue` group.

</details>
