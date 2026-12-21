# Automatic releases

Mashing Refresh still won't make Rust compile faster.

A [signed push](relay.mjs) to `main` wakes the [listener](listener.py) over an outbound WebSocket. The [builder](watch.py) checks GitHub itself at startup, on push and hourly. Only a change to [library/entries](../../library/entries/) triggers a release.

1. Test both Windows builds, then refresh the [catalog](../../library/catalog.json).
2. Upload `puakiller-l.exe`, `puakiller-o.exe` and `SHA256SUMS.txt` to a draft.
3. Verify all three digests and publish to [Releases](https://github.com/ZER0Nep/puakiller/releases). [pua.nep.red](https://pua.nep.red/) picks up the pair.

<details>
<summary>Operator checks</summary>

Use `journalctl -u puakiller-events -u puakiller-builder`. Run `watch.py test` to build without publishing. Review `rust/` and both entry points before updating the installed Git pins. The installed automation runs independently of repository edits.

Run `node --test test_relay.mjs` with Node 24 and `python3 -B -m unittest test_listener test_watch` with Python 3.12 and websockets 10.4. The listener has no repository or Docker access. It can only request a check through the `puakiller-queue` group.

</details>
