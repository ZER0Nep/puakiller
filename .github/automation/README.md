# Automatic releases

Mashing Refresh won't make Rust compile faster.

Devlab [checks main](watch.py) every minute. A change to [library/entries](../../library/entries/) triggers a build.

1. Test both Windows builds and update the [catalog](../../library/catalog.json).
2. Upload `puakiller-l.exe`, `puakiller-o.exe` and `SHA256SUMS.txt` to a draft.
3. Verify all three SHA-256 digests, then publish to [Releases](https://github.com/ZER0Nep/puakiller/releases). [pua.nep.red](https://pua.nep.red/) picks up both EXEs.

Check `journalctl -u puakiller-builder.service` for failures. Use `watch.py test` for a dry run. Review changes to `rust/` or either entry point before updating the installed Git pins.
