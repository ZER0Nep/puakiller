# Add a PUA

Installed a PC cleaner that needs a PC cleaner? Give us its name.

1. Find it in [entries](entries/) or create `product-name.json`. Match the `id` to the filename without `.json`.
2. Copy the example. Replace the details with exact names from **Settings → Apps → Installed apps** and a public HTTPS source.
3. Open a pull request. Keep your EXEs and private logs to yourself.

```json
{
  "id": "wave-browser",
  "label": "Wave Browser",
  "names": ["Wave Browser", "WaveBrowser"],
  "source": "https://www.malwarebytes.com/blog/detections/pup-optional-wave"
}
```

Names only flag apps. For online removal, include the exact EXE SHA-256 and a [complete rule](schema.json). `ZER0Nep` must **Approve** the final commit of your PR before merging. Changed something? Get it reviewed again.

For **detection only** by signature, copy [PDFPrime](entries/pdf-prime.json) with a new ID and label. Set `authenticode.filename` to the exact EXE name and `authenticode.publisher` to the signing certificate's common name (CN). Set your own product folders or omit them. Leave out `names`, `markers`, `hashes` and `hashFilename`. Windows checks trust using its local cache. Update older EXEs once to support these rules.

## Reinstall protection (ACLs)

1. Open a product with verified EXE hashes in [entries](entries/). Use [OneBrowser](entries/one-browser.json) as a template. Add `harden` alongside `folders` and `hashes` in the same JSON object.

   ```json
   "harden": ["Local/OneBrowser", "Local/Programs/OneBrowser"]
   ```

2. List up to three real install paths relative to AppData. Use `Local/AppName`, `Local/Programs/AppName` or `Roaming/AppName`. The last folder must appear in `folders` and match the product ID ignoring case, spaces, hyphens and underscores. No wildcards, shared folders or drive letters.
3. Get `ZER0Nep` to approve the exact final commit before merge. The online build needs the signed approval. Offline builds also need the exact rule in [approved.json](../rust/approved.json) and a rebuild.

SYSTEM creates **missing folders only** across registered local profiles. Check `ACL CREATED`, `ACL UNCHANGED` or `ACL FAILED` in the log. Existing permissions stay intact. Removing a rule leaves earlier folders in place.

[WPS Office](entries/wps-office.json) is a built-in exception. Its only allowed target is `Local/Kingsoft/WPS Office`. Never block the shared Kingsoft folder. [How protection works](../rust/README.md)

[JSON schema](schema.json) · [Full example](entries/one-browser.json)
