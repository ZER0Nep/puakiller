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

For **reinstall protection**, propose a field like `"harden": ["Local/OneLaunch", "Roaming/OneLaunch"]` on a hashed product. Use up to three paths under `Local/`, `Local/Programs/` or `Roaming/`. Each leaf must appear in `folders` and match the product ID ignoring spaces, hyphens, underscores and case. A change requires fresh approval. From v2.1.6, SYSTEM applies all approved paths across every validated profile, even without a removal. [How protection works](../rust/README.md)

[JSON schema](schema.json) · [Full example](entries/wave-browser.json)
