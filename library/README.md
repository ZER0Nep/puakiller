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

Names flag apps for review. Deletion requires a [maintainer-approved hash](../rust/approved.json) in a release.

[JSON schema](schema.json) · [Full example](entries/wave-browser.json)
