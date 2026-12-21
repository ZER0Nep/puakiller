# Add a PUA to the library

If you know the exact name Windows shows in **Settings → Apps → Installed apps** and have a public source, you have enough to propose a detection. You can do it entirely on GitHub.

## Send a change

1. Search [entries](entries/) for the product and its aliases. If you find it, open the file and click the pencil to edit it.
2. For a new product, open [entries](entries/) and choose **Add file → Create new file**. Use a short lowercase filename such as `wave-browser.json`. Its `id` must match the filename without `.json`.
3. Use the example below as a starting point. Replace the product details and cite a public HTTPS page that supports the detection. Leave out fields you cannot verify.
4. Choose **Commit changes** or **Propose changes**, then open a pull request. GitHub may offer to create a fork. Explain what you observed and how a reviewer can distinguish similar legitimate products.

GitHub runs the checks for you. Only edit the relevant entries. Leave generated files, Rust code and legacy PowerShell scripts alone. Never upload an executable, a private log or someone’s personal information.

## Example

This smaller version of the existing [Wave Browser entry](entries/wave-browser.json) matches two exact display names. A name match is reported for review.

```json
{
  "id": "wave-browser",
  "label": "Wave Browser",
  "names": ["Wave Browser", "WaveBrowser"],
  "source": "https://www.malwarebytes.com/blog/detections/pup-optional-wave"
}
```

## Choosing evidence

Every entry needs `id`, `label` and `source`. Include at least one of the following.

| Evidence | What to include |
| --- | --- |
| `names` | Exact Installed apps names. Avoid generic terms such as `Browser` or `Installer`. |
| `folders` and `markers` | Product folders relative to the scanned application roots, plus executable paths relative to those folders. For example, `Application/OneBrowser.exe` is a marker in [OneBrowser](entries/one-browser.json). |
| `hashes` | Lowercase SHA-256 hashes of complete EXE files, with a source that supports those samples. Use `hashFilename` only to limit matches to a specific basename, as in [PDFView](entries/pdf-view.json). |

Use literal text only. Skip scripts, commands, regular expressions, wildcards, absolute paths and `..`. Separate path components with `/`. Keep values unique within each list, ignoring case. See the [JSON schema](schema.json) for limits. To run the same Rust checks locally, use `cd rust` from the repository root and run `cargo test --locked`.

## After review

The first release with both executables is planned for the next merged change to `library/entries/`. **`puakiller-l.exe`** carries the library from its release and runs offline. **`puakiller-o.exe`** fetches the published library directly from this GitHub repository. See [PUA Killer](https://pua.nep.red/) for the project download.

A library entry can add a detection. **Permanent deletion requires separate maintainer approval** in [`rust/approved.json`](../rust/approved.json) and a release containing that approval.
