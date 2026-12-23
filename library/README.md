# Add a PUA

Installed a PC cleaner that needs a PC cleaner? Give us its name.

For supported rules, edit **one JSON file**. Leave `rust/`, the generated catalog and signed feeds alone.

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

Names only flag apps. For a file removal rule, copy [OneBrowser](entries/one-browser.json), replace every product-specific field and include the exact EXE SHA-256, source and scope. Drop any optional fields you cannot verify. [Schema](schema.json)

### How a rule goes live

1. A contributor opens a PR. For removal or ACLs, `ZER0Nep` must **Approve** the final commit before merge. Edit it again and it needs another review.
2. On merge, the publisher validates the entries and signs the reviewed rules. Unapproved additions remain detection only.
3. `puakiller-o.exe` checks the signed library on its next run. From v2.1.12 the publisher embeds the same approved rules in `puakiller-l.exe` at release time. Download the new offline EXE to pick up changes.

Both builds run without arguments. JSON can use the checks below. It cannot run commands, supply uninstallers or override built-in safeguards.

For **detection only** by signature, copy [PDFPrime](entries/pdf-prime.json) with a new ID and label. Set `authenticode.filename` to the exact EXE name and `authenticode.publisher` to the signing certificate's common name (CN). Set your own product folders or omit them. Leave out `names`, `markers`, `hashes` and `hashFilename`. Windows checks trust using its local cache. Update older EXEs once to support these rules.

## Supported JSON rules

Put one JSON file per rule in [entries](entries/). The engine accepts data only. It rejects scripts and unknown fields.

### Registry checks in v2.1.14

Add a `registry` object to a product in [entries](entries/). See [WPS Office](entries/wps-office.json) for a live example. This fictional entry works on its own.

```json
{
  "id": "example-viewer",
  "label": "Example Viewer",
  "registry": {
    "uninstallNames": ["Example Viewer"],
    "publishers": ["Example Corp"],
    "scope": "allUsers",
    "verifyUninstall": true
  },
  "source": "https://example.org/viewer"
}
```

- Copy exact `DisplayName` and `Publisher` values from the Windows Uninstall registration. Names replace the top-level `names` for registry detection. Existing aliases and regex still work. Matching ignores ASCII case. Omit `publishers` to accept any publisher. A registered publisher is plain text and cannot prove a file's identity.
- Choose `machine` for HKLM, `user` for individual profiles or `allUsers` for both. Only SYSTEM checks other profiles, including signed-out users. Scope applies to registrations. File scans and ACLs have their own rules.
- Set `verifyUninstall` to `true` to log remaining matches. Registry matches alone cannot delete files, edit keys or launch commands. Use the reviewed cleanup options below for supported removals.

Update the online EXE to v2.1.14 or later once. Earlier feeds omit products that need the new filters. The offline EXE needs a fresh download for each library update.

### Reviewed cleanup in v2.1.13

Use one file in [entries](entries/). This **fictional** example shows every option. Replace the sample identities with verified evidence and omit `machineMsi` for non-MSI products. Put the setup and installed EXE hashes in `hashes`, once each.

```json
{
  "id": "example-viewer",
  "label": "Example Viewer",
  "names": [
    "Example Viewer"
  ],
  "folders": [
    "Example Viewer"
  ],
  "markers": [
    "Viewer.exe"
  ],
  "hashes": [
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  ],
  "cleanup": {
    "scanTemp": true,
    "scanDownloads": true,
    "removeVerifiedInstallers": true,
    "removeEmptyDirectories": true,
    "removeOrphanedShortcuts": true,
    "verifyUninstall": true,
    "retryCount": 4,
    "installers": [
      {
        "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "bytes": 2097152,
        "publisher": "Example Corp"
      }
    ],
    "machineMsi": {
      "productCode": "{11111111-2222-3333-4444-555555555555}",
      "publisher": "Example Corp",
      "filename": "Viewer.exe",
      "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    }
  },
  "source": "https://example.org/viewer"
}
```

- **Installers** — Each entry in `cleanup.installers` needs the exact SHA-256, byte count and Authenticode signer common name. SYSTEM checks only the selected profile Downloads and Local Temp trees. Temp is limited to four subdirectories and 50,000 entries per profile. To turn this off, set both scan flags and `removeVerifiedInstallers` to false and omit `installers`.
- **Application files** — List exact product folders relative to Local, Local/Programs or Roaming. SYSTEM also checks LocalLow and Apps for reviewed cleanup rules. The scanner checks each folder and its explicit EXE markers. A setup hash cannot authorize AppData deletion.
- **Leftovers** — After verified file removal, SYSTEM can remove an empty product directory matching the product ID and orphaned Start Menu links targeting that exact file. No recursive folder deletion. `retryCount` is the maximum total attempts on a sharing or lock error, from 1 to 4.
- **Uninstall** — `verifyUninstall` checks for remaining registrations. Optional `machineMsi` requires one exact name, one matching Program Files folder, a machine MSI product code and a signed EXE marker. The registry publisher and signer must match. Never include a command. Omit `removeIf` for MSI rules.
- **Review** — The owner must approve the exact final file. New or changed rules awaiting approval cannot trigger cleanup. The online EXE needs v2.1.13 once for v6 rules. Older feeds omit the entire rule. The offline EXE needs the latest release.

### Match app names

Start with exact names. Add `aliases` for alternative spellings and one optional `regex` for version numbers or separators. Copy this fictional example to `entries/example-cleaner.json` and replace the details, including the source.

```json
{
  "id": "example-cleaner",
  "label": "Example Cleaner",
  "names": ["Example Cleaner"],
  "aliases": ["ExampleBoost"],
  "regex": "Example[ _-]?Cleaner(?: v[0-9]+(?:[.][0-9]+)*)?",
  "exclude": ["Example Cleaner v2.0"],
  "source": "https://example.org/cleaner"
}
```

| Windows Installed Apps name | Result |
| --- | --- |
| `ExampleBoost` | Exact alias |
| `Example-Cleaner v12.34` | Regex |
| `Example Cleaner v2.0` | Excluded from this rule |
| `Example Cleaner Pro` | No match |

- Each field is optional. Supply at least one of `names`, `aliases` or `regex`. The label is for logs.
- Use up to 32 aliases. Matching ignores ASCII case and surrounding spaces. A name or alias takes priority over regex. Overlapping regex matches are ignored.
- The regex covers the whole display name. Start with three literal letters or digits shared with the label, a name or an alias. Only names starting with those three characters qualify. Put alternatives after that prefix, as in `Example(Plus|Pro)`. Use at most 192 printable ASCII characters. Lookaround and backreferences are unsupported.
- Use `exclude` to skip up to 32 exact names that match this rule’s regex. Case and surrounding spaces are ignored. A name cannot also be in this rule’s `names` or `aliases`. Other rules still run.
- Rules using these fields can only log a review. Leave out paths, executable hashes, ACLs and commands. Existing product protections still apply.

From the repository root, run `cargo check --locked --manifest-path rust/Cargo.toml --bin catalog` to validate all entries without scanning the computer.

### Other conditions

**Limit an approved file match.** Add this field to a hash rule, using the file's exact byte count. The example uses a fictional size.

```json
"removeIf": { "scope": "installer", "bytes": 123456 }
```

`installer` covers the regular installer scan. `appData` covers the product's listed folders. A mismatch goes to review. The changed rule needs fresh approval. This field cannot grant removal or change ACL policy.

**Match a past Defender alert.** This fictional example belongs in `sample-alert.json`.

```json
{
  "id": "sample-alert",
  "label": "Sample alert",
  "detect": { "defenderAnyOf": ["PUA:Win32/Example"], "minEvents": 1 },
  "source": "https://example.org/alert"
}
```

SYSTEM counts exact alert names over seven days. Use 1–8 names and a threshold of 1–128 events. Alert rules accept only the four fields above. They never authorize cleanup.

## Kingsoft and WPS Office

The [Kingsoft Antivirus entry](entries/kingsoft-antivirus.json) checks one exact Installed Apps name, ignoring ASCII case and surrounding spaces. A hit logs `PUA status unconfirmed`. It cannot trigger removal or ACL changes. The proposed English name from [issue #27](https://github.com/TOTH-INC/puakiller/issues/27#issuecomment-7990903525) still needs verification on a real installation. Other names and languages are outside this check.

WPS Office is separate. [Eight historical file reports](wps-evidence.md) document two EXEs and six DLLs. None of those hashes was added for removal.

In v2.1.10, [wps-office.json](entries/wps-office.json) selects installers in `downloadInstallers` by SHA-256, byte count and Authenticode publisher. The two entries cover the WPS web setup 12.1.0.25878 and full setup 12.2.0.23196. From v2.1.13 SYSTEM checks Downloads and Local Temp in every registered profile. File names alone never qualify.

To propose a new build, include its official download URL and evidence for all three fields in the PR. A maintainer must separately approve the exact record in [wps-approved.json](../rust/build/wps-approved.json) and update the schema limit if needed. These records ship in new EXEs and stay outside the v5 feed. JSON cannot supply a command.

## Reinstall protection (ACLs)

1. Open a product with verified EXE hashes in [entries](entries/). Use [OneBrowser](entries/one-browser.json) as a template. Add `harden` alongside `folders` and `hashes` in the same JSON object.

   ```json
   "harden": ["Local/OneBrowser", "Local/Programs/OneBrowser"]
   ```

2. List up to three real install paths relative to AppData. Use `Local/AppName`, `Local/Programs/AppName` or `Roaming/AppName`. The last folder must appear in `folders` and match the product ID ignoring case, spaces, hyphens and underscores. No wildcards, shared folders or drive letters.
3. Get `ZER0Nep` to approve the exact final commit before merge. The publisher handles both editions. You do not need to edit a second approval list.

SYSTEM creates **missing folders only** across registered local profiles. Check `ACL CREATED`, `ACL UNCHANGED` or `ACL FAILED` in the log. Existing permissions stay intact. Removing a rule leaves earlier folders in place.

[WPS Office](entries/wps-office.json) is a built-in exception. Its only allowed target is `Local/Kingsoft/WPS Office`. Never block the shared Kingsoft folder. [How protection works](../rust/README.md)

[JSON schema](schema.json) · [Full example](entries/one-browser.json)

<details>
<summary>How the offline release is built</summary>

For official releases starting with v2.1.12, the publisher verifies its signed snapshot against the tested catalog. It selects the complete entries whose IDs are in `approved`, in catalog order. It writes that subset to `rust/approved.json` in a temporary build directory only, rebuilds and retests when it differs, then checks the exact approval bytes in the offline EXE before publishing. The repository copy remains a historical baseline for local builds. See [signed-v6.json](signed-v6.json) from v2.1.13 and signed-v5.json in the v2.1.12 tag.

</details>
