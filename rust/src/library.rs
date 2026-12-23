//! Single data model shared by the build, validator and online updater.
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

pub const MAX_BYTES: usize = 256 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Authenticode {
    pub filename: String,
    pub publisher: String,
}

fn signature<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Authenticode>, D::Error> {
    use serde::de::Error;
    let raw = <&serde_json::value::RawValue>::deserialize(d)?;
    if !raw.get().starts_with('{') {
        return Err(D::Error::custom("authenticode must be an object"));
    }
    serde_json::from_str(raw.get())
        .map(Some)
        .map_err(D::Error::custom)
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Rule {
    pub id: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub folders: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub markers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hashes: Vec<String>,
    #[serde(
        default,
        deserialize_with = "filename",
        skip_serializing_if = "Option::is_none"
    )]
    pub hash_filename: Option<String>,
    #[serde(
        default,
        deserialize_with = "signature",
        skip_serializing_if = "Option::is_none"
    )]
    pub authenticode: Option<Authenticode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub harden: Vec<String>,
    pub source: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Library {
    pub schema: u8,
    pub entries: Vec<Rule>,
}

fn filename<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

fn literal(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    let stem = lower.split('.').next().unwrap_or("").trim_end();
    let device = matches!(stem, "con" | "aux" | "nul" | "prn")
        || (stem.len() == 4
            && (stem.starts_with("com") || stem.starts_with("lpt"))
            && stem.as_bytes()[3].is_ascii_digit());
    !device
        && s.len() <= 100
        && s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && !s.ends_with(['.', ' '])
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" ._()+,-".contains(&b))
        && ![
            "wps",
            "kingsoft",
            "antivirus",
            "anti-virus",
            "anti virus",
            "defender",
            "security",
            "manualzpdf",
            "pdfprime",
        ]
        .iter()
        .any(|needle| lower.contains(needle))
}
fn path(s: &str) -> bool {
    s.split('/').count() <= 4 && s.split('/').all(literal)
}
fn exe(s: &str) -> bool {
    path(s) && s.to_ascii_lowercase().ends_with(".exe")
}
fn unique(values: &[String], limit: usize, valid: impl Fn(&str) -> bool) -> bool {
    let mut seen = HashSet::new();
    values.len() <= limit
        && values
            .iter()
            .all(|v| valid(v) && seen.insert(v.to_ascii_lowercase()))
}
fn evidence(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("https://") else {
        return false;
    };
    let host = rest.split('/').next().unwrap_or("");
    (10..=512).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_graphic() && !b"\\<>\"".contains(&b))
        && host.contains('.')
        && host
            .split('.')
            .all(|c| !c.is_empty() && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

// This fixed SYSTEM policy is compiled in. It grants no permissions to
// contributed rules, other Kingsoft products or the shared parent.
pub(crate) const WPS_TARGET: &str = "Local/Kingsoft/WPS Office";

// A contributor can request only an application-specific leaf, never an
// arbitrary ACL, a profile root, a shared directory or an executable path.
pub(crate) fn hardening_target(relative: &str) -> Option<&str> {
    if relative == WPS_TARGET {
        return Some("WPS Office");
    }
    let leaf = relative
        .strip_prefix("Local/Programs/")
        .or_else(|| relative.strip_prefix("Local/"))
        .or_else(|| relative.strip_prefix("Roaming/"))?;
    if !(4..=64).contains(&leaf.len())
        || !literal(leaf)
        || !leaf
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b" -_".contains(&c))
        || !leaf.as_bytes().last()?.is_ascii_alphanumeric()
    {
        return None;
    }
    let key = product_key(leaf);
    if key.len() < 4
        || matches!(
            key.as_str(),
            "microsoft"
                | "windows"
                | "programs"
                | "packages"
                | "temp"
                | "temporary"
                | "appdata"
                | "local"
                | "locallow"
                | "roaming"
                | "applicationdata"
                | "startmenu"
                | "startup"
                | "system32"
                | "system"
                | "cache"
                | "fonts"
                | "google"
                | "mozilla"
                | "microsoftedge"
                | "microsoftoffice"
                | "puakiller"
        )
    {
        return None;
    }
    Some(leaf)
}

fn product_key(value: &str) -> String {
    value
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

impl Rule {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !evidence(&self.source) {
            return Err("an HTTPS evidence URL is required");
        }
        // Only inventory comes from the feed. A workstation uninstall is a
        // separate built-in policy and never executes commands from JSON.
        if self.id == "wps-office" {
            if self.label == "WPS Office (Kingsoft)"
                && self.names == ["WPS Office", "Kingsoft Office"]
                && self.folders.is_empty()
                && self.markers.is_empty()
                && self.hashes.is_empty()
                && self.hash_filename.is_none()
                && self.authenticode.is_none()
                && self.harden.is_empty()
            {
                return Ok(());
            }
            return Err("WPS Office is limited to exact installed-app names");
        }
        if !self.harden.is_empty()
            && (self.hashes.is_empty()
                || self.authenticode.is_some()
                || !unique(&self.harden, 3, |p| {
                    p != WPS_TARGET
                        && hardening_target(p).is_some_and(|leaf| {
                            self.folders.iter().any(|d| d == leaf)
                                && product_key(leaf) == product_key(&self.id)
                        })
                }))
        {
            return Err("hardening requires hashes and up to three exact product AppData paths");
        }
        if let Some(a) = &self.authenticode {
            if !self.hashes.is_empty()
                || self.hash_filename.is_some()
                || !self.names.is_empty()
                || !self.markers.is_empty()
            {
                return Err("authenticode rules are standalone detections only");
            }
            if !(2..=150).contains(&a.publisher.len())
                || !a.publisher.as_bytes()[0].is_ascii_alphanumeric()
                || a.publisher.ends_with(' ')
                || !a
                    .publisher
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b" ._()+,-&".contains(&c))
            {
                return Err("expected an exact publisher common name");
            }
        }
        // Keep the PDF exceptions scoped to their original file and directory.
        // Contributors can update the exact publisher in the signed data.
        for (id, label, file) in [
            ("pdf-prime", "PDFPrime", "PDFPrime.exe"),
            ("manualz-pdf", "ManualzPDF", "ManualzPDF.exe"),
        ] {
            if self.id == id {
                if self.label == label
                    && self.folders == [label]
                    && self
                        .authenticode
                        .as_ref()
                        .is_some_and(|a| a.filename == file)
                {
                    return Ok(());
                }
                return Err("PDF rule requires its exact product, folder, executable and signer");
            }
        }
        if self.id.len() > 64
            || !self.id.split('-').all(|part| {
                !part.is_empty()
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            })
            || !literal(&self.id)
        {
            return Err("invalid product id");
        }
        if !literal(&self.label) || !unique(&self.names, 32, literal) {
            return Err("unsafe or duplicate label or display name");
        }
        if !unique(&self.folders, 32, path)
            || !unique(&self.markers, 32, exe)
            || (!self.markers.is_empty() && self.folders.is_empty())
        {
            return Err("invalid relative folder or EXE marker");
        }
        if !unique(&self.hashes, 128, |h| {
            h.len() == 64
                && h.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        }) {
            return Err("expected unique lowercase SHA-256 values");
        }
        if self
            .hash_filename
            .as_deref()
            .is_some_and(|s| self.hashes.is_empty() || s.contains('/') || !exe(s))
        {
            return Err("hashFilename requires hashes and a plain EXE filename");
        }
        if (self.id == "pdf-view" || self.label.eq_ignore_ascii_case("pdfview"))
            && (self.hash_filename.as_deref() != Some("PDFView.exe")
                || !self.names.is_empty()
                || !self.markers.is_empty())
        {
            return Err("PDFView requires filename-restricted hashes only");
        }
        if let Some(a) = &self.authenticode {
            if a.filename.contains('/') || !exe(&a.filename) {
                return Err("expected an exact executable filename");
            }
        } else if self.names.is_empty() && self.markers.is_empty() && self.hashes.is_empty() {
            return Err("entry has no detection evidence");
        }
        Ok(())
    }
}
impl Library {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_BYTES {
            return Err("catalog exceeds 256 KiB".into());
        }
        let lib: Self = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        if lib.schema != 1 || !(1..=512).contains(&lib.entries.len()) {
            return Err("invalid schema or rule count".into());
        }
        let mut ids = HashSet::new();
        let mut hashes = HashSet::new();
        let mut names = HashMap::new();
        let mut signed_filenames = HashSet::new();
        let mut pairs = 0usize;
        for r in &lib.entries {
            r.validate().map_err(|e| format!("{}: {e}", r.id))?;
            if !ids.insert(&r.id) {
                return Err(format!("duplicate id {}", r.id));
            }
            if let Some(a) = &r.authenticode
                && !signed_filenames.insert(a.filename.to_ascii_lowercase())
            {
                return Err(format!("{}: ambiguous authenticode filename", r.id));
            }
            if !r.hashes.iter().all(|h| hashes.insert(h)) {
                return Err(format!("{}: duplicate hash across products", r.id));
            }
            for n in &r.names {
                if names
                    .insert(n.to_ascii_lowercase(), &r.label)
                    .is_some_and(|old| old != &r.label)
                {
                    return Err(format!("{}: ambiguous display name {n}", r.id));
                }
            }
            pairs += r.folders.len() * r.markers.len().max(1);
            if pairs > 4096 {
                return Err("too many folder and marker combinations".into());
            }
        }
        Ok(lib)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardening_is_scoped_to_the_hashed_product() {
        let mut r: Rule =
            serde_json::from_slice(include_bytes!("../../library/entries/one-launch.json"))
                .unwrap();
        r.harden.clear();
        for root in ["Local", "Local/Programs", "Roaming"] {
            r.harden.push(format!("{root}/OneLaunch"));
        }
        r.validate().unwrap();
        let mut unhashed = r.clone();
        unhashed.hashes.clear();
        assert!(unhashed.validate().is_err());
        r.harden.push("Local/OneLaunch".into());
        assert!(r.validate().is_err());
        for bad in [
            "Local",
            "Roaming/",
            "Local/Programs",
            "Local/Windows",
            "Local/Microsoft",
            "Local/Programs/Other",
            "Roaming/OneLaunch/foo",
            "Local/../OneLaunch",
            "Local/OneLaunch.",
            "Local/OneLaunch.exe",
            "Local/OneLaunch:File",
            "Local/*",
            "Local/OneLaunch ",
            r"Local\OneLaunch",
            "C:/OneLaunch",
            "//server/OneLaunch",
            "Local/CON",
            "Local/PUA-Killer",
        ] {
            r.harden = vec![bad.into()];
            assert!(r.validate().is_err(), "{bad}");
        }
        r.folders.push("Other".into());
        r.harden = vec!["Local/Other".to_string()];
        assert!(r.validate().is_err());
    }
    #[test]
    fn protected_pdf_rules_require_the_original_scope_and_signature() {
        for entry in [
            include_bytes!("../../library/entries/pdf-prime.json").as_slice(),
            include_bytes!("../../library/entries/manualz-pdf.json").as_slice(),
        ] {
            let r: Rule = serde_json::from_slice(entry).unwrap();
            r.validate().unwrap();
            let mut changed = r.clone();
            changed.authenticode.as_mut().unwrap().publisher = "Updated Publisher".to_owned();
            changed.validate().unwrap();
            changed.authenticode.as_mut().unwrap().publisher.push('*');
            assert!(changed.validate().is_err());
            let mut changed = r.clone();
            changed.folders.push("Other".into());
            assert!(changed.validate().is_err());
            let mut changed = r.clone();
            changed.hashes.push("b".repeat(64));
            assert!(changed.validate().is_err());
            let mut changed = r;
            changed.authenticode = None;
            changed.markers.push("other.exe".into());
            assert!(changed.validate().is_err());
        }
    }
}
