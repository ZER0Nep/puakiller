//! Single data model shared by the build, validator and online updater.
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

pub const MAX_BYTES: usize = 256 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize)]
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

impl Rule {
    pub fn validate(&self) -> Result<(), &'static str> {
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
        if !evidence(&self.source) {
            return Err("an HTTPS evidence URL is required");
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
        if self.names.is_empty() && self.markers.is_empty() && self.hashes.is_empty() {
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
        let mut pairs = 0usize;
        for r in &lib.entries {
            r.validate().map_err(|e| format!("{}: {e}", r.id))?;
            if !ids.insert(&r.id) {
                return Err(format!("duplicate id {}", r.id));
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
