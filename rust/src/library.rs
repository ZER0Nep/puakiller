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

// A condition can only narrow an otherwise approved exact hash match.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum FileScope {
    Installer,
    AppData,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RemoveIf {
    pub scope: FileScope,
    pub bytes: u64,
}

fn removal_condition<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<RemoveIf>, D::Error> {
    use serde::de::Error;
    let raw = <&serde_json::value::RawValue>::deserialize(d)?;
    if !raw.get().starts_with('{') {
        return Err(D::Error::custom("removeIf must be an object"));
    }
    serde_json::from_str(raw.get())
        .map(Some)
        .map_err(D::Error::custom)
}

// Observation rules are never deserialized into a Rule. There is no field
// for a path, command, executable, permission change or hash in this type.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Detection {
    pub id: String,
    pub label: String,
    #[serde(deserialize_with = "alert_condition")]
    pub detect: AlertCondition,
    pub source: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AlertCondition {
    pub defender_any_of: Vec<String>,
    pub min_events: u16,
}

fn alert_condition<'de, D: serde::Deserializer<'de>>(d: D) -> Result<AlertCondition, D::Error> {
    use serde::de::Error;
    let raw = <&serde_json::value::RawValue>::deserialize(d)?;
    if !raw.get().starts_with('{') {
        return Err(D::Error::custom("detect must be an object"));
    }
    serde_json::from_str(raw.get()).map_err(D::Error::custom)
}

const KINGSOFT_ALERT: &str = "PUA:Win32/KingSoft";
impl Detection {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !evidence(&self.source)
            || !(1..=64).contains(&self.id.len())
            || !self.id.split('-').all(|p| {
                !p.is_empty()
                    && p.bytes()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            })
            || self.detect.defender_any_of.is_empty()
            || !(1..=128).contains(&self.detect.min_events)
            || !unique(&self.detect.defender_any_of, 8, |name| {
                name.strip_prefix("PUA:Win32/").is_some_and(|family| {
                    (1..=80).contains(&family.len())
                        && family.as_bytes()[0].is_ascii_alphanumeric()
                        && family
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"._!-".contains(&b))
                })
            })
        {
            return Err("expected exact Windows PUA alert names and a positive threshold");
        }
        if !literal(&self.id)
            || !literal(&self.label)
            || self
                .detect
                .defender_any_of
                .iter()
                .any(|n| n.eq_ignore_ascii_case(KINGSOFT_ALERT))
        {
            return Err("invalid or reserved alert identity");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Cleanup {
    pub scan_temp: bool,
    pub scan_downloads: bool,
    pub remove_verified_installers: bool,
    pub remove_empty_directories: bool,
    pub remove_orphaned_shortcuts: bool,
    pub verify_uninstall: bool,
    pub retry_count: u8,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub installers: Vec<Installer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_msi: Option<MachineMsi>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Installer {
    pub sha256: String,
    pub bytes: u64,
    pub publisher: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct MachineMsi {
    pub product_code: String,
    pub publisher: String,
    pub filename: String,
    pub sha256: String,
}

pub(crate) fn product_code(code: &str) -> bool {
    code.len() == 38
        && code != "{00000000-0000-0000-0000-000000000000}"
        && code.bytes().enumerate().all(|(i, b)| match i {
            0 => b == b'{',
            37 => b == b'}',
            9 | 14 | 19 | 24 => b == b'-',
            _ => matches!(b,b'0'..=b'9'|b'A'..=b'F'),
        })
}

fn cleanup<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Cleanup>, D::Error> {
    use serde::de::Error;
    let raw = <Box<serde_json::value::RawValue>>::deserialize(d)?;
    if !raw.get().starts_with('{') {
        return Err(D::Error::custom("expected cleanup object"));
    }
    serde_json::from_str(raw.get())
        .map(Some)
        .map_err(D::Error::custom)
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum RegistryScope {
    AllUsers,
    Machine,
    User,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Registry {
    pub uninstall_names: Vec<String>,
    #[serde(
        default,
        deserialize_with = "display_list",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub publishers: Vec<String>,
    pub scope: RegistryScope,
    pub verify_uninstall: bool,
}

pub(crate) fn registry<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Registry>, D::Error> {
    use serde::de::Error;
    let raw = <Box<serde_json::value::RawValue>>::deserialize(d)?;
    if !raw.get().starts_with('{') {
        return Err(D::Error::custom("expected registry object"));
    }
    serde_json::from_str(raw.get())
        .map(Some)
        .map_err(D::Error::custom)
}

impl Registry {
    pub fn applies(&self, machine: bool, publisher: &str) -> bool {
        (self.scope == RegistryScope::AllUsers || (self.scope == RegistryScope::Machine) == machine)
            && (self.publishers.is_empty()
                || self
                    .publishers
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(publisher.trim())))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Rule {
    pub id: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
    #[serde(
        default,
        deserialize_with = "display_list",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub aliases: Vec<String>,
    #[serde(
        default,
        deserialize_with = "string_field",
        skip_serializing_if = "Option::is_none"
    )]
    pub regex: Option<String>,
    #[serde(
        default,
        deserialize_with = "display_list",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub exclude: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub folders: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub markers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hashes: Vec<String>,
    #[serde(
        default,
        deserialize_with = "string_field",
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
    #[serde(
        default,
        deserialize_with = "removal_condition",
        skip_serializing_if = "Option::is_none"
    )]
    pub remove_if: Option<RemoveIf>,
    #[serde(
        default,
        deserialize_with = "cleanup",
        skip_serializing_if = "Option::is_none"
    )]
    pub cleanup: Option<Cleanup>,
    #[serde(
        default,
        deserialize_with = "registry",
        skip_serializing_if = "Option::is_none"
    )]
    pub registry: Option<Registry>,
    pub source: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Library {
    pub schema: u8,
    pub entries: Vec<Rule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub detections: Vec<Detection>,
}

fn string_field<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

fn display_list<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    let names = Vec::<String>::deserialize(d)?;
    if names.is_empty() {
        return Err(serde::de::Error::custom(
            "omit empty aliases or exclude lists",
        ));
    }
    Ok(names)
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
        && !reserved(&lower)
}

fn reserved(lower: &str) -> bool {
    [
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

pub(crate) const INVENTORY_ID: &str = "kingsoft-antivirus";
const INVENTORY_NAME: &str = "Kingsoft Antivirus";
const INVENTORY_SOURCE: &str =
    "https://www.trendmicro.com/vinfo/us/threat-encyclopedia/malware/PUA.Win32.KingSoft.AW";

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

// Check the actual display string too. An expression must never widen the
// set of names that can be supplied literally, even using character classes.
pub(crate) fn display_allowed(name: &str) -> bool {
    if !(3..=100).contains(&name.len()) || !literal(name) {
        return false;
    }
    let key = product_key(name);
    key.len() >= 3 && literal(&key) && !key.contains("pdfview")
}

// Keep pattern evaluation bounded and independent of file and command paths.
// The first three literal characters also select the candidate bucket.
pub(crate) fn display_pattern(raw: &str) -> Result<(String, regex_lite::Regex), &'static str> {
    if raw.len() > 192 || !raw.bytes().all(|b| (32..=126).contains(&b)) {
        return Err("regex must be at most 192 printable ASCII characters");
    }
    let key = product_key(raw);
    if reserved(&key) || key.contains("pdfview") {
        return Err("reserved display name in regex");
    }
    let body = raw.strip_prefix("(?i)").unwrap_or(raw);
    let body = body.strip_prefix('^').unwrap_or(body);
    let prefix = body
        .get(..3)
        .filter(|s| s.bytes().all(|b| b.is_ascii_alphanumeric()))
        .ok_or("start regex with three literal letters or digits, e.g. Example[ -]?Cleaner")?;
    // No embedded flag changes, assertions or named captures. Non-capturing
    // groups are allowed. The caller also checks the prefix before matching.
    if body.replace("(?:", "").contains("(?") {
        return Err("unsupported regex group or flag");
    }
    let re = regex_lite::RegexBuilder::new(&format!(r"\A(?:{body})\z"))
        .case_insensitive(true)
        .nest_limit(12)
        .size_limit(32 * 1024)
        .build()
        .map_err(|_| "invalid or too complex display-name regex")?;
    if re.is_match("") {
        return Err("regex cannot match the empty string");
    }
    Ok((prefix.to_ascii_lowercase(), re))
}

impl Rule {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !evidence(&self.source) {
            return Err("an HTTPS evidence URL is required");
        }
        if let Some(reg) = &self.registry
            && (reg.uninstall_names.is_empty()
                || reg
                    .uninstall_names
                    .iter()
                    .any(|n| self.exclude.iter().any(|e| e.eq_ignore_ascii_case(n)))
                || !unique(&reg.uninstall_names, 32, |name| match self.id.as_str() {
                    "wps-office" => matches!(name, "WPS Office" | "Kingsoft Office"),
                    INVENTORY_ID => name == INVENTORY_NAME,
                    "manualz-pdf" | "pdf-prime" | "pdf-view" => name == self.label,
                    _ => display_allowed(name),
                })
                || !unique(&reg.publishers, 16, |p| {
                    (2..=150).contains(&p.len())
                        && p.as_bytes()[0].is_ascii_alphanumeric()
                        && p.trim() == p
                        && p.bytes()
                            .all(|c| c.is_ascii_alphanumeric() || b" ._()+,-&".contains(&c))
                })
                || self
                    .cleanup
                    .as_ref()
                    .is_some_and(|c| c.verify_uninstall && !reg.verify_uninstall))
        {
            return Err("invalid registry name, publisher or verification setting");
        }
        if let Some(c) = &self.cleanup {
            if let Some(m) = &c.machine_msi
                && (!c.verify_uninstall
                    || self.names.len() != 1
                    || self.folders.len() != 1
                    || self.registry.as_ref().is_some_and(|r| {
                        !r.applies(true, &m.publisher)
                            || !r.uninstall_names.contains(&self.names[0])
                    })
                    || !product_code(&m.product_code)
                    || !literal(&m.publisher)
                    || !exe(&m.filename)
                    || m.filename.contains('/')
                    || !self.markers.contains(&m.filename)
                    || !self.hashes.contains(&m.sha256)
                    || self.remove_if.is_some()
                    || self
                        .hash_filename
                        .as_ref()
                        .is_some_and(|n| !n.eq_ignore_ascii_case(&m.filename))
                    || c.installers.iter().any(|e| e.sha256 == m.sha256)
                    || hardening_target(&format!("Local/{}", self.folders[0])).is_none()
                    || product_key(&self.folders[0]) != product_key(&self.id))
            {
                return Err(
                    "machineMsi requires one exact name, product folder, registered MSI identity and signed EXE marker hash",
                );
            }
            let mut ids = HashSet::new();
            if self.hashes.is_empty()
                || self.authenticode.is_some()
                || self.regex.is_some()
                || !self.aliases.is_empty()
                || !self.exclude.is_empty()
                || matches!(
                    self.id.as_str(),
                    INVENTORY_ID | "wps-office" | "pdf-prime" | "manualz-pdf"
                )
                || !(1..=4).contains(&c.retry_count)
                || c.remove_verified_installers != (c.scan_temp || c.scan_downloads)
                || c.remove_verified_installers == c.installers.is_empty()
                || c.installers.len() > 32
                || c.installers.iter().any(|i| {
                    !self.hashes.contains(&i.sha256)
                        || !ids.insert(&i.sha256)
                        || !(68..=2_147_483_648).contains(&i.bytes)
                        || !(3..=128).contains(&i.publisher.len())
                        || i.publisher.trim() != i.publisher
                        || reserved(&i.publisher.to_ascii_lowercase())
                        || !i
                            .publisher
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b" ._()+,-&".contains(&b))
                })
                || ((c.remove_empty_directories || c.remove_orphaned_shortcuts)
                    && self.folders.is_empty())
                || (c.verify_uninstall && self.names.is_empty())
            {
                return Err(
                    "cleanup requires bounded options and exact product hashes, folders, names and installer identities",
                );
            }
        }
        if !self.exclude.is_empty() && self.regex.is_none() {
            return Err("exclude needs a display-name regex on the same rule");
        }
        let display_only = !self.aliases.is_empty() || self.regex.is_some();
        if display_only {
            if !self.folders.is_empty()
                || !self.markers.is_empty()
                || !self.hashes.is_empty()
                || self.hash_filename.is_some()
                || self.authenticode.is_some()
                || self.remove_if.is_some()
                || !self.harden.is_empty()
                || !display_allowed(&self.label)
                || !literal(&self.id)
                || self.id == "pdf-view"
            {
                return Err("aliases and regex belong only on ordinary display-name rules");
            }
            if !unique(&self.aliases, 32, display_allowed)
                || !self.names.iter().all(|n| display_allowed(n))
                || self
                    .aliases
                    .iter()
                    .any(|a| self.names.iter().any(|n| a.eq_ignore_ascii_case(n)))
            {
                return Err("unsafe or duplicate alias or name");
            }
            if let Some(raw) = &self.regex {
                let (prefix, pattern) = display_pattern(raw)?;
                if !std::iter::once(&self.label)
                    .chain(&self.names)
                    .chain(&self.aliases)
                    .any(|s| s.to_ascii_lowercase().starts_with(&prefix))
                {
                    return Err("regex prefix must match the label, a name or an alias");
                }
                if !unique(&self.exclude, 32, |value| {
                    display_allowed(value)
                        && value.to_ascii_lowercase().starts_with(&prefix)
                        && pattern.is_match(value)
                        && !self
                            .names
                            .iter()
                            .chain(&self.aliases)
                            .any(|name| name.eq_ignore_ascii_case(value))
                }) {
                    return Err(
                        "exclude needs up to 32 unique regex matches, separate from names and aliases",
                    );
                }
            }
        }
        if let Some(condition) = &self.remove_if
            && (self.hashes.is_empty()
                || self.authenticode.is_some()
                || !(68..=9_007_199_254_740_991).contains(&condition.bytes)
                || (condition.scope == FileScope::AppData && self.folders.is_empty()))
        {
            return Err(
                "removeIf requires hashes, a scope, an exact file size and folders for appData",
            );
        }
        // Only inventory comes from the feed. A workstation uninstall is a
        // separate built-in policy and never executes commands from JSON.
        if self.id == INVENTORY_ID {
            // An installed name establishes neither unwanted behavior nor a
            // file identity. Never associate this registration with an action.
            if self.label == INVENTORY_NAME
                && self.names == [INVENTORY_NAME]
                && self.source == INVENTORY_SOURCE
                && self.aliases.is_empty()
                && self.regex.is_none()
                && self.exclude.is_empty()
                && self.folders.is_empty()
                && self.markers.is_empty()
                && self.hashes.is_empty()
                && self.hash_filename.is_none()
                && self.authenticode.is_none()
                && self.harden.is_empty()
                && self.remove_if.is_none()
            {
                return Ok(());
            }
            return Err("Kingsoft Antivirus is limited to one exact inventory name");
        }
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
        } else if !display_only
            && self.registry.is_none()
            && self.names.is_empty()
            && self.markers.is_empty()
            && self.hashes.is_empty()
        {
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
        if lib.schema != 1
            || lib.entries.is_empty()
            || lib.entries.len() + lib.detections.len() > 512
        {
            return Err("invalid schema or rule count".into());
        }
        let mut ids = HashSet::new();
        let mut hashes = HashSet::new();
        let mut names = HashMap::new();
        let mut patterns = HashSet::new();
        let mut signed_filenames = HashSet::new();
        let mut msi_codes = HashSet::new();
        let mut pairs = 0usize;
        for r in &lib.entries {
            r.validate().map_err(|e| format!("{}: {e}", r.id))?;
            if let Some(msi) = r.cleanup.as_ref().and_then(|c| c.machine_msi.as_ref())
                && !msi_codes.insert(&msi.product_code)
            {
                return Err("duplicate MSI product code".into());
            }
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
            if let Some(raw) = &r.regex
                && (!patterns.insert(raw.to_ascii_lowercase()) || patterns.len() > 128)
            {
                return Err(format!(
                    "{}: duplicate regex or more than 128 patterns",
                    r.id
                ));
            }
            // Legacy variants of the same product can share an exact name.
            // Extended rules must never shadow another rule, even by label.
            let extended = !r.aliases.is_empty() || r.regex.is_some() || r.registry.is_some();
            for n in r
                .registry
                .as_ref()
                .map_or(&r.names, |v| &v.uninstall_names)
                .iter()
                .chain(&r.aliases)
            {
                if names
                    .insert(n.to_ascii_lowercase(), (&r.label, extended))
                    .is_some_and(|(label, prior)| prior || extended || label != &r.label)
                {
                    return Err(format!("{}: ambiguous display name {n}", r.id));
                }
            }
            pairs += r.folders.len() * r.markers.len().max(1);
            if pairs > 4096 {
                return Err("too many folder and marker combinations".into());
            }
        }
        let mut alerts = HashSet::new();
        for r in &lib.detections {
            r.validate().map_err(|e| format!("{}: {e}", r.id))?;
            if !ids.insert(&r.id)
                || !r
                    .detect
                    .defender_any_of
                    .iter()
                    .all(|n| alerts.insert(n.to_ascii_lowercase()))
            {
                return Err("duplicate ID or ambiguous PUA alert".into());
            }
        }
        Ok(lib)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn machine_msi_is_bound_to_a_named_registered_product_and_signed_marker() {
        let mut r = serde_json::json!({"id":"example-viewer","label":"Example Viewer","names":["Example Viewer"],
            "folders":["Example Viewer"],"markers":["Viewer.exe"],"hashes":["1".repeat(64)],"source":"https://example.org/viewer",
            "cleanup":{"retryCount":4,"scanTemp":false,"scanDownloads":false,"removeVerifiedInstallers":false,
                "removeEmptyDirectories":true,"removeOrphanedShortcuts":true,"verifyUninstall":true,
                "machineMsi":{"productCode":"{11111111-2222-3333-4444-555555555555}","publisher":"Example Corp","filename":"Viewer.exe","sha256":"1".repeat(64)}}});
        let valid = |x: &serde_json::Value| {
            serde_json::from_str::<Rule>(&x.to_string()).is_ok_and(|r| r.validate().is_ok())
        };
        assert!(valid(&r));
        for (k, v) in [
            ("productCode", "invalid"),
            ("publisher", "Kingsoft"),
            ("filename", "Different.exe"),
            ("sha256", "unapproved"),
            ("command", "unsupported"),
        ] {
            let mut bad = r.clone();
            bad["cleanup"]["machineMsi"][k] = serde_json::json!(v);
            assert!(!valid(&bad));
        }
        r["folders"] = serde_json::json!(["Windows"]);
        assert!(!valid(&r));
    }

    #[test]
    fn fixed_inventory_entry_rejects_all_action_fields_and_identity_changes() {
        use serde_json::{Value, json};
        let entry: Value = serde_json::from_slice(include_bytes!(
            "../../library/entries/kingsoft-antivirus.json"
        ))
        .unwrap();
        let valid = |v: &Value| {
            Library::parse(&serde_json::to_vec(&json!({"schema":1,"entries":[v]})).unwrap()).is_ok()
        };
        assert!(valid(&entry));
        for (field, value) in [
            ("id", json!("example")),
            ("label", json!("Other")),
            ("names", json!(["Other"])),
            ("source", json!("https://example.org/other")),
            ("aliases", json!(["Other"])),
            ("regex", json!("Other")),
            ("exclude", json!(["Other"])),
            ("folders", json!(["Example"])),
            ("markers", json!(["Example.exe"])),
            ("hashes", json!(["b".repeat(64)])),
            ("hashFilename", json!("Example.exe")),
            (
                "authenticode",
                json!({"filename":"Example.exe","publisher":"Example"}),
            ),
            ("harden", json!(["Local/Example"])),
            ("removeIf", json!({"scope":"installer","bytes":68})),
            ("script", json!("test")),
        ] {
            let mut bad = entry.clone();
            bad[field] = value;
            assert!(!valid(&bad), "{field}");
        }
    }

    #[test]
    fn alert_rules_cannot_become_cleanup_actions() {
        use serde_json::{Value, json};
        let alert = json!({
            "id": "sample-alert", "label": "Sample alert",
            "detect": {"defenderAnyOf": ["PUA:Win32/Example"], "minEvents": 1},
            "source": "https://example.org/alert"
        });
        let base = json!({"schema":1,"entries":[{"id":"viewer","label":"Viewer","names":["Viewer"],"source":"https://example.org/viewer"}],"detections":[alert.clone()]});
        let parse = |v: &Value| Library::parse(&serde_json::to_vec(v).unwrap());
        parse(&base).unwrap();
        for (key, value) in [
            ("id", json!("kingsoft-antivirus")),
            ("hashes", json!(["0".repeat(64)])),
            ("harden", json!(["Local/Viewer"])),
            ("folders", json!(["Viewer"])),
            ("names", json!(["Viewer"])),
            ("script", json!("example")),
            ("removeIf", json!({"scope":"installer","bytes":68})),
            ("detect", json!([["PUA:Win32/Example"], 1])),
            ("detect", json!({"defenderAnyOf":["*"],"minEvents":1})),
            (
                "detect",
                json!({"defenderAnyOf":["PUA:Win32/Example"],"minEvents":0}),
            ),
            (
                "detect",
                json!({"defenderAnyOf":["PUA:Win32/KingSoft"],"minEvents":1}),
            ),
            (
                "detect",
                json!({"defenderAnyOf":["PUA:Win32/Example"],"minEvents":1,"command":"example"}),
            ),
        ] {
            let mut bad = base.clone();
            bad["detections"][0][key] = value;
            assert!(parse(&bad).is_err(), "{key}");
        }
        let mut bad = base.clone();
        bad["detections"] = json!([alert.clone(), alert.clone()]);
        assert!(parse(&bad).is_err());
        bad = base.clone();
        bad["entries"][0] = alert;
        assert!(parse(&bad).is_err());
        bad["entries"][0].as_object_mut().unwrap().remove("detect");
        bad["entries"][0]["id"] = json!("kingsoft-antivirus");
        bad["entries"][0]["hashes"] = json!(["b".repeat(64)]);
        bad["detections"] = json!([]);
        assert!(parse(&bad).is_err());
    }

    #[test]
    fn file_conditions_require_real_hashes_and_valid_fields() {
        use serde_json::{Value, json};
        let mut r = json!({"id":"viewer","label":"Viewer","names":["Viewer"],"source":"https://example.org/viewer","removeIf":{"scope":"installer","bytes":68}});
        let valid = |v: &Value| {
            serde_json::from_slice::<Rule>(&serde_json::to_vec(v).unwrap())
                .is_ok_and(|r| r.validate().is_ok())
        };
        assert!(!valid(&r));
        r["hashes"] = json!(["a".repeat(64)]);
        assert!(valid(&r));
        for condition in [
            json!(null),
            json!({"scope":"appData","bytes":68}),
            json!({"scope":"any","bytes":68}),
            json!({"scope":"installer","bytes":0}),
            json!({"scope":"installer","bytes":68,"run":true}),
        ] {
            r["removeIf"] = condition;
            assert!(!valid(&r));
        }
    }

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

#[cfg(test)]
mod registry_tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn registry_data_only() {
        let rule = json!({"id":"example","label":"Example","source":"https://example.org/viewer",
            "registry":{"uninstallNames":["Example Viewer"],"publishers":["Sample Inc."],"scope":"user","verifyUninstall":true}});
        let parse =
            |r| Library::parse(&serde_json::to_vec(&json!({"entries":[r],"schema":1})).unwrap());
        let lib = parse(rule.clone()).unwrap();
        let reg = lib.entries[0].registry.as_ref().unwrap();
        assert!(reg.applies(false, "sample inc."));
        assert!(!reg.applies(true, "sample inc."));
        assert!(!reg.applies(false, "Other"));
        for (k, v) in [
            ("uninstallNames", json!([])),
            ("uninstallNames", json!(["Name", "NAME"])),
            ("uninstallNames", json!(["Kingsoft Antivirus"])),
            ("publishers", json!(["*"])),
            ("publishers", json!([])),
            ("scope", json!("HKLM")),
            ("verifyUninstall", json!(1)),
            ("command", json!("x")),
            ("key", json!("x")),
        ] {
            let mut bad = rule.clone();
            bad["registry"][k] = v;
            assert!(parse(bad).is_err());
        }
        let mut bad = rule.clone();
        bad["registry"] = json!(null);
        assert!(parse(bad).is_err());
        let mut shadow = rule.clone();
        shadow["id"] = json!("shadow");
        assert!(
            Library::parse(
                &serde_json::to_vec(&json!({"entries":[rule,shadow],"schema":1})).unwrap()
            )
            .is_err()
        );
    }
}
