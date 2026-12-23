use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};

pub use crate::library::Rule;

#[cfg(test)]
pub fn rules() -> Vec<Rule> {
    crate::catalog::embedded().entries
}

#[derive(Clone, Copy, Debug)]
enum NameMatch {
    Exact,
    Alias,
    Regex,
}

// The offline release carries its own approvals. Online approvals are exact
// rules from the verified catalog, or an empty list if verification failed.
pub struct Index<'a> {
    active: &'a [Rule],
    reviewed: Vec<Rule>,
    names: HashMap<String, (usize, NameMatch)>,
    patterns: HashMap<String, Vec<(usize, regex_lite::Regex)>>,
    signed_files: HashMap<String, usize>,
    hashes: HashMap<Hash, Vec<usize>>,
}
impl<'a> Index<'a> {
    pub fn new(active: &'a [Rule]) -> Self {
        Self::build(active, crate::catalog::approvals())
    }
    #[cfg(windows)]
    pub fn rule_count(&self) -> usize {
        self.active.len()
    }
    pub(crate) fn build(active: &'a [Rule], reviewed: Vec<Rule>) -> Self {
        let mut names = HashMap::new();
        let mut patterns: HashMap<String, Vec<(usize, regex_lite::Regex)>> = HashMap::new();
        let mut signed_files = HashMap::new();
        let mut hashes = HashMap::<Hash, Vec<usize>>::new();
        for (i, rule) in active.iter().enumerate() {
            if let Some(a) = &rule.authenticode {
                signed_files.insert(a.filename.to_ascii_lowercase(), i);
            }
            for name in rule
                .registry
                .as_ref()
                .map_or(&rule.names, |r| &r.uninstall_names)
            {
                names
                    .entry(name.to_ascii_lowercase())
                    .or_insert((i, NameMatch::Exact));
            }
            for alias in &rule.aliases {
                names
                    .entry(alias.to_ascii_lowercase())
                    .or_insert((i, NameMatch::Alias));
            }
            if let Some(raw) = &rule.regex
                && let Ok((prefix, regex)) = crate::library::display_pattern(raw)
            {
                patterns.entry(prefix).or_default().push((i, regex));
            }
            for hash in &rule.hashes {
                hashes.entry(parse_hash(hash)).or_default().push(i);
            }
        }
        Self {
            active,
            reviewed,
            names,
            patterns,
            signed_files,
            hashes,
        }
    }
    #[cfg(test)]
    pub fn fixture(active: &'a [Rule]) -> Self {
        Self::build(active, active.to_vec())
    }
    fn lookup(&self, display: &str) -> Option<(&'a Rule, NameMatch)> {
        let display = display.trim();
        if display.len() > 100 {
            return None;
        }
        let key = display.to_ascii_lowercase();
        // Literal names and aliases always win. Library validation ensures
        // new matches cannot shadow an existing name or fixed policy.
        if let Some(&(i, kind)) = self.names.get(&key) {
            return Some((&self.active[i], kind));
        }
        let group = self.patterns.get(key.get(..3)?)?;
        if !crate::library::display_allowed(display) {
            return None;
        }
        // A local exception suppresses only this expression, before checking
        // for overlaps. Exact names and all other products remain independent.
        let mut matches = group.iter().filter(|(i, re)| {
            re.is_match(display)
                && !self.active[*i]
                    .exclude
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case(display))
        });
        let (i, _) = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        Some((&self.active[*i], NameMatch::Regex))
    }
    #[cfg(test)]
    pub fn registered(&self, name: &str) -> Option<&'a Rule> {
        self.lookup(name).map(|(rule, _)| rule)
    }
    #[cfg(test)]
    pub(crate) fn registration(&self, name: &str) -> Option<Hit> {
        let (rule, kind) = self.lookup(name)?;
        Some(Hit::display(rule, kind))
    }
    #[cfg(windows)]
    pub(crate) fn installed(&self, name: &str, publisher: &str, machine: bool) -> Option<Hit> {
        let office = crate::wps::office_name(name);
        let canonical = if !office {
            name
        } else if name.trim().to_ascii_lowercase().starts_with("kingsoft") {
            "Kingsoft Office"
        } else {
            "WPS Office"
        };
        let (rule, kind) = self.lookup(canonical)?;
        if office && rule.id != "wps-office"
            || rule
                .registry
                .as_ref()
                .is_some_and(|r| !r.applies(machine, publisher))
        {
            return None;
        }
        Some(Hit::display(rule, kind))
    }

    #[cfg(windows)]
    pub(crate) fn verify_registry(&self) -> bool {
        self.active
            .iter()
            .any(|r| r.registry.as_ref().is_some_and(|v| v.verify_uninstall))
    }

    #[cfg(windows)]
    pub(crate) fn residual(
        &self,
        name: &str,
        publisher: &str,
        machine: bool,
        office: bool,
    ) -> Option<String> {
        let hit = self.installed(name, publisher, machine)?;
        let rule = self.active.iter().find(|r| r.id == hit.product_id)?;
        let verify = rule.registry.as_ref().map_or_else(
            || {
                (office && rule.id == "wps-office")
                    || self
                        .policy(&rule.id)
                        .is_some_and(|r| r.cleanup.as_ref().is_some_and(|c| c.verify_uninstall))
            },
            |r| r.verify_uninstall,
        );
        verify.then_some(hit.product_id)
    }
    fn signed_rule(&self, path: &Path) -> Option<&'a Rule> {
        let filename = path.file_name()?.to_str()?;
        self.signed_files
            .get(&filename.to_ascii_lowercase())
            .map(|&i| &self.active[i])
    }
    fn approved(&self, rule: &Rule, path: &Path, hash: &str, folder: Option<&str>) -> bool {
        self.reviewed.iter().any(|base| {
            base.id == rule.id
                && base.label == rule.label
                && ((base.remove_if.is_none()
                    && rule.remove_if.is_none()
                    && base.cleanup.is_none()
                    && rule.cleanup.is_none())
                    || base == rule)
                && folder.is_none_or(|dir| base.folders.iter().any(|d| d.eq_ignore_ascii_case(dir)))
                && base.hashes.iter().any(|h| h == hash)
                && filename_matches(base, path)
        })
    }
    // A prior hash approval does not grant a newly contributed ACL scope.
    #[cfg(any(windows, test))]
    pub(crate) fn hardening(&self) -> impl Iterator<Item = (&str, &str)> {
        self.active
            .iter()
            .filter(|r| !r.harden.is_empty() && !r.hashes.is_empty() && self.reviewed.contains(r))
            .flat_map(|r| r.harden.iter().map(|p| (r.id.as_str(), p.as_str())))
    }
    #[cfg(windows)]
    pub(crate) fn policies(&self) -> impl Iterator<Item = &'a Rule> + '_ {
        self.active
            .iter()
            .filter(|r| r.cleanup.is_some() && self.reviewed.contains(r))
    }
    #[cfg(windows)]
    pub(crate) fn policy(&self, id: &str) -> Option<&'a Rule> {
        self.policies().find(|r| r.id == id)
    }
    pub(crate) fn wps_inventory(&self) -> bool {
        self.active
            .iter()
            .any(|r| r.id == "wps-office" && r.validate().is_ok())
    }
}
fn filename_matches(rule: &Rule, path: &Path) -> bool {
    rule.hash_filename.as_deref().is_none_or(|name| {
        path.file_name()
            .is_some_and(|s| s.eq_ignore_ascii_case(std::ffi::OsStr::new(name)))
    })
}

pub fn ordinary(path: &Path) -> bool {
    check_path(path).is_ok()
}

pub fn check_path(path: &Path) -> io::Result<()> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(io::Error::other(
            "expected an absolute path without parent traversal",
        ));
    }
    #[cfg(windows)]
    if !matches!(path.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), std::path::Prefix::Disk(_)))
    {
        return Err(io::Error::other("not a local drive path"));
    }
    for p in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
        let m = fs::symlink_metadata(p)?;
        if let Some(reason) = redirect(&m) {
            return Err(io::Error::other(format!("{reason} at {}", p.display())));
        }
    }
    Ok(())
}

fn redirect(m: &fs::Metadata) -> Option<&'static str> {
    if m.is_symlink() {
        return Some("symbolic link");
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        let a = m.file_attributes();
        if a & 0x1000 != 0 {
            return Some("offline placeholder");
        }
        if a & 0x400 != 0 {
            return Some("reparse point or junction");
        }
    }
    None
}

// Compare the opened object with the requested path before reading any bytes.
// A junction swap between discovery and open must not redirect a SYSTEM scan.
#[cfg(windows)]
pub(crate) fn verify_location(f: &File, path: &Path) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::{
        Foundation::HANDLE,
        Storage::FileSystem::{FILE_NAME_NORMALIZED, GetFinalPathNameByHandleW},
    };
    thread_local! { static RESOLVED: RefCell<Vec<u16>> = RefCell::new(vec![0u16;32768]); }
    RESOLVED.with_borrow_mut(|buf| {
        let len = unsafe {
            GetFinalPathNameByHandleW(HANDLE(f.as_raw_handle()), buf, FILE_NAME_NORMALIZED)
        } as usize;
        if len == 0 {
            return Err(io::Error::last_os_error());
        }
        if len >= buf.len() {
            return Err(io::Error::other("resolved path too long"));
        }
        let actual = String::from_utf16(&buf[..len]).map_err(io::Error::other)?;
        if !actual.strip_prefix(r"\\?\").is_some_and(|p| {
            path.as_os_str()
                .eq_ignore_ascii_case(std::ffi::OsStr::new(p))
        }) {
            return Err(io::Error::other("opened path differs from requested path"));
        }
        Ok(())
    })
}

type Hash = [u8; 32];
thread_local! {
    static READ_BUFFER: RefCell<Vec<u8>> = RefCell::new(vec![0; 256 * 1024]);
}

// Read at most the initial length. Reject truncation and growth, even if a
// writer keeps appending. The removal phase always opens and hashes afresh.
fn hash_rest(f: &mut File, size: u64, buf: &mut [u8], prefix: usize) -> io::Result<Hash> {
    let mut sha = Sha256::new();
    sha.update(&buf[..prefix]);
    let mut left = size - prefix as u64;
    while left > 0 {
        let n = left.min(buf.len() as u64) as usize;
        f.read_exact(&mut buf[..n])?;
        sha.update(&buf[..n]);
        left -= n as u64;
    }
    if f.metadata()?.len() != size {
        return Err(io::Error::other("file length changed while hashing"));
    }
    Ok(sha.finalize().into())
}

pub fn file_digest(mut file: File) -> io::Result<String> {
    let size = file.metadata()?.len();
    READ_BUFFER.with_borrow_mut(|buf| hash_rest(&mut file, size, buf, 0).map(hex_digest))
}

fn hex_digest(hash: Hash) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(64);
    for b in hash {
        write!(out, "{b:02x}").unwrap();
    }
    out
}

fn parse_hash(s: &str) -> Hash {
    let mut hash = [0; 32];
    for (i, b) in hash.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("validated SHA-256");
    }
    hash
}

pub(crate) fn open_binary(path: &Path, stable: bool) -> io::Result<(File, u64)> {
    #[cfg(not(windows))]
    check_path(path)?;
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_SEQUENTIAL_SCAN,
        };
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_SEQUENTIAL_SCAN.0);
        if stable {
            options.share_mode(windows::Win32::Storage::FileSystem::FILE_SHARE_READ.0);
        }
    }
    #[cfg(not(windows))]
    let _ = stable;
    let f = options.open(path)?;
    let meta = f.metadata()?;
    if let Some(reason) = redirect(&meta) {
        return Err(io::Error::other(reason));
    }
    if !meta.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    #[cfg(windows)]
    verify_location(&f, path)?;
    Ok((f, meta.len()))
}

fn binary(path: &Path, need_hash: bool) -> io::Result<Option<(Hash, u64)>> {
    let (mut f, size) = open_binary(path, false)?;
    read_binary(&mut f, size, need_hash)
}

fn read_binary(f: &mut File, size: u64, need_hash: bool) -> io::Result<Option<(Hash, u64)>> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "not a Windows PE executable");
    if size < 68 {
        return Err(invalid());
    }
    READ_BUFFER.with_borrow_mut(|buf| {
        // Most PE signatures are inside this prefix. Feed those exact bytes
        // to SHA-256 instead of seeking back and reading the header again.
        let mut prefix = if need_hash {
            size.min(buf.len() as u64) as usize
        } else {
            size.min(4096) as usize
        };
        f.read_exact(&mut buf[..prefix])?;
        if &buf[..2] != b"MZ" {
            return Err(invalid());
        }
        let at = u32::from_le_bytes(buf[60..64].try_into().unwrap()) as u64;
        if at < 64 || at + 4 > size {
            return Err(invalid());
        }
        if at + 4 <= prefix as u64 {
            if &buf[at as usize..at as usize + 4] != b"PE\0\0" {
                return Err(invalid());
            }
        } else {
            f.seek(SeekFrom::Start(at))?;
            let mut sig = [0u8; 4];
            f.read_exact(&mut sig)?;
            if &sig != b"PE\0\0" {
                return Err(invalid());
            }
            f.rewind()?;
            prefix = 0;
        }
        if !need_hash {
            return Ok(None);
        }
        Ok(Some((hash_rest(f, size, buf, prefix)?, size)))
    })
}

#[derive(Clone, Debug)]
enum Evidence {
    Installed(NameMatch),
    Advisory,
    Authenticode {
        publisher: String,
        hash: String,
    },
    UnapprovedHash,
    ConditionMismatch,
    Leftover(String),
    Installer(String),
    #[cfg(windows)]
    WpsEditor(String),
    ProfileSetup(String, PathBuf),
}
#[derive(Clone, Debug)]
pub struct Hit {
    pub product_id: String,
    pub label: String,
    path: PathBuf,
    evidence: Evidence,
}
impl Hit {
    #[cfg(windows)]
    pub(crate) fn verified_editor(editor: crate::wps_profile::VerifiedEditor) -> Self {
        let (path, hash) = editor.into_parts();
        Self {
            product_id: "wps-office".into(),
            label: "WPS Office (Kingsoft)".into(),
            path,
            evidence: Evidence::WpsEditor(hash),
        }
    }
    #[cfg(windows)]
    pub(crate) fn is_leftover(&self) -> bool {
        matches!(
            self.evidence,
            Evidence::Leftover(_) | Evidence::WpsEditor(_)
        )
    }
    #[cfg(windows)]
    pub(crate) fn is_editor(&self) -> bool {
        matches!(self.evidence, Evidence::WpsEditor(_))
    }
    #[cfg(windows)]
    pub(crate) fn setup_home(&self) -> Option<&Path> {
        if let Evidence::ProfileSetup(_, home) = &self.evidence {
            Some(home)
        } else {
            None
        }
    }
    fn display(rule: &Rule, kind: NameMatch) -> Self {
        Self {
            product_id: rule.id.clone(),
            label: rule.label.clone(),
            path: PathBuf::new(),
            evidence: Evidence::Installed(kind),
        }
    }
    #[cfg(test)]
    pub fn registered(rule: &Rule) -> Self {
        Self::display(rule, NameMatch::Exact)
    }
    #[cfg(test)]
    pub fn installed(label: &str) -> Self {
        Self::registered(rules().iter().find(|r| r.label == label).unwrap())
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn kind(&self) -> std::borrow::Cow<'static, str> {
        match &self.evidence {
            Evidence::Authenticode { publisher, hash } => {
                return format!("Authenticode verified | publisher={publisher} | SHA256={hash}")
                    .into();
            }
            Evidence::Installed(NameMatch::Exact)
                if self.product_id == crate::library::INVENTORY_ID =>
            {
                "Inventory only | Installed Apps name | PUA status unconfirmed"
            }
            Evidence::Installed(NameMatch::Exact) => "Listed in Windows Installed apps",
            Evidence::Installed(NameMatch::Alias) => "Windows Installed apps | alias",
            Evidence::Installed(NameMatch::Regex) => "Windows Installed apps | regex",
            Evidence::Advisory => "App path only, review required",
            Evidence::ConditionMismatch => "SHA-256 matched but removeIf condition failed",
            Evidence::UnapprovedHash => "Live indicator only, review required",
            Evidence::Leftover(_) => "AppData executable matched SHA-256",
            Evidence::ProfileSetup(..) => {
                "Profile installer | SHA-256, size and Authenticode verified"
            }
            Evidence::Installer(_) => "Installer executable matched SHA-256",
            #[cfg(windows)]
            Evidence::WpsEditor(_) => "per-user editor | Authenticode and product verified",
        }
        .into()
    }
    pub fn candidate(&self) -> Option<(&Path, &str)> {
        match &self.evidence {
            #[cfg(windows)]
            Evidence::WpsEditor(hash) => Some((&self.path, hash)),
            Evidence::ProfileSetup(hash, home) if in_setup_area(&self.path, home) => {
                Some((&self.path, hash))
            }
            Evidence::Leftover(hash) | Evidence::Installer(hash) => Some((&self.path, hash)),
            _ => None,
        }
    }
}

// Count candidates submitted for PE validation and bytes from successful
// discovery hashes, excluding the independent pre-deletion recheck.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    pub files: usize,
    pub bytes_hashed: u64,
}

struct Job<'a> {
    path: PathBuf,
    app: Option<(&'a Rule, &'a str, bool)>,
}

type Inspection = io::Result<(Option<Hit>, u64)>;
type Results = (Vec<Hit>, Vec<String>, Stats);

fn skip(path: &Path, why: impl std::fmt::Display) -> String {
    format!("SKIPPED | {} | {why}", path.display())
}

// Only narrows the built-in hash path. Exact size comes from the same
// open handle as the digest, never from a path supplied in detection data.
fn eligible(rule: &Rule, scope: crate::library::FileScope, bytes: u64) -> bool {
    rule.remove_if
        .as_ref()
        .is_none_or(|c| c.scope == scope && c.bytes == bytes)
}

fn inspect(index: &Index<'_>, job: &Job<'_>, wps_home: Option<&Path>) -> Inspection {
    let path = job.path.as_path();
    if let Some((rule, folder, marker)) = job.app {
        if rule.authenticode.is_some() {
            return signed_binary(index, rule, path, false, verify_publisher);
        }
        let hashable = !rule.hashes.is_empty() && filename_matches(rule, path);
        let digest = binary(path, hashable)?;
        let mut bytes = 0;
        let mut evidence = Evidence::Advisory;
        if let Some((hash, count)) = digest {
            bytes = count;
            if index.hashes.contains_key(&hash) {
                let hex = hex_digest(hash);
                if rule.hashes.contains(&hex)
                    && !rule
                        .cleanup
                        .as_ref()
                        .is_some_and(|c| c.installers.iter().any(|i| i.sha256 == hex))
                {
                    evidence = if !eligible(rule, crate::library::FileScope::AppData, count) {
                        Evidence::ConditionMismatch
                    } else if index.approved(rule, path, &hex, Some(folder)) {
                        Evidence::Leftover(hex)
                    } else {
                        Evidence::UnapprovedHash
                    };
                }
            }
        }
        let hit = (marker || !matches!(evidence, Evidence::Advisory)).then(|| Hit {
            product_id: rule.id.clone(),
            label: rule.label.clone(),
            path: path.to_owned(),
            evidence,
        });
        return Ok((hit, bytes));
    }
    if let Some(home) = wps_home {
        return download(index, path, home, verify_publisher);
    }
    installer(index, path)
}

#[cfg(windows)]
use crate::authenticode::matches_publisher as verify_publisher;

#[cfg(not(windows))]
fn verify_publisher(_: &File, _: &Path, _: &str) -> io::Result<bool> {
    Err(io::Error::other("Authenticode requires Windows"))
}

// Keep the same read-only file handle from PE validation through signature
// verification. A matching publisher is evidence for review, never approval.
fn signed_binary(
    index: &Index<'_>,
    rule: &Rule,
    path: &Path,
    installer: bool,
    verify: impl FnOnce(&File, &Path, &str) -> io::Result<bool>,
) -> Inspection {
    let signer = rule.authenticode.as_ref().expect("indexed signature");
    if !path
        .file_name()
        .is_some_and(|s| s.eq_ignore_ascii_case(&signer.filename))
    {
        return Ok((None, 0));
    }
    let (mut f, size) = open_binary(path, true)?;
    let (digest, bytes) = read_binary(&mut f, size, true)?.expect("requested hash");
    // A contributed filename must never mask an existing hash rule.
    if installer && let Some(hit) = installer_hash(index, path, digest, bytes) {
        return Ok((Some(hit), bytes));
    }
    signed_hit(rule, path, f, digest, bytes, verify)
}

fn signed_hit(
    rule: &Rule,
    path: &Path,
    mut f: File,
    digest: Hash,
    bytes: u64,
    verify: impl FnOnce(&File, &Path, &str) -> io::Result<bool>,
) -> Inspection {
    let signer = rule.authenticode.as_ref().expect("indexed signature");
    f.rewind()?;
    let matched = verify(&f, path, &signer.publisher)?;
    let hit = matched.then(|| Hit {
        product_id: rule.id.clone(),
        label: rule.label.clone(),
        path: path.to_owned(),
        evidence: Evidence::Authenticode {
            publisher: signer.publisher.clone(),
            hash: hex_digest(digest),
        },
    });
    Ok((hit, bytes))
}

// Path-only jobs keep the open file count bounded by the workers. Enumeration
// is iterative and the batches drain as they fill, even for large directory trees.
fn discover<'a>(
    index: &Index<'_>,
    workers: usize,
    wps_home: Option<&Path>,
    visit: impl FnOnce(&mut dyn FnMut(Job<'a>)) -> Vec<String>,
) -> Results {
    let mut hits = Vec::new();
    let mut skipped = Vec::new();
    let mut stats = Stats::default();
    let enumeration = crate::work::ordered(
        workers,
        128,
        |job: Job<'a>| {
            #[cfg(windows)]
            let result =
                crate::cleanup::retry_locked(|| inspect(index, &job, wps_home), std::thread::sleep)
                    .map(|(value, _)| value);
            #[cfg(not(windows))]
            let result = inspect(index, &job, wps_home);
            result.map_err(|e| skip(&job.path, e))
        },
        |result| {
            stats.files += 1;
            match result {
                Ok((hit, bytes)) => {
                    stats.bytes_hashed += bytes;
                    hits.extend(hit);
                }
                Err(note) => skipped.push(note),
            }
        },
        visit,
    );
    skipped.extend(enumeration);
    (hits, skipped, stats)
}

#[cfg(test)]
pub fn folders(index: &Index<'_>, roots: &[PathBuf]) -> (Vec<Hit>, usize) {
    let (hits, skipped, _) = folders_with_stats(index, roots, 1);
    (hits, skipped.len())
}

pub fn folders_with_stats(index: &Index<'_>, roots: &[PathBuf], workers: usize) -> Results {
    discover(index, workers, None, |submit| {
        visit_folders(index, roots, false, submit)
    })
}

// Machine-wide roots are reserved for exact signer detections. Ordinary
// AppData hash rules must never gain scope in Program Files.
pub fn program_files(index: &Index<'_>, roots: &[PathBuf], workers: usize) -> Results {
    discover(index, workers, None, |submit| {
        visit_folders(index, roots, true, submit)
    })
}

// Only the rule's AppData subfolders and explicit marker paths are in scope.
fn visit_folders<'a>(
    index: &Index<'a>,
    roots: &[PathBuf],
    signed_only: bool,
    submit: &mut dyn FnMut(Job<'a>),
) -> Vec<String> {
    let mut notes = Vec::new();
    for root in roots {
        if let Err(e) = check_path(root) {
            notes.push(skip(root, e));
            continue;
        }
        for r in index.active {
            if signed_only && r.authenticode.is_none() {
                continue;
            }
            if r.markers.is_empty() && r.hashes.is_empty() && r.authenticode.is_none() {
                continue;
            }
            for folder in &r.folders {
                let dir = root.join(folder.replace('/', std::path::MAIN_SEPARATOR_STR));
                match fs::symlink_metadata(&dir) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    Err(e) => {
                        notes.push(skip(&dir, e));
                        continue;
                    }
                    Ok(m) if !m.is_dir() => {
                        notes.push(skip(&dir, "expected an application folder"));
                        continue;
                    }
                    _ => {}
                }
                if let Err(e) = check_path(&dir) {
                    notes.push(skip(&dir, e));
                    continue;
                }
                let mut markers = HashSet::new();
                for name in r
                    .markers
                    .iter()
                    .chain(r.authenticode.iter().map(|a| &a.filename))
                {
                    let path = dir.join(name.replace('/', std::path::MAIN_SEPARATOR_STR));
                    match fs::symlink_metadata(&path) {
                        Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                        Err(e) => {
                            notes.push(skip(&path, e));
                            continue;
                        }
                        Ok(m) if !m.is_file() => {
                            notes.push(skip(&path, "expected an executable file"));
                            continue;
                        }
                        _ => {}
                    }
                    markers.insert(path.as_os_str().to_ascii_lowercase());
                    if let Err(e) = check_path(&path) {
                        notes.push(skip(&path, e));
                        continue;
                    }
                    submit(Job {
                        path,
                        app: Some((r, folder, true)),
                    });
                }
                if r.hashes.is_empty() {
                    continue;
                }
                let entries = match fs::read_dir(&dir) {
                    Ok(entries) => entries,
                    Err(e) => {
                        notes.push(skip(&dir, e));
                        continue;
                    }
                };
                for entry in entries {
                    let entry = match entry {
                        Ok(entry) => entry,
                        Err(e) => {
                            notes.push(skip(&dir, format_args!("cannot enumerate entry: {e}")));
                            continue;
                        }
                    };
                    let path = entry.path();
                    if !exe(&path)
                        || !filename_matches(r, &path)
                        || markers.contains(&path.as_os_str().to_ascii_lowercase())
                    {
                        continue;
                    }
                    match entry.metadata() {
                        Ok(m) => {
                            if let Some(reason) = redirect(&m) {
                                notes.push(skip(&path, reason));
                            } else if m.is_file() {
                                submit(Job {
                                    path,
                                    app: Some((r, folder, false)),
                                });
                            }
                        }
                        Err(e) => notes.push(skip(&path, e)),
                    }
                }
            }
        }
    }
    notes
}

fn exe(path: &Path) -> bool {
    path.extension()
        .is_some_and(|s| s.eq_ignore_ascii_case("exe"))
}

#[derive(serde::Deserialize)]
struct Setup<'a> {
    sha256: &'a str,
    bytes: u64,
    publisher: &'a str,
}

fn setups() -> &'static [Setup<'static>] {
    static TABLE: std::sync::OnceLock<Vec<Setup<'static>>> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| {
        serde_json::from_slice(include_bytes!(concat!(env!("OUT_DIR"), "/wps-setups.json")))
            .expect("validated WPS installers")
    })
}

pub(crate) fn in_downloads(path: &Path, home: &Path) -> bool {
    path.strip_prefix(home.join("Downloads"))
        .is_ok_and(|rel| exe(rel) && rel.components().all(|c| matches!(c, Component::Normal(_))))
}

pub(crate) fn in_setup_area(path: &Path, home: &Path) -> bool {
    in_downloads(path, home)
        || path
            .strip_prefix(home.join("AppData").join("Local").join("Temp"))
            .is_ok_and(|rel| {
                exe(rel) && rel.components().all(|c| matches!(c, Component::Normal(_)))
            })
}

#[cfg(windows)]
pub(crate) fn office_policy() -> Option<&'static crate::library::Cleanup> {
    static POLICY: std::sync::OnceLock<Option<crate::library::Cleanup>> =
        std::sync::OnceLock::new();
    POLICY
        .get_or_init(|| {
            serde_json::from_slice(include_bytes!(concat!(
                env!("OUT_DIR"),
                "/office-policy.json"
            )))
            .expect("validated WPS policy")
        })
        .as_ref()
}

fn download(
    index: &Index<'_>,
    path: &Path,
    home: &Path,
    verify: impl FnOnce(&File, &Path, &str) -> io::Result<bool>,
) -> Inspection {
    let (mut f, size) = open_binary(path, true)?;
    let (digest, bytes) = read_binary(&mut f, size, true)?.expect("requested hash");
    if let Some(rule) = setups()
        .iter()
        .find(|r| r.bytes == bytes && parse_hash(r.sha256) == digest)
    {
        if !in_setup_area(path, home) || !index.wps_inventory() {
            return Ok((None, bytes));
        }
        f.rewind()?;
        if !verify(&f, path, rule.publisher)? {
            return Err(io::Error::other("WPS installer signature not verified"));
        }
        return Ok((
            Some(Hit {
                product_id: "wps-office".into(),
                label: "WPS Office (Kingsoft)".into(),
                path: path.to_owned(),
                evidence: Evidence::ProfileSetup(rule.sha256.into(), home.to_owned()),
            }),
            bytes,
        ));
    }
    let downloads = in_downloads(path, home);
    if let Some(ids) = index.hashes.get(&digest) {
        let hash = hex_digest(digest);
        for id in ids {
            let rule = &index.active[*id];
            let Some(c) = &rule.cleanup else { continue };
            let Some(entry) = c
                .installers
                .iter()
                .find(|s| s.bytes == bytes && s.sha256 == hash)
            else {
                continue;
            };
            if !in_setup_area(path, home)
                || !(if downloads {
                    c.scan_downloads
                } else {
                    c.scan_temp
                })
                || !c.remove_verified_installers
                || !eligible(rule, crate::library::FileScope::Installer, bytes)
                || !index.approved(rule, path, &hash, None)
            {
                continue;
            }
            f.rewind()?;
            if !verify(&f, path, &entry.publisher)? {
                return Err(io::Error::other("Installer publisher mismatch"));
            }
            return Ok((
                Some(Hit {
                    product_id: rule.id.clone(),
                    label: rule.label.clone(),
                    path: path.to_owned(),
                    evidence: Evidence::ProfileSetup(hash, home.to_owned()),
                }),
                bytes,
            ));
        }
    }
    if !downloads {
        return Ok((None, bytes));
    }
    if let Some(hit) = installer_hash(index, path, digest, bytes) {
        return Ok((Some(hit), bytes));
    }
    // Preserve independent filename-based Authenticode detections.
    if let Some(rule) = index.signed_rule(path) {
        return signed_hit(rule, path, f, digest, bytes, verify);
    }
    Ok((None, bytes))
}

fn installer(index: &Index<'_>, path: &Path) -> Inspection {
    if let Some(rule) = index.signed_rule(path) {
        return signed_binary(index, rule, path, true, verify_publisher);
    }
    let (digest, bytes) = binary(path, true)?.expect("requested hash");
    Ok((installer_hash(index, path, digest, bytes), bytes))
}

fn installer_hash(index: &Index<'_>, path: &Path, digest: Hash, bytes: u64) -> Option<Hit> {
    let ids = index.hashes.get(&digest)?;
    let hash = hex_digest(digest);
    let mut advisory = None;
    for &i in ids {
        let rule = &index.active[i];
        if !filename_matches(rule, path) {
            continue;
        }
        let matches =
            rule.cleanup.is_none() && eligible(rule, crate::library::FileScope::Installer, bytes);
        if matches && index.approved(rule, path, &hash, None) {
            let hit = Hit {
                product_id: rule.id.clone(),
                label: rule.label.clone(),
                path: path.to_owned(),
                evidence: Evidence::Installer(hash),
            };
            return Some(hit);
        }
        advisory = Some(Hit {
            product_id: rule.id.clone(),
            label: rule.label.clone(),
            path: path.to_owned(),
            evidence: if matches {
                Evidence::UnapprovedHash
            } else {
                Evidence::ConditionMismatch
            },
        });
    }
    advisory
}

#[cfg(test)]
pub fn installers(index: &Index<'_>, root: &Path, workers: usize) -> io::Result<(Vec<Hit>, usize)> {
    let (hits, skipped, _) = installers_with_stats(index, root, workers, false)?;
    Ok((hits, skipped.len()))
}

// Old Windows Documents aliases are redundant with the separate profile
// roots. Read only the link itself. This exception never authorizes traversal.
#[cfg(windows)]
fn default_media_alias(root: &Path, path: &Path, meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    use windows::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_OFFLINE,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SYSTEM,
    };
    let required = (FILE_ATTRIBUTE_HIDDEN
        | FILE_ATTRIBUTE_SYSTEM
        | FILE_ATTRIBUTE_DIRECTORY
        | FILE_ATTRIBUTE_REPARSE_POINT)
        .0;
    let attrs = meta.file_attributes();
    if attrs & required != required
        || attrs & FILE_ATTRIBUTE_OFFLINE.0 != 0
        || path.parent() != Some(root)
        || root.file_name() != Some(std::ffi::OsStr::new("Documents"))
    {
        return false;
    }
    let (Some(home), Some(name)) = (root.parent(), path.file_name().and_then(|n| n.to_str()))
    else {
        return false;
    };
    let folder = match name.to_lowercase().as_str() {
        "my music" | "ma musique" => "Music",
        "my pictures" | "mes images" => "Pictures",
        "my videos" | "mes vidéos" => "Videos",
        _ => return false,
    };
    fs::read_link(path).is_ok_and(|target| same_media_target(&target, &home.join(folder)))
}

#[cfg(windows)]
fn same_media_target(target: &Path, expected: &Path) -> bool {
    let Some(raw) = target.to_str() else {
        return false;
    };
    let raw = raw.strip_prefix(r"\\?\").unwrap_or(raw);
    // Compare the literal target, without resolving any links or "..".
    expected
        .as_os_str()
        .eq_ignore_ascii_case(std::ffi::OsStr::new(raw))
}

pub fn installers_with_stats(
    index: &Index<'_>,
    root: &Path,
    workers: usize,
    recursive: bool,
) -> io::Result<Results> {
    walk_installers(index, root, workers, recursive, None)
}

#[cfg(windows)]
pub(crate) fn profile_downloads(
    index: &Index<'_>,
    home: &Path,
    workers: usize,
) -> io::Result<Results> {
    walk_installers(index, &home.join("Downloads"), workers, true, Some(home))
}

#[cfg(windows)]
pub(crate) fn profile_temp(index: &Index<'_>, home: &Path, workers: usize) -> io::Result<Results> {
    walk_installers(
        index,
        &home.join(r"AppData\Local\Temp"),
        workers,
        true,
        Some(home),
    )
}

fn walk_installers(
    index: &Index<'_>,
    root: &Path,
    workers: usize,
    recursive: bool,
    wps_home: Option<&Path>,
) -> io::Result<Results> {
    check_path(root)?;
    let temp = wps_home.is_some_and(|h| root == h.join("AppData").join("Local").join("Temp"));
    let mut sizes = HashSet::new();
    if temp {
        if index.wps_inventory() {
            sizes.extend(setups().iter().map(|s| s.bytes));
        }
        for r in &index.reviewed {
            if let Some(c) = &r.cleanup
                && c.scan_temp
                && index.active.contains(r)
            {
                sizes.extend(c.installers.iter().map(|s| s.bytes));
            }
        }
        if sizes.is_empty() {
            return Ok((vec![], vec![], Stats::default()));
        }
    }
    let first = fs::read_dir(root)?;
    Ok(discover(index, workers, wps_home, |submit| {
        let mut notes = Vec::new();
        let mut pending = Vec::new();
        let mut dir = root.to_owned();
        let mut entries = first;
        let mut visited = 0usize;
        loop {
            for entry in entries {
                visited += 1;
                if temp && visited > 50000 {
                    notes.push(skip(root, "temporary file scan limit reached"));
                    return notes;
                }
                let entry = match entry {
                    Ok(v) => v,
                    Err(e) => {
                        notes.push(skip(&dir, format_args!("cannot enumerate entry: {e}")));
                        continue;
                    }
                };
                // On Windows DirEntry reuses the directory enumeration data.
                let path = entry.path();
                if !recursive && !exe(&path) {
                    continue;
                }
                let m = match entry.metadata() {
                    Ok(m) => m,
                    Err(e) => {
                        notes.push(skip(&path, e));
                        continue;
                    }
                };
                if let Some(reason) = redirect(&m) {
                    #[cfg(windows)]
                    if recursive && default_media_alias(root, &path, &m) {
                        continue;
                    }
                    if exe(&path) || (recursive && (m.is_dir() || m.is_symlink())) {
                        notes.push(skip(&path, reason));
                    }
                } else if recursive && m.is_dir() {
                    if !temp
                        || path
                            .strip_prefix(root)
                            .is_ok_and(|p| p.components().count() <= 4)
                    {
                        pending.push(path);
                    }
                } else if m.is_file() && exe(&path) && (!temp || sizes.contains(&m.len())) {
                    submit(Job { path, app: None });
                }
            }
            entries = loop {
                let Some(next) = pending.pop() else {
                    return notes;
                };
                dir = next;
                match check_path(&dir).and_then(|_| fs::read_dir(&dir)) {
                    Ok(entries) => break entries,
                    Err(e) => notes.push(skip(&dir, e)),
                }
            };
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reviewed_json_temp_cleanup_needs_exact_approval_scope_and_publisher() {
        let home = fixture("policy-temp");
        let dir = home
            .join("AppData")
            .join("Local")
            .join("Temp")
            .join("stage");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("viewer.exe");
        fs::write(&path, fake_pe()).unwrap();
        let bytes = fs::metadata(&path).unwrap().len();
        let hash = file_digest(File::open(&path).unwrap()).unwrap();
        let mut raw = serde_json::json!({"id":"example-viewer","label":"Example Viewer","names":["Example Viewer"],"hashes":[hash],
            "cleanup":{"scanTemp":true,"scanDownloads":false,"removeVerifiedInstallers":true,
                "removeEmptyDirectories":false,"removeOrphanedShortcuts":false,"verifyUninstall":true,
                "retryCount":4,"installers":[{"sha256":hash,"bytes":bytes,"publisher":"Example Publisher"}]},
            "source":"https://example.org/viewer"});
        let rule: Rule = serde_json::from_str(&raw.to_string()).unwrap();
        rule.validate().unwrap();
        let rows = [rule.clone()];
        let reviewed = Index::fixture(&rows);
        let hit = download(&reviewed, &path, &home, |_, _, p| {
            Ok(p == "Example Publisher")
        })
        .unwrap()
        .0
        .unwrap();
        assert_eq!(hit.candidate(), Some((path.as_path(), hash.as_str())));
        assert!(download(&reviewed, &path, &home, |_, _, _| Ok(false)).is_err());
        assert!(
            installer(&reviewed, &path)
                .unwrap()
                .0
                .unwrap()
                .candidate()
                .is_none()
        );
        let unapproved = Index::build(&rows, vec![]);
        assert!(
            download(&unapproved, &path, &home, |_, _, _| panic!())
                .unwrap()
                .0
                .is_none()
        );
        raw["cleanup"]["retryCount"] = serde_json::json!(3);
        let amended = [serde_json::from_value(raw.clone()).unwrap()];
        let changed = Index::build(&amended, rows.to_vec());
        assert!(
            download(&changed, &path, &home, |_, _, _| panic!())
                .unwrap()
                .0
                .is_none()
        );
        raw["cleanup"]["retryCount"] = serde_json::json!(5);
        assert!(
            serde_json::from_value::<Rule>(raw.clone())
                .unwrap()
                .validate()
                .is_err()
        );
        raw["cleanup"]["command"] = serde_json::json!("unsupported");
        assert!(serde_json::from_value::<Rule>(raw).is_err());
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn wps_setup_requires_literal_downloads_and_exact_bytes() {
        let home = fixture("wps-download-policy");
        let dl = home.join("Downloads");
        fs::create_dir_all(&dl).unwrap();
        assert!(in_downloads(&dl.join("archive").join("renamed.EXE"), &home));
        for other in [
            "Documents",
            "Desktop",
            "Music",
            "Pictures",
            "Videos",
            "Downloads-other",
        ] {
            assert!(!in_downloads(&home.join(other).join("setup.exe"), &home));
        }
        assert!(!in_downloads(&dl.join("..").join("setup.exe"), &home));
        assert!(!in_downloads(&dl.join("budget.xlsx"), &home));
        let active = rules();
        let index = Index::new(&active);
        let fake = dl.join("wps_office_inst.exe");
        fs::write(&fake, fake_pe()).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&fake)
            .unwrap()
            .set_len(5598080)
            .unwrap();
        assert!(
            download(&index, &fake, &home, |_, _, _| panic!(
                "hash mismatch must skip trust checks"
            ))
            .unwrap()
            .0
            .is_none()
        );
        fs::remove_dir_all(home).unwrap();
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires local WPS installers, read only"]
    fn signed_wps_fixtures_are_scoped_to_trusted_profile_downloads() {
        let Some(dir) = std::env::var_os("PUA_WPS_FIXTURE") else {
            return;
        };
        let home = PathBuf::from(dir);
        let active = rules();
        let index = Index::new(&active);
        let (hits, notes, _) = profile_downloads(&index, &home, 2).unwrap();
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(hits.len(), setups().len());
        let (temp, issues, stats) = profile_temp(&index, &home, 2).unwrap();
        assert!(issues.is_empty(), "{issues:?}");
        assert_eq!((temp.len(), stats.files), (1, 1));
        assert!(temp[0].candidate().is_some());
        for hit in &hits {
            let (path, hash) = hit.candidate().unwrap();
            assert!(setups().iter().any(|r| r.sha256 == hash));
            assert_eq!(hit.setup_home(), Some(home.as_path()));
            assert!(!hit.is_editor());
            assert!(installer(&index, path).unwrap().0.is_none());
            assert!(download(&index, path, &home, |_, _, _| Ok(false)).is_err());
            assert!(
                download(&index, path, home.parent().unwrap(), |_, _, _| panic!())
                    .unwrap()
                    .0
                    .is_none()
            );
        }
    }

    fn display_rules(rows: serde_json::Value) -> Result<crate::library::Library, String> {
        crate::library::Library::parse(
            &serde_json::to_vec(&serde_json::json!({"schema":1,"entries":rows})).unwrap(),
        )
    }

    #[test]
    fn aliases_and_regex_match_whole_display_names_for_review_only() {
        use serde_json::json;
        let lib = display_rules(json!([{
            "id":"example-cleaner","label":"Example Cleaner",
            "names":["Example Cleaner"], "aliases":["ExampleBoost"],
            "regex":"Example[ _-]?Cleaner(?: v[0-9]+(?:[.][0-9]+)*)?",
            "source":"https://example.org/cleaner"
        }]))
        .unwrap();
        let index = Index::fixture(&lib.entries);
        for (name, why) in [
            ("Example Cleaner", "Listed in Windows Installed apps"),
            (" eXampleBOost ", "alias"),
            ("Example-Cleaner v12.34", "regex"),
            ("EXAMPLECLEANER", "regex"),
        ] {
            let hit = index.registration(name).unwrap();
            assert_eq!(hit.product_id, "example-cleaner");
            assert!(hit.kind().contains(why));
            assert!(hit.path().as_os_str().is_empty() && hit.candidate().is_none());
        }
        for name in [
            "Other Example Cleaner",
            "Example Cleaner Pro",
            "ExampleBoost Setup",
            "Example Cleaner v1x3",
            "Example Cleaner\nPro",
            "Example Cleaner v.",
        ] {
            assert!(index.registration(name).is_none());
        }
        assert_eq!(index.hardening().count(), 0);
    }

    #[test]
    fn exclusions_are_exact_and_local_to_one_display_expression() {
        use serde_json::json;
        let row = json!({"id":"example","label":"Example","source":"https://example.org/demo",
            "names":["Example"],"aliases":["Example Tool"],"regex":"Example [A-Za-z0-9 ]+",
            "exclude":["Example Basic","Example Free","Example Suite"]});
        let mut rows = json!([row,{"id":"other","label":"Other","names":["Example Suite"],
            "source":"https://example.org/other"},
            {"id":"example-free","label":"Example Free","regex":"Example Free",
            "source":"https://example.org/free"}]);
        for _ in 0..2 {
            let lib = display_rules(rows.clone()).unwrap();
            let index = Index::new(&lib.entries);
            assert!(index.registration(" eXample BASIC ").is_none());
            for (name, id) in [
                ("Example Basic 2", "example"),
                ("Example", "example"),
                ("Example Tool", "example"),
                ("Example Free", "example-free"),
                ("Example Suite", "other"),
            ] {
                let hit = index.registration(name).unwrap();
                assert_eq!(hit.product_id, id);
                assert!(hit.candidate().is_none());
            }
            rows.as_array_mut().unwrap().reverse();
        }
        for bad in [
            json!([]),
            json!(null),
            json!("Example Basic"),
            json!(["Example *"]),
            json!(["Example Basic", "example basic"]),
            json!(["Different"]),
            json!(["Example Tool"]),
            json!(["Example Security"]),
            json!((0..33).map(|i| format!("Example {i}")).collect::<Vec<_>>()),
        ] {
            let mut r = row.clone();
            r["exclude"] = bad;
            assert!(display_rules(json!([r])).is_err());
        }
        let mut no_regex = row;
        no_regex.as_object_mut().unwrap().remove("regex");
        assert!(display_rules(json!([no_regex])).is_err());
    }

    #[test]
    fn patterns_cannot_override_exact_names_or_pick_a_winner_by_order() {
        use serde_json::json;
        let mut rows = json!([
            {"id":"exact","label":"Exact","names":["Example Viewer"],"source":"https://example.org/one"},
            {"id":"alias","label":"Alias","aliases":["Example Reader"],"source":"https://example.org/two"},
            {"id":"example","label":"Example","regex":"(?i)^Example [A-Za-z]+$","source":"https://example.org/three"},
            {"id":"example-app","label":"Example App","regex":"Example (Reader|Viewer|Other)","source":"https://example.org/four"}
        ]);
        for _ in 0..2 {
            let lib = display_rules(rows.clone()).unwrap();
            let index = Index::new(&lib.entries);
            assert_eq!(
                index.registration("Example Viewer").unwrap().product_id,
                "exact"
            );
            assert_eq!(
                index.registration("Example Reader").unwrap().product_id,
                "alias"
            );
            assert_eq!(
                index.registration("Example Tool").unwrap().product_id,
                "example"
            );
            for name in [
                "Example Other",
                "Example Security",
                "Example Antivirus",
                "Example Defender",
                "Example WPS",
                "Example PDFView",
                "Example 金",
            ] {
                assert!(index.registration(name).is_none(), "{name}");
            }
            rows.as_array_mut().unwrap().reverse();
        }
    }

    #[test]
    fn invalid_or_actionable_display_rules_fail_validation() {
        use serde_json::json;
        let base = json!({"id":"example","label":"Example","source":"https://example.org/",
            "aliases":["Example Tool"],"regex":"Example Tool [0-9]+"});
        for (k, v) in [
            ("names", json!(["EXAMPLE tool"])),
            ("aliases", json!(["Example", "example"])),
            ("aliases", json!(["Example Security"])),
            ("aliases", json!([])),
            ("aliases", json!(["Demo/Tool"])),
            ("aliases", json!(["ab"])),
            ("regex", json!(null)),
            ("regex", json!(".*")),
            ("regex", json!("Example(")),
            ("regex", json!("Other [a-z]+")),
            ("regex", json!("Example(?=x)")),
            ("regex", json!("Example Security")),
            ("regex", json!("Example[0-9]{900000}")),
            ("regex", json!("Example".repeat(30))),
            ("regex", json!("Example\nTool")),
            ("regex", json!("Example|")),
            ("id", json!("wps-office")),
            ("id", json!("pdf-view")),
            ("hashes", json!(["a".repeat(64)])),
            ("folders", json!(["Example"])),
            ("harden", json!(["Local/Example"])),
            ("script", json!("test")),
            ("removeIf", json!({"scope":"installer","bytes":68})),
            (
                "authenticode",
                json!({"filename":"Example.exe","publisher":"Example"}),
            ),
        ] {
            let mut row = base.clone();
            row[k] = v;
            assert!(display_rules(json!([row])).is_err(), "{row}");
        }
        let second = json!({"id":"example2","label":"Example","names":["EXAMPLE TOOL"],"source":"https://example.org/two"});
        for pair in [json!([base, second]), json!([second, base])] {
            assert!(display_rules(pair).is_err());
        }
    }

    fn fixture(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pua-tests-{}-{name}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        dir
    }
    fn fake_pe() -> Vec<u8> {
        let mut bytes = vec![0; 68];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[60] = 64;
        bytes[64..].copy_from_slice(b"PE\0\0");
        bytes
    }
    #[test]
    fn catalog_is_bounded() {
        let rules = rules();
        assert!((1..=512).contains(&rules.len()));
        for r in &rules {
            assert!(!r.label.is_empty());
            for p in r.folders.iter().chain(&r.markers) {
                assert!(
                    Path::new(p)
                        .components()
                        .all(|c| matches!(c, Component::Normal(_)))
                );
                assert!(!p.contains(['\\', ':']) && !p.contains(".."));
                assert!(
                    !p.to_lowercase().contains("kingsoft") && !p.to_lowercase().contains("wps")
                );
            }
            assert!(
                r.hashes
                    .iter()
                    .all(|h| h.len() == 64 && h.bytes().all(|c| c.is_ascii_hexdigit()))
            );
        }
    }
    #[test]
    fn supplemental_names_are_for_review() {
        let active = rules();
        let all = Index::new(&active);
        for (alias, label) in [
            ("WaveBrowser", "Wave Browser"),
            ("PCAcceleratePro", "PC Accelerate Pro"),
            ("RelevantKnowledge", "RelevantKnowledge"),
            ("PC Cleaner v6.2", "PC HelpSoft PC Cleaner"),
            ("BitCleaner", "BitCleaner"),
            ("Kasosala", "InstallCore"),
            ("MapsGalaxy Internet Explorer Toolbar", "Mindspark"),
            ("Web Bar", "WebBar"),
        ] {
            let r = all.registered(alias).unwrap();
            assert_eq!(r.label, label);
            assert_eq!(Hit::registered(r).product_id, r.id);
            assert!(r.markers.is_empty());
            assert!(Hit::installed(&r.label).candidate().is_none());
        }
        assert!(!all.registered("InstallCore").unwrap().hashes.is_empty());
        for s in [
            "Wave",
            "PC Cleaner",
            "Browser",
            "Toolbar",
            "Horizon",
            "Installer Setup",
        ] {
            assert!(all.registered(s).is_none());
        }
    }
    #[test]
    fn exact_names_only() {
        let active = rules();
        let r = Index::new(&active);
        assert!(r.registered("oNesTart").is_some());
        for s in [
            "OB",
            "Browser",
            "OneStart plugin",
            "PDFView",
            "PDFPrime",
            "WPS",
            "WPS Office Tools",
            "Kingsoft",
            "Shift",
        ] {
            assert!(r.registered(s).is_none());
        }
        assert!(Hit::installed("OneLaunch").candidate().is_none());
    }
    #[test]
    fn exact_inventory_name_is_pathless_and_independent_of_office() {
        let active = rules();
        let index = Index::new(&active);
        for name in ["Kingsoft Antivirus", " KINGSOFT ANTIVIRUS "] {
            let hit = index.registration(name).unwrap();
            assert_eq!(hit.product_id, crate::library::INVENTORY_ID);
            assert!(hit.kind().contains("PUA status unconfirmed"));
            assert!(hit.candidate().is_none() && hit.path().as_os_str().is_empty());
        }
        for name in [
            "Kingsoft",
            "Kingsoft Antivirus Plus",
            "Other Kingsoft Antivirus",
            "Kingsoft-Antivirus",
        ] {
            assert!(index.registration(name).is_none());
        }
        assert_eq!(
            index.registration("Kingsoft Office").unwrap().product_id,
            "wps-office"
        );
        assert!(
            !index
                .hardening()
                .any(|(id, _)| id == crate::library::INVENTORY_ID)
        );
    }
    #[test]
    fn kingsoft_inventory_never_grants_file_deletion() {
        let active = rules();
        let index = Index::new(&active);
        for name in ["WPS Office", "kingsoft office"] {
            let r = index.registered(name).unwrap();
            assert_eq!(r.id, "wps-office");
            assert!(Hit::registered(r).candidate().is_none());
            assert!(r.hashes.is_empty() && r.harden.is_empty());
            let mut bad = r.clone();
            bad.hashes.push("a".repeat(64));
            assert!(bad.validate().is_err());
            let mut bad = r.clone();
            bad.names.push("Kingsoft Antivirus".into());
            assert!(bad.validate().is_err());
        }
    }
    #[test]
    fn a_path_or_live_hash_cannot_authorize_deletion() {
        let mut r = rules();
        let root = fixture("folder");
        let p = root.join("OB");
        fs::create_dir(&p).unwrap();
        let f = p.join("OneBrowser.exe");
        let roots = std::slice::from_ref(&root);
        fs::write(&f, b"notes").unwrap();
        assert!(folders(&Index::new(&r), roots).0.is_empty());
        fs::write(&f, fake_pe()).unwrap();
        let hits = folders(&Index::new(&r), roots).0;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].label, "OneBrowser");
        assert!(hits[0].candidate().is_none());
        let hash = file_digest(File::open(&f).unwrap()).unwrap();
        r.iter_mut()
            .find(|r| r.label == "OneBrowser")
            .unwrap()
            .hashes
            .push(hash.clone());
        let untrusted = Index::new(&r);
        assert!(folders(&untrusted, roots).0[0].candidate().is_none());
        assert!(
            installers(&untrusted, &p, 2).unwrap().0[0]
                .candidate()
                .is_none()
        );
        let reviewed = Index::fixture(&r);
        let hit = folders(&reviewed, roots).0;
        assert_eq!(hit[0].candidate(), Some((f.as_path(), hash.as_str())));
        assert!(hit[0].kind().contains("SHA-256"));
        assert_eq!(hit[0].path(), f);
        let renamed = p.join("old-version.exe");
        fs::rename(&f, &renamed).unwrap();
        assert_eq!(
            folders(&reviewed, roots).0[0].candidate(),
            Some((renamed.as_path(), hash.as_str()))
        );
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn signed_files_require_exact_names_and_a_trusted_publisher_but_are_never_actions() {
        let root = fixture("publishers");
        let active = rules();
        let index = Index::fixture(&active);
        for label in ["PDFPrime", "ManualzPDF"] {
            let path = root.join(format!("{}.EXE", label.to_lowercase()));
            let rule = index.signed_rule(&path).unwrap();
            assert_eq!(rule.label, label);
            assert!(index.registered(label).is_none());
            assert!(
                index
                    .signed_rule(&root.join(format!("{label}Setup.exe")))
                    .is_none()
            );
            fs::write(&path, fake_pe()).unwrap();
            let (hit, n) = signed_binary(&index, rule, &path, true, |file, p, publisher| {
                assert_eq!(p, path);
                assert_eq!(publisher, rule.authenticode.as_ref().unwrap().publisher);
                let mut handle = file;
                assert_eq!(handle.stream_position().unwrap(), 0);
                Ok(true)
            })
            .unwrap();
            assert_eq!(n, 68);
            let hit = hit.unwrap();
            assert!(hit.candidate().is_none());
            assert!(
                hit.kind()
                    .contains(&file_digest(File::open(&path).unwrap()).unwrap())
            );
            assert!(
                signed_binary(&index, rule, &path, true, |_, _, _| Ok(false))
                    .unwrap()
                    .0
                    .is_none()
            );
            assert!(
                signed_binary(&index, rule, &path, false, |_, _, _| Err(io::Error::other(
                    "untrusted"
                )))
                .is_err()
            );
            assert!(
                signed_binary(
                    &index,
                    rule,
                    &root.join("other.exe"),
                    false,
                    |_, _, _| unreachable!()
                )
                .unwrap()
                .0
                .is_none()
            );
            fs::create_dir(root.join(label)).unwrap();
            fs::rename(&path, root.join(label).join(format!("{label}.exe"))).unwrap();
        }
        fs::create_dir(root.join("OB")).unwrap();
        fs::write(root.join("OB/OneBrowser.exe"), fake_pe()).unwrap();
        let (hits, notes, stats) = program_files(&index, std::slice::from_ref(&root), 2);
        assert!(hits.is_empty());
        assert_eq!(stats.files, 2);
        assert_eq!(notes.len(), 2);
        assert!(notes.iter().all(|note| note.contains("Authenticode")));
        let (hits, notes, stats) = folders_with_stats(&index, std::slice::from_ref(&root), 1);
        assert_eq!(stats.files, 3);
        assert_eq!(notes.len(), 2);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].label, "OneBrowser");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn signer_detection_cannot_hide_a_separate_approved_hash() {
        let root = fixture("signed-hash");
        let path = root.join("PDFPrime.exe");
        fs::write(&path, fake_pe()).unwrap();
        let hash = file_digest(File::open(&path).unwrap()).unwrap();
        let mut active = rules();
        active
            .iter_mut()
            .find(|r| r.label == "OneBrowser")
            .unwrap()
            .hashes
            .push(hash.clone());
        let index = Index::fixture(&active);
        let hit = installer(&index, &path).unwrap().0.unwrap();
        assert_eq!(hit.label, "OneBrowser");
        assert_eq!(hit.candidate(), Some((path.as_path(), hash.as_str())));
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn previous_hash_approval_never_grants_new_hardening() {
        let mut r = rules().into_iter().find(|r| r.id == "one-launch").unwrap();
        r.harden.clear();
        let mut changed = r.clone();
        changed.harden = vec!["Local/OneLaunch".into()];
        let active = [changed.clone()];
        let old = Index::build(&active, vec![r]);
        assert_eq!(old.hardening().count(), 0);
        assert_eq!(Index::build(&active, vec![]).hardening().count(), 0);
        let approved = Index::fixture(&active);
        assert_eq!(
            approved.hardening().collect::<Vec<_>>(),
            [("one-launch", "Local/OneLaunch")]
        );
        let mut edited = changed;
        edited.source.push_str("?amended");
        assert_eq!(Index::build(&active, vec![edited]).hardening().count(), 0);
    }

    #[test]
    fn approvals_are_bound_to_product_and_path() {
        let trusted = crate::catalog::approvals();
        for r in &trusted {
            let hash = &r.hashes[0];
            let path = Path::new(r.hash_filename.as_deref().unwrap_or("file.exe"));
            let index = Index::new(&trusted);
            assert!(index.approved(r, path, hash, None));
            assert!(!index.approved(r, path, hash, Some("Unrelated")));
            let mut other = r.clone();
            other.id.push_str("-copy");
            assert!(!index.approved(&other, path, hash, None));
        }
    }

    #[test]
    fn exact_hash_and_filename_restrictions() {
        let root = fixture("hash");
        let path = root.join("PDFView.exe");
        let other = root.join("renamed.exe");
        fs::write(&path, fake_pe()).unwrap();
        fs::write(&other, fake_pe()).unwrap();
        let mut r = rules();
        let hash = file_digest(File::open(&path).unwrap()).unwrap();
        r.iter_mut()
            .find(|r| r.label == "PDFView")
            .unwrap()
            .hashes
            .push(hash);
        let index = Index::fixture(&r);
        let h = installers(&index, &root, 2).unwrap().0;
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].candidate().unwrap().0, path);
        fs::write(&path, [fake_pe(), vec![1]].concat()).unwrap();
        assert!(installers(&index, &root, 2).unwrap().0.is_empty());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn retired_hash_is_inactive_and_large_batches_are_consistent() {
        let root = fixture("batch");
        let pe = fake_pe();
        for i in 0..133 {
            fs::write(root.join(format!("{i}.exe")), &pe).unwrap();
        }
        let current = rules();
        let mut pinned = current.clone();
        pinned
            .iter_mut()
            .find(|r| r.id == "one-browser")
            .unwrap()
            .hashes
            .push(format!("{:x}", Sha256::digest(&pe)));
        let retired = Index::build(&current, pinned.clone());
        assert!(installers(&retired, &root, 4).unwrap().0.is_empty());
        let index = Index::fixture(&pinned);
        let matches = |limit| {
            let (hits, skipped, stats) =
                installers_with_stats(&index, &root, limit, false).unwrap();
            assert_eq!(stats.files, 133);
            assert_eq!(stats.bytes_hashed, 133 * pe.len() as u64);
            assert!(skipped.is_empty(), "{skipped:?}");
            assert_eq!(hits.len(), 133);
            hits.into_iter()
                .map(|h| h.candidate().unwrap().0.to_owned())
                .collect::<HashSet<_>>()
        };
        assert_eq!(matches(1), matches(4));
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn ordered_discovery_counts_complete_hashes_and_deduplicates_markers() {
        let root = fixture("app-batches");
        let dir = root.join("OB");
        fs::create_dir(&dir).unwrap();
        let pe = fake_pe();
        let mut rule = rules().into_iter().find(|r| r.id == "one-browser").unwrap();
        rule.folders = vec!["OB".into()];
        rule.markers = (0..17).map(|i| format!("item-{i}.exe")).collect();
        rule.hashes = vec![format!("{:x}", Sha256::digest(&pe))];
        for marker in &rule.markers {
            fs::write(dir.join(marker), &pe).unwrap();
        }
        // These two EXEs reach PE validation. Only one reaches a complete hash.
        fs::write(dir.join("invalid.exe"), [0; 68]).unwrap();
        fs::write(dir.join("other.exe"), [pe.clone(), vec![1]].concat()).unwrap();
        fs::write(dir.join("document.txt"), &pe).unwrap();
        let index = Index::fixture(std::slice::from_ref(&rule));
        let expected = Stats {
            files: 19,
            bytes_hashed: 17 * pe.len() as u64 + 69,
        };
        for workers in [1, 2, 4] {
            let (hits, skipped, stats) =
                folders_with_stats(&index, std::slice::from_ref(&root), workers);
            assert_eq!(skipped.len(), 1);
            assert!(skipped[0].contains("invalid.exe") && skipped[0].contains("not a Windows PE"));
            assert_eq!(stats, expected);
            assert_eq!(hits.len(), rule.markers.len());
            for (hit, name) in hits.iter().zip(&rule.markers) {
                assert_eq!(hit.product_id, rule.id);
                assert_eq!(hit.candidate().unwrap().0, dir.join(name));
            }
            let (hits, skipped, stats) =
                installers_with_stats(&index, &dir, workers, false).unwrap();
            assert_eq!(skipped.len(), 1);
            assert!(skipped[0].contains("invalid.exe") && skipped[0].contains("not a Windows PE"));
            assert_eq!(stats, expected);
            assert_eq!(hits.len(), 17);
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn signatures_across_read_boundaries_hash_the_whole_file() {
        let root = fixture("offset");
        let path = root.join("late-header.exe");
        for at in [64usize, 4094, 256 * 1024 - 2, 256 * 1024 + 57] {
            let mut data = vec![47; at + 65540];
            data[..2].copy_from_slice(b"MZ");
            data[60..64].copy_from_slice(&(at as u32).to_le_bytes());
            data[at..at + 4].copy_from_slice(b"PE\0\0");
            fs::write(&path, &data).unwrap();
            let (digest, n) = binary(&path, true).unwrap().unwrap();
            assert_eq!(n, data.len() as u64);
            assert_eq!(hex_digest(digest), format!("{:x}", Sha256::digest(&data)));
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn nested_exes_report_the_exact_path_and_keep_scanning_after_a_skip() {
        let root = fixture("recursive");
        let dir = root.join("one").join("two");
        fs::create_dir_all(&dir).unwrap();
        let bad = dir.join("not-a-program.exe");
        let good = dir.join("setup.ExE");
        fs::write(&bad, b"just text").unwrap();
        fs::write(&good, fake_pe()).unwrap();
        let mut rules = rules();
        let digest = format!("{:x}", Sha256::digest(fake_pe()));
        rules
            .iter_mut()
            .find(|r| r.id == "one-browser")
            .unwrap()
            .hashes
            .push(digest.clone());
        let index = Index::fixture(&rules);
        for workers in [1, 4] {
            let (hits, skips, stats) = installers_with_stats(&index, &root, workers, true).unwrap();
            assert_eq!(
                skips,
                vec![format!(
                    "SKIPPED | {} | not a Windows PE executable",
                    bad.display()
                )]
            );
            assert_eq!(stats.files, 2);
            assert_eq!(stats.bytes_hashed, 68);
            assert_eq!(hits.len(), 1);
            assert_eq!(hits[0].candidate(), Some((good.as_path(), digest.as_str())));
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn alias_targets_must_be_the_exact_sibling() {
        let expected = Path::new(r"C:\Profiles\Example\Music");
        for path in [
            r"C:\Profiles\Example\Music",
            r"\\?\C:\profiles\example\MUSIC",
        ] {
            assert!(same_media_target(Path::new(path), expected));
        }
        for path in [
            r"D:\Profiles\Example\Music",
            r"C:\Profiles\Other\Music",
            r"C:\Profiles\Example\Videos",
            r"C:\Profiles\Example\Music\More",
            r"..\Music",
            r"\\host\share\Music",
            r"C:\Profiles\Example\Documents\..\Music",
        ] {
            assert!(!same_media_target(Path::new(path), expected));
        }
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires an isolated NTFS fixture with Windows junctions"]
    fn documents_junctions_are_never_followed_or_double_counted() {
        let home = PathBuf::from(std::env::var_os("PUA_JUNCTION_FIXTURE").unwrap());
        let docs = home.join("Documents");
        let index = Index::fixture(&[]);
        let (hits, notes, stats) = installers_with_stats(&index, &docs, 2, true).unwrap();
        assert!(hits.is_empty());
        assert_eq!(stats.files, 0, "followed a junction");
        assert!(notes.is_empty(), "{notes:?}");
        for name in ["Music", "Pictures", "Videos"] {
            let (_, notes, stats) =
                installers_with_stats(&index, &home.join(name), 2, true).unwrap();
            assert!(notes.is_empty(), "{notes:?}");
            assert_eq!(stats.files, 1);
        }
        let other = home.join("Other").join("Documents");
        let (_, notes, stats) = installers_with_stats(&index, &other, 2, true).unwrap();
        assert_eq!(stats.files, 0);
        assert_eq!(notes.len(), 5, "{notes:?}");
        for path in [
            "My Music",
            "Mes images",
            "My Videos",
            "Custom",
            r"Nested\Ma musique",
        ] {
            assert!(
                notes
                    .iter()
                    .any(|note| note
                        .starts_with(&format!("SKIPPED | {} |", other.join(path).display()))),
                "{notes:?}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn exclusive_lock_reports_the_path_and_windows_reason() {
        use std::os::windows::fs::OpenOptionsExt;
        let root = fixture("busy");
        let path = root.join("busy.exe");
        fs::write(&path, fake_pe()).unwrap();
        let lock = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&path)
            .unwrap();
        let index = Index::fixture(&[]);
        let (hits, skips, stats) = installers_with_stats(&index, &root, 2, true).unwrap();
        assert!(hits.is_empty() && stats.bytes_hashed == 0);
        assert_eq!(skips.len(), 1);
        assert!(
            skips[0].contains(&path.display().to_string())
                && skips[0].contains("sharing violation")
                && skips[0].contains("retries exhausted (2)"),
            "{skips:?}"
        );
        drop(lock);
        assert_eq!(
            installers_with_stats(&index, &root, 2, true)
                .unwrap()
                .2
                .bytes_hashed,
            68
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn do_not_descend_into_redirected_subdirectories() {
        let root = fixture("linked-downloads");
        let link = root.join("loop");
        std::os::unix::fs::symlink(&root, &link).unwrap();
        let (hits, skips, stats) =
            installers_with_stats(&Index::fixture(&[]), &root, 2, true).unwrap();
        assert!(hits.is_empty() && stats.files == 0);
        assert_eq!(
            skips,
            vec![format!("SKIPPED | {} | symbolic link", link.display())]
        );
        fs::remove_file(link).unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn large_files_are_streamed_past_the_old_limit() {
        let root = fixture("size");
        let dir = root.join("OB");
        fs::create_dir(&dir).unwrap();
        let path = dir.join("OneBrowser.exe");
        fs::write(&path, fake_pe()).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len((256 << 20) + 1)
            .unwrap();
        let r = rules();
        let index = Index::new(&r);
        let (hits, skipped, stats) = installers_with_stats(&index, &root, 2, true).unwrap();
        assert_eq!(stats.files, 1);
        assert!(skipped.is_empty() && hits.is_empty());
        assert_eq!(stats.bytes_hashed, (256 << 20) + 1);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn installer_hashing_benchmark() {
        if std::env::var_os("PUA_BENCH").is_none() {
            return;
        }
        let root = fixture("benchmark");
        let mut bytes = fake_pe();
        bytes.resize(4 * 1024 * 1024, 23);
        for i in 0..24 {
            bytes[68] = i;
            fs::write(root.join(format!("case-{i}.exe")), &bytes).unwrap();
        }
        let rules = rules();
        let index = Index::new(&rules);
        for workers in [
            1,
            crate::work::limit(),
            crate::work::limit(),
            1,
            1,
            crate::work::limit(),
        ] {
            let start = std::time::Instant::now();
            let (found, skipped) = installers(&index, &root, workers).unwrap();
            assert!(found.is_empty() && skipped == 0);
            println!(
                "96 MiB | workers={workers} | elapsed_ms={}",
                start.elapsed().as_millis()
            );
        }
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn small_file_discovery_benchmark() {
        if std::env::var_os("PUA_BENCH").is_none() {
            return;
        }
        let root = fixture("small-benchmark");
        let dir = root.join("OB");
        fs::create_dir(&dir).unwrap();
        let mut bytes = fake_pe();
        bytes.resize(16 * 1024, 17);
        for i in 0..512 {
            fs::write(dir.join(format!("case-{i}.exe")), &bytes).unwrap();
        }
        let rules = rules();
        let index = Index::new(&rules);
        for workers in [1, crate::work::limit(), crate::work::limit(), 1] {
            for app in [true, false] {
                let start = std::time::Instant::now();
                let (hits, skipped, stats) = if app {
                    folders_with_stats(&index, std::slice::from_ref(&root), workers)
                } else {
                    installers_with_stats(&index, &dir, workers, false).unwrap()
                };
                assert!(hits.is_empty() && skipped.is_empty());
                assert_eq!(stats.files, 512);
                assert_eq!(stats.bytes_hashed, 512 * bytes.len() as u64);
                println!(
                    "512 x 16 KiB | appdata={app} | workers={workers} | elapsed_us={}",
                    start.elapsed().as_micros()
                );
            }
        }
        fs::remove_dir_all(root).unwrap();
    }
    #[cfg(unix)]
    #[test]
    fn refuses_linked_folders() {
        let root = fixture("symlink");
        let other = root.join("Other");
        fs::create_dir(&other).unwrap();
        fs::write(other.join("OneBrowser.exe"), fake_pe()).unwrap();
        std::os::unix::fs::symlink(&other, root.join("OB")).unwrap();
        assert!(
            folders(&Index::new(&rules()), std::slice::from_ref(&root))
                .0
                .is_empty()
        );
        assert!(!ordinary(&root.join("OB/OneBrowser.exe")));
        fs::remove_file(root.join("OB")).unwrap();
        fs::remove_file(other.join("OneBrowser.exe")).unwrap();
        fs::remove_dir(other).unwrap();
        fs::remove_dir(root).unwrap();
    }
}
