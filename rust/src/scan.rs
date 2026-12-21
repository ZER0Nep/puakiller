use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};

const MAX_INSTALLER: u64 = 256 << 20;
const MAX_BATCH: u64 = 2 << 30;
const MAX_EXES: usize = 4096;

pub use crate::library::Rule;

#[cfg(test)]
pub fn rules() -> Vec<Rule> {
    crate::catalog::embedded().entries
}

// The offline release carries its own approvals. Online approvals are exact
// rules from the verified catalog, or an empty list if verification failed.
pub struct Index<'a> {
    active: &'a [Rule],
    reviewed: Vec<Rule>,
    names: HashMap<String, usize>,
    hashes: HashMap<&'a str, Vec<usize>>,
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
        let mut hashes = HashMap::<&str, Vec<usize>>::new();
        for (i, rule) in active.iter().enumerate() {
            for name in &rule.names {
                names.entry(name.to_ascii_lowercase()).or_insert(i);
            }
            for hash in &rule.hashes {
                hashes.entry(hash).or_default().push(i);
            }
        }
        Self {
            active,
            reviewed,
            names,
            hashes,
        }
    }
    #[cfg(test)]
    pub fn fixture(active: &'a [Rule]) -> Self {
        Self::build(active, active.to_vec())
    }
    pub fn registered(&self, name: &str) -> Option<&'a Rule> {
        self.names
            .get(&name.trim().to_ascii_lowercase())
            .map(|&i| &self.active[i])
    }
    fn approved(&self, rule: &Rule, path: &Path, hash: &str, folder: Option<&str>) -> bool {
        self.reviewed.iter().any(|base| {
            base.id == rule.id
                && base.label == rule.label
                && folder.is_none_or(|dir| base.folders.iter().any(|d| d.eq_ignore_ascii_case(dir)))
                && base.hashes.iter().any(|h| h == hash)
                && filename_matches(base, path)
        })
    }
}
fn filename_matches(rule: &Rule, path: &Path) -> bool {
    rule.hash_filename.as_deref().is_none_or(|name| {
        path.file_name()
            .is_some_and(|s| s.eq_ignore_ascii_case(std::ffi::OsStr::new(name)))
    })
}

pub fn ordinary(path: &Path) -> bool {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return false;
    }
    #[cfg(windows)]
    if !matches!(path.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), std::path::Prefix::Disk(_)))
    {
        return false;
    }
    // Never pass through a junction, symlink or cloud placeholder.
    for p in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
        let Ok(m) = fs::symlink_metadata(p) else {
            return false;
        };
        if m.is_symlink() {
            return false;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if m.file_attributes() & (0x400 | 0x1000) != 0 {
                return false;
            }
        }
    }
    true
}

// Use one handle for discovery. The action phase will independently verify the
// exact object again under a write/delete exclusion lock.
fn binary(path: &Path) -> io::Result<Option<File>> {
    if !ordinary(path) {
        return Err(io::Error::other("Unavailable or redirected executable"));
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0);
    }
    let mut f = options.open(path)?;
    let m = f.metadata()?;
    if !m.is_file() || m.is_symlink() || m.len() < 68 {
        return Ok(None);
    }
    let mut dos = [0; 64];
    f.read_exact(&mut dos)?;
    if &dos[..2] != b"MZ" {
        return Ok(None);
    }
    let off = u32::from_le_bytes(dos[60..64].try_into().unwrap()) as u64;
    if off < 64 || off + 4 > m.len() {
        return Ok(None);
    }
    let mut sig = [0; 4];
    f.seek(SeekFrom::Start(off))?;
    f.read_exact(&mut sig)?;
    if &sig != b"PE\0\0" {
        return Ok(None);
    }
    f.rewind()?;
    Ok(Some(f))
}

// A worker reuses only its read buffer, never a previous digest or file handle.
// The cleanup phase still hashes the exclusively locked file independently.
thread_local! {
    static READ_BUFFER: RefCell<Vec<u8>> = RefCell::new(vec![0; 128 * 1024]);
}

pub fn file_digest(file: File) -> io::Result<String> {
    digest_with_size(file).map(|(hash, _)| hash)
}

fn digest_with_size(file: File) -> io::Result<(String, u64)> {
    if file.metadata()?.len() > MAX_INSTALLER {
        return Err(io::Error::other("File is too large"));
    }
    let mut file = file.take(MAX_INSTALLER + 1);
    let mut h = Sha256::new();
    let mut total = 0;
    READ_BUFFER.with_borrow_mut(|buf| {
        loop {
            let n = file.read(buf)?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > MAX_INSTALLER {
                return Err(io::Error::other("File is too large"));
            }
            h.update(&buf[..n]);
        }
        Ok((format!("{:x}", h.finalize()), total))
    })
}

#[derive(Clone, Debug)]
enum Evidence {
    Installed,
    Advisory,
    UnapprovedHash,
    Leftover(String),
    Installer(String),
}
#[derive(Clone, Debug)]
pub struct Hit {
    pub product_id: String,
    pub label: String,
    path: PathBuf,
    evidence: Evidence,
}
impl Hit {
    pub fn registered(rule: &Rule) -> Self {
        Self {
            product_id: rule.id.clone(),
            label: rule.label.clone(),
            path: PathBuf::new(),
            evidence: Evidence::Installed,
        }
    }
    #[cfg(test)]
    pub fn installed(label: &str) -> Self {
        Self::registered(rules().iter().find(|r| r.label == label).unwrap())
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn kind(&self) -> &'static str {
        match &self.evidence {
            Evidence::Installed => "Listed in Windows Installed apps",
            Evidence::Advisory => "App path only, review required",
            Evidence::UnapprovedHash => "Live indicator only, review required",
            Evidence::Leftover(_) => "AppData executable matched SHA-256",
            Evidence::Installer(_) => "Downloads executable matched SHA-256",
        }
    }
    pub fn candidate(&self) -> Option<(&Path, &str)> {
        match &self.evidence {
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

type Inspection = io::Result<(Option<Hit>, u64)>;

fn discover<T: Send>(
    workers: usize,
    batch_size: usize,
    inspect: impl Fn(T) -> Inspection + Sync,
    visit: impl FnOnce(&mut dyn FnMut(T)) -> (usize, usize),
) -> (Vec<Hit>, usize, Stats) {
    let mut hits = Vec::new();
    let mut errors = 0;
    let mut bytes_hashed = 0;
    let (files, skipped) = crate::work::ordered(
        workers,
        batch_size,
        inspect,
        |result| match result {
            Ok((hit, bytes)) => {
                bytes_hashed += bytes;
                hits.extend(hit);
            }
            Err(_) => errors += 1,
        },
        visit,
    );
    (
        hits,
        skipped + errors,
        Stats {
            files,
            bytes_hashed,
        },
    )
}

struct AppFile<'a> {
    rule: &'a Rule,
    folder: &'a str,
    path: PathBuf,
    marker: bool,
    file: Option<File>,
}

fn inspect_app(index: &Index<'_>, job: AppFile<'_>) -> Inspection {
    let AppFile {
        rule,
        folder,
        path,
        marker,
        file,
    } = job;
    let mut evidence = Evidence::Advisory;
    let mut bytes = 0;
    if let Some(file) = file {
        let (hash, count) = digest_with_size(file)?;
        bytes = count;
        if rule.hashes.contains(&hash) && filename_matches(rule, &path) {
            evidence = if index.approved(rule, &path, &hash, Some(folder)) {
                Evidence::Leftover(hash)
            } else {
                Evidence::UnapprovedHash
            };
        }
    }
    let hit = (marker || !matches!(evidence, Evidence::Advisory)).then(|| Hit {
        product_id: rule.id.clone(),
        label: rule.label.clone(),
        path,
        evidence,
    });
    Ok((hit, bytes))
}

#[cfg(test)]
pub fn folders(index: &Index<'_>, roots: &[PathBuf]) -> (Vec<Hit>, usize) {
    let (hits, skipped, _) = folders_with_stats(index, roots, 1);
    (hits, skipped)
}

pub fn folders_with_stats(
    index: &Index<'_>,
    roots: &[PathBuf],
    workers: usize,
) -> (Vec<Hit>, usize, Stats) {
    // At most eight open files per batch, one on the serial path. Admission
    // stays in discovery order so scheduling cannot change the byte budget.
    let batch_size = if workers <= 1 { 1 } else { workers.min(4) * 2 };
    discover(
        workers,
        batch_size,
        |job| inspect_app(index, job),
        |submit| visit_folders(index, roots, submit),
    )
}

// One level under a known app directory, plus the specific nested paths in the
// rules. No recursive search or directory removal. A name match is advisory.
fn visit_folders<'a>(
    index: &Index<'a>,
    roots: &[PathBuf],
    submit: &mut dyn FnMut(AppFile<'a>),
) -> (usize, usize) {
    let mut files = 0;
    let mut skipped = 0;
    let mut left = MAX_BATCH;
    let mut extras = MAX_EXES;
    let mut seen = HashSet::new();
    for root in roots {
        if !ordinary(root) {
            continue;
        }
        for r in index.active {
            if r.markers.is_empty() && r.hashes.is_empty() {
                continue;
            }
            for folder in &r.folders {
                let dir = root.join(folder.replace('/', std::path::MAIN_SEPARATOR_STR));
                // Most folders are absent. Avoid walking all ancestors for every miss.
                match fs::symlink_metadata(&dir) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    Ok(m) if m.is_dir() && ordinary(&dir) => {}
                    _ => {
                        skipped += 1;
                        continue;
                    }
                }
                let mut candidates = Vec::new();
                for name in &r.markers {
                    let path = dir.join(name.replace('/', std::path::MAIN_SEPARATOR_STR));
                    match fs::symlink_metadata(&path) {
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                        Ok(m) if m.is_file() => candidates.push((path, true)),
                        _ => skipped += 1,
                    }
                }
                // A leftover may have a different filename than the main app.
                // Only consider additional EXEs in a built-in product directory.
                if !r.hashes.is_empty()
                    && index
                        .reviewed
                        .iter()
                        .any(|b| b.id == r.id && b.label == r.label && b.folders.contains(folder))
                {
                    match fs::read_dir(&dir) {
                        Ok(entries) => {
                            for entry in entries {
                                let Ok(entry) = entry else {
                                    skipped += 1;
                                    continue;
                                };
                                let path = entry.path();
                                if exe(&path) && filename_matches(r, &path) {
                                    if extras == 0 {
                                        skipped += 1;
                                        continue;
                                    }
                                    extras -= 1;
                                    candidates.push((path, false));
                                }
                            }
                        }
                        Err(_) => skipped += 1,
                    }
                }
                for (path, marker) in candidates {
                    if !seen.insert((r.label.as_str(), path.as_os_str().to_ascii_lowercase())) {
                        continue;
                    }
                    files += 1;
                    let file = match binary(&path) {
                        Ok(Some(file)) => file,
                        Ok(None) => continue,
                        Err(_) => {
                            skipped += 1;
                            continue;
                        }
                    };
                    let file = if r.hashes.is_empty() {
                        None
                    } else {
                        let Ok(meta) = file.metadata() else {
                            skipped += 1;
                            continue;
                        };
                        if meta.len() > MAX_INSTALLER.min(left) {
                            skipped += 1;
                            continue;
                        }
                        left -= meta.len();
                        Some(file)
                    };
                    submit(AppFile {
                        rule: r,
                        folder,
                        path,
                        marker,
                        file,
                    });
                }
            }
        }
    }
    (files, skipped)
}

fn exe(path: &Path) -> bool {
    path.extension()
        .is_some_and(|s| s.eq_ignore_ascii_case("exe"))
}

fn installer(index: &Index<'_>, path: &Path) -> Inspection {
    let Some(file) = binary(path)? else {
        return Ok((None, 0));
    };
    let (hash, bytes) = digest_with_size(file)?;
    let Some(ids) = index.hashes.get(hash.as_str()) else {
        return Ok((None, bytes));
    };
    let mut advisory = None;
    for &i in ids {
        let rule = &index.active[i];
        if !filename_matches(rule, path) {
            continue;
        }
        if index.approved(rule, path, &hash, None) {
            let hit = Hit {
                product_id: rule.id.clone(),
                label: rule.label.clone(),
                path: path.to_owned(),
                evidence: Evidence::Installer(hash),
            };
            return Ok((Some(hit), bytes));
        }
        advisory = Some(Hit {
            product_id: rule.id.clone(),
            label: rule.label.clone(),
            path: path.to_owned(),
            evidence: Evidence::UnapprovedHash,
        });
    }
    Ok((advisory, bytes))
}

#[cfg(test)]
pub fn installers(index: &Index<'_>, root: &Path, workers: usize) -> io::Result<(Vec<Hit>, usize)> {
    let (hits, skipped, _) = installers_with_stats(index, root, workers)?;
    Ok((hits, skipped))
}

pub fn installers_with_stats(
    index: &Index<'_>,
    root: &Path,
    workers: usize,
) -> io::Result<(Vec<Hit>, usize, Stats)> {
    if !ordinary(root) {
        return Err(io::Error::other("Downloads is unavailable or redirected."));
    }
    let entries = fs::read_dir(root)?;
    Ok(discover(
        workers,
        128,
        |path: PathBuf| installer(index, &path),
        |submit| visit_downloads(entries, submit),
    ))
}

fn visit_downloads(entries: fs::ReadDir, submit: &mut dyn FnMut(PathBuf)) -> (usize, usize) {
    let mut skipped = 0;
    let mut left = MAX_BATCH;
    let mut remaining = MAX_EXES;
    for entry in entries {
        let Ok(entry) = entry else {
            skipped += 1;
            continue;
        };
        let path = entry.path();
        if !exe(&path) {
            continue;
        }
        let Ok(m) = entry.metadata() else {
            skipped += 1;
            continue;
        };
        if m.is_symlink() || m.len() > MAX_INSTALLER.min(left) || remaining == 0 {
            skipped += 1;
            continue;
        }
        if !m.is_file() || m.len() < 68 {
            continue;
        }
        left -= m.len();
        remaining -= 1;
        submit(path);
    }
    (MAX_EXES - remaining, skipped)
}

#[cfg(test)]
mod tests {
    use super::*;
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
            "WPS Office",
            "Kingsoft Antivirus",
            "Shift",
        ] {
            assert!(r.registered(s).is_none());
        }
        assert!(Hit::installed("OneLaunch").candidate().is_none());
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
            let (hits, skipped, stats) = installers_with_stats(&index, &root, limit).unwrap();
            assert_eq!(stats.files, 133);
            assert_eq!(stats.bytes_hashed, 133 * pe.len() as u64);
            assert_eq!(skipped, 0);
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
            assert_eq!(skipped, 0);
            assert_eq!(stats, expected);
            assert_eq!(hits.len(), rule.markers.len());
            for (hit, name) in hits.iter().zip(&rule.markers) {
                assert_eq!(hit.product_id, rule.id);
                assert_eq!(hit.candidate().unwrap().0, dir.join(name));
            }
            let (hits, skipped, stats) = installers_with_stats(&index, &dir, workers).unwrap();
            assert_eq!(skipped, 0);
            assert_eq!(stats, expected);
            assert_eq!(hits.len(), 17);
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn oversized_files_are_skipped_before_hashing() {
        let root = fixture("size");
        let dir = root.join("OB");
        fs::create_dir(&dir).unwrap();
        let path = dir.join("OneBrowser.exe");
        fs::write(&path, fake_pe()).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(MAX_INSTALLER + 1)
            .unwrap();
        let r = rules();
        let index = Index::new(&r);
        let (_, skipped, stats) = folders_with_stats(&index, std::slice::from_ref(&root), 4);
        assert_eq!(skipped, 1);
        assert_eq!(stats.files, 1);
        assert_eq!(stats.bytes_hashed, 0);
        let (_, skipped, stats) = installers_with_stats(&index, &dir, 2).unwrap();
        assert_eq!(skipped, 1);
        assert_eq!(stats, Stats::default());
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
                    installers_with_stats(&index, &dir, workers).unwrap()
                };
                assert!(hits.is_empty() && skipped == 0);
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
