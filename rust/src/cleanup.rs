//! Journaled, hash-confirmed file cleanup with one log writer.
use crate::scan::{self, Hit};
use crate::session;
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
use std::path::{Path, PathBuf};
use windows::Win32::{
    Foundation::HANDLE, Storage::FileSystem::*, System::SystemInformation::GetLocalTime,
};

fn timestamp() -> String {
    let t = unsafe { GetLocalTime() };
    format!(
        "{:04}-{:02}-{:02}_{:02}-{:02}-{:02}-{:03}",
        t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond, t.wMilliseconds
    )
}

fn check_directory(path: &Path) -> io::Result<()> {
    if path.is_dir() && scan::ordinary(path) {
        Ok(())
    } else {
        Err(io::Error::other("Unsafe or redirected working directory"))
    }
}

fn directory(parent: &Path, name: &str) -> io::Result<PathBuf> {
    check_directory(parent)?;
    let path = parent.join(name);
    match fs::create_dir(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    check_directory(&path)?;
    Ok(path)
}

#[derive(Default)]
struct Totals {
    removed: usize,
    review: usize,
    skipped: usize,
    failed: usize,
}

#[derive(Default)]
pub struct Report {
    pub scope: String,
    pub notes: Vec<String>,
    pub hits: Vec<Hit>,
    pub skipped: usize,
    pub scan: scan::Stats,
}
struct Action<'a> {
    owner: usize,
    product_id: &'a str,
    path: &'a Path,
    hash: &'a str,
    description: String,
}

pub struct Run {
    totals: Totals,
    scan: scan::Stats,
    // Product IDs span profiles and batches. Several files can belong to one product.
    products_found: HashSet<String>,
    products_with_removals: HashSet<String>,
    #[cfg(feature = "online")]
    base: PathBuf,
    log: File,
    current_exe: PathBuf,
    started: std::time::Instant,
}
impl Run {
    pub fn start(local: &Path) -> io::Result<Self> {
        Self::open(directory(local, "PUA-Killer")?, "current profile")
    }
    pub fn machine(parent: &Path) -> io::Result<Self> {
        Self::open(
            session::machine_directory(parent)?,
            "SYSTEM | all user profiles",
        )
    }
    fn open(base: PathBuf, mode: &str) -> io::Result<Self> {
        let logs = directory(&base, "Logs")?;
        let path = logs.join(format!("{}-{}.log", timestamp(), std::process::id()));
        let log = OpenOptions::new()
            .create_new(true)
            .write(true)
            .share_mode(FILE_SHARE_READ.0)
            .open(&path)?;
        let mut run = Self {
            #[cfg(feature = "online")]
            base,
            log,
            totals: Totals::default(),
            scan: scan::Stats::default(),
            products_found: HashSet::new(),
            products_with_removals: HashSet::new(),
            current_exe: std::env::current_exe()?.canonicalize()?,
            started: std::time::Instant::now(),
        };
        run.note(&format!(
            "START | PUA Killer {} | {mode} | permanent removal | log={}",
            env!("PUA_RELEASE"),
            path.display()
        ))?;
        run.log.sync_data()?;
        Ok(run)
    }

    #[cfg(feature = "online")]
    pub fn base(&self) -> &Path {
        &self.base
    }

    pub fn note(&mut self, message: &str) -> io::Result<()> {
        let clean = message.replace(
            |c: char| c.is_control() || matches!(c,'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{2069}'),
            " ",
        );
        let line = format!("{} | {clean}", timestamp());
        writeln!(self.log, "{line}")?;
        session::emit(&line);
        Ok(())
    }

    // One coordinator writes the log. At most two independent approvals are
    // outstanding, and both must be on disk before either file can be touched.
    pub fn process(&mut self, reports: &[Report], workers: usize) -> io::Result<()> {
        let mut totals: Vec<_> = reports
            .iter()
            .map(|r| Totals {
                skipped: r.skipped,
                ..Default::default()
            })
            .collect();
        let mut seen = HashSet::new();
        let mut jobs = Vec::new();
        for (owner, report) in reports.iter().enumerate() {
            for msg in &report.notes {
                self.note(&format!("{msg} | {}", report.scope))?;
            }
            for hit in &report.hits {
                self.products_found.insert(hit.product_id.clone());
                let Some((path, hash)) = hit.candidate() else {
                    totals[owner].review += 1;
                    self.note(&format!(
                        "REVIEW ONLY | {} | {} | {} | {}",
                        hit.label,
                        hit.kind(),
                        hit.path().display(),
                        report.scope
                    ))?;
                    continue;
                };
                if !seen.insert(path.as_os_str().to_ascii_lowercase()) {
                    continue;
                }
                let description = format!(
                    "{} | {} | {} | SHA256={hash}",
                    hit.label,
                    hit.kind(),
                    path.display()
                );
                jobs.push(Action {
                    owner,
                    product_id: &hit.product_id,
                    path,
                    hash,
                    description,
                });
            }
        }
        let limit = workers.clamp(1, 2);
        for batch in jobs.chunks(limit) {
            for job in batch {
                self.note(&format!("PENDING | {}", job.description))?;
            }
            self.log.sync_data()?;
            let results =
                crate::work::map(batch, limit, |job| remove_verified(job, &self.current_exe));
            for (job, result) in batch.iter().zip(results) {
                let counts = &mut totals[job.owner];
                let description = &job.description;
                match result {
                    Ok(()) => {
                        counts.removed += 1;
                        self.products_with_removals
                            .insert(job.product_id.to_owned());
                        self.note(&format!("REMOVED | {description}"))?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                        counts.skipped += 1;
                        self.note(&format!("SKIPPED | {description} | {e}"))?;
                    }
                    Err(e) => {
                        counts.failed += 1;
                        self.note(&format!("FAILED | {description} | {e}"))?;
                    }
                }
            }
            self.log.sync_data()?;
        }
        for (report, counts) in reports.iter().zip(totals) {
            let Totals {
                removed,
                review,
                skipped,
                failed,
            } = counts;
            self.totals.removed += removed;
            self.totals.review += review;
            self.totals.failed += failed;
            self.totals.skipped += skipped;
            self.scan.files += report.scan.files;
            self.scan.bytes_hashed += report.scan.bytes_hashed;
            self.note(&format!(
                "RESULT | {} | removed={removed} | review={review} | skipped={skipped} | failed={failed} \
                 | files_scanned={} | bytes_hashed={}",
                report.scope, report.scan.files, report.scan.bytes_hashed
            ))?;
        }
        Ok(())
    }
    pub fn finish(
        mut self,
        active_rules: usize,
        profiles_scanned: usize,
        unavailable: usize,
    ) -> io::Result<u8> {
        self.totals.skipped += unavailable;
        let Totals {
            removed,
            review,
            skipped,
            failed,
        } = self.totals;
        self.note(&format!(
            "DEBUG | active_rules={active_rules} | profiles_scanned={profiles_scanned} \
             | files_scanned={} | bytes_hashed={} | products_found={} | products_with_removals={}",
            self.scan.files,
            self.scan.bytes_hashed,
            self.products_found.len(),
            self.products_with_removals.len()
        ))?;
        self.note(&format!("DONE | removed={removed} | review={review} | skipped={skipped} | failed={failed} | elapsed_ms={}",self.started.elapsed().as_millis()))?;
        self.log.sync_data()?;
        Ok(u8::from(failed > 0 || skipped > 0))
    }
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}
fn remove_verified(job: &Action<'_>, this_exe: &Path) -> io::Result<()> {
    let src = job.path;
    if !scan::ordinary(src)
        || !session::fixed_disk(src)
        || !src
            .extension()
            .is_some_and(|s| s.eq_ignore_ascii_case("exe"))
        || src
            .canonicalize()?
            .as_os_str()
            .eq_ignore_ascii_case(this_exe.as_os_str())
    {
        return Err(invalid("Unsafe path or running cleaner"));
    }
    // Open exclusively. Never follow a final reparse point or modify ACLs.
    let f = OpenOptions::new()
        .access_mode(FILE_GENERIC_READ.0 | DELETE.0)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(src)?;
    let handle = HANDLE(f.as_raw_handle());
    let mut resolved = vec![0u16; 32768];
    let len =
        unsafe { GetFinalPathNameByHandleW(handle, &mut resolved, FILE_NAME_NORMALIZED) } as usize;
    if len == 0 || len >= resolved.len() {
        return Err(invalid("Cannot verify opened file path"));
    }
    let actual = String::from_utf16(&resolved[..len]).map_err(io::Error::other)?;
    if !actual.strip_prefix(r"\\?\").is_some_and(|p| {
        src.as_os_str()
            .eq_ignore_ascii_case(std::ffi::OsStr::new(p))
    }) {
        return Err(invalid("Path redirected during verification"));
    }
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(handle, &mut info) }.map_err(io::Error::other)?;
    if info.nNumberOfLinks != 1
        || info.dwFileAttributes
            & (FILE_ATTRIBUTE_DIRECTORY.0
                | FILE_ATTRIBUTE_REPARSE_POINT.0
                | FILE_ATTRIBUTE_READONLY.0
                | FILE_ATTRIBUTE_SYSTEM.0
                | FILE_ATTRIBUTE_OFFLINE.0)
            != 0
        || scan::file_digest(f.try_clone()?)? != job.hash
        || !scan::ordinary(src)
    {
        return Err(invalid("File changed, linked, protected or unavailable"));
    }
    // FileDispositionInfo targets the same exclusive handle as the final hash.
    // Standard Windows deletion only, with no overwrite, forced unlock or reboot action.
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
    unsafe {
        SetFileInformationByHandle(
            handle,
            FileDispositionInfo,
            (&raw const disposition).cast(),
            std::mem::size_of_val(&disposition) as u32,
        )
    }
    .map_err(io::Error::other)?;
    drop(f);
    match fs::symlink_metadata(src) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(io::Error::other("Could not confirm removal after close")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(case: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "pua-test-{}-{}-{}",
            std::process::id(),
            case,
            timestamp()
        ));
        fs::create_dir(&p).unwrap();
        p
    }
    fn pe() -> Vec<u8> {
        let mut bytes = vec![0u8; 68];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[60] = 64;
        bytes[64..].copy_from_slice(b"PE\0\0");
        bytes
    }
    fn log_of(root: &Path) -> String {
        let p = fs::read_dir(root.join("PUA-Killer/Logs"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        fs::read_to_string(p).unwrap()
    }
    fn sample_rules(path: &Path) -> Vec<scan::Rule> {
        let mut r = scan::rules();
        r.iter_mut()
            .find(|r| r.label == "OneBrowser")
            .unwrap()
            .hashes
            .push(scan::file_digest(File::open(path).unwrap()).unwrap());
        r
    }
    fn process(run: &mut Run, hits: Vec<Hit>, scan: scan::Stats) -> io::Result<()> {
        run.process(
            &[Report {
                scope: "fixture".into(),
                hits,
                scan,
                ..Default::default()
            }],
            2,
        )
    }
    #[test]
    fn deletes_only_verified_exes_and_preserves_everything_else() {
        let root = fixture("ordinary");
        let p = root.join("OB");
        fs::create_dir(&p).unwrap();
        let marker = p.join("OneBrowser.exe");
        let old = p.join("old-version.exe");
        let unrelated = p.join("OBUpdateService.exe");
        let other = p.join("Personal document.txt");
        fs::write(&marker, pe()).unwrap();
        fs::write(&old, pe()).unwrap();
        fs::write(&unrelated, [pe(), vec![1]].concat()).unwrap();
        fs::write(&other, pe()).unwrap();
        let rules = sample_rules(&marker);
        let mut run = Run::start(&root).unwrap();
        let index = scan::Index::fixture(&rules);
        let (mut hits, skipped, scan) =
            scan::folders_with_stats(&index, std::slice::from_ref(&root), 2);
        assert_eq!(skipped, 0);
        hits.push(Hit::registered(index.registered("OneBrowser").unwrap()));
        hits.push(
            hits.iter()
                .find(|h| h.candidate().is_some())
                .unwrap()
                .clone(),
        );
        process(&mut run, hits, scan).unwrap();
        assert_eq!(run.finish(index.rule_count(), 1, 0).unwrap(), 0);
        let text = log_of(&root);
        assert_eq!(text.matches("PENDING |").count(), 2);
        assert_eq!(text.matches("REMOVED |").count(), 2);
        assert!(text.contains("profiles_scanned=1 | files_scanned=3 | bytes_hashed=205"));
        assert!(text.contains("products_found=1 | products_with_removals=1"));
        assert!(text.contains("DONE | removed=2 | review=2 | skipped=0 | failed=0"));
        assert!(!marker.exists() && !old.exists() && unrelated.exists());
        assert_eq!(fs::read(other).unwrap(), pe());
        assert!(!root.join("PUA-Killer/Quarantine").exists());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn hash_match_deletes_only_the_installer() {
        let root = fixture("downloads");
        let installer = root.join("Installer résumé.exe");
        let unrelated = root.join("Unrelated.exe");
        fs::write(&installer, pe()).unwrap();
        fs::write(&unrelated, [pe(), vec![1]].concat()).unwrap();
        let r = sample_rules(&installer);
        let index = scan::Index::fixture(&r);
        let (mut hits, skipped, scan) = scan::installers_with_stats(&index, &root, 2).unwrap();
        assert_eq!(skipped, 0);
        let mut run = Run::start(&root).unwrap();
        let advisory = Hit::registered(index.registered("WaveBrowser").unwrap());
        process(&mut run, vec![advisory.clone()], Default::default()).unwrap();
        hits.push(advisory);
        process(&mut run, hits, scan).unwrap();
        assert_eq!(run.finish(index.rule_count(), 1, 0).unwrap(), 0);
        assert!(!installer.exists() && unrelated.exists());
        let text = log_of(&root);
        assert!(text.contains("Installer résumé.exe"));
        assert!(text.contains("profiles_scanned=1 | files_scanned=2 | bytes_hashed=137"));
        assert!(text.contains("products_found=2 | products_with_removals=1"));
        assert!(text.contains("DONE | removed=1 | review=2 | skipped=0 | failed=0"));
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn changed_matches_and_hard_links_are_preserved() {
        let root = fixture("changed");
        let a = root.join("first.exe");
        let b = root.join("second.exe");
        fs::write(&a, pe()).unwrap();
        fs::write(&b, pe()).unwrap();
        let r = sample_rules(&a);
        let (found, _, scan) =
            scan::installers_with_stats(&scan::Index::fixture(&r), &root, 2).unwrap();
        fs::write(&a, [pe(), vec![1]].concat()).unwrap();
        fs::hard_link(&b, root.join("other.exe")).unwrap();
        let mut run = Run::start(&root).unwrap();
        process(&mut run, found, scan).unwrap();
        assert_eq!(run.finish(r.len(), 1, 0).unwrap(), 1);
        assert!(log_of(&root).contains("products_found=1 | products_with_removals=0"));
        assert!(
            a.exists()
                && b.exists()
                && log_of(&root).contains("DONE | removed=0 | review=0 | skipped=2")
        );
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn locked_files_fail_and_self_is_skipped() {
        let root = fixture("locked");
        let a = root.join("locked.exe");
        let b = root.join("self.exe");
        fs::write(&a, pe()).unwrap();
        fs::write(&b, pe()).unwrap();
        let r = sample_rules(&a);
        let (found, _, scan) =
            scan::installers_with_stats(&scan::Index::fixture(&r), &root, 2).unwrap();
        let lock = File::open(&a).unwrap();
        let mut run = Run::start(&root).unwrap();
        run.current_exe = b.canonicalize().unwrap();
        process(&mut run, found, scan).unwrap();
        assert_eq!(run.finish(r.len(), 1, 0).unwrap(), 1);
        drop(lock);
        assert!(
            a.exists()
                && b.exists()
                && log_of(&root).contains("DONE | removed=0 | review=0 | skipped=1 | failed=1")
        );
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn unavailable_or_failing_log_prevents_deletion() {
        let root = fixture("logs");
        let src = root.join("test.exe");
        fs::write(&src, pe()).unwrap();
        let r = sample_rules(&src);
        let (hits, _, scan) =
            scan::installers_with_stats(&scan::Index::fixture(&r), &root, 2).unwrap();
        let base = directory(&root, "PUA-Killer").unwrap();
        fs::write(base.join("Logs"), "blocked").unwrap();
        assert!(Run::start(&root).is_err());
        fs::remove_file(base.join("Logs")).unwrap();
        let mut run = Run::start(&root).unwrap();
        fs::write(root.join("read-only"), "").unwrap();
        run.log = File::open(root.join("read-only")).unwrap();
        assert!(process(&mut run, hits, scan).is_err());
        drop(run);
        assert!(src.exists());
        fs::remove_dir_all(root).unwrap();
    }
}
