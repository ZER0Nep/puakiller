//! Journaled, hash-confirmed file cleanup with one log writer.
use crate::scan::{self, Hit};
use crate::session;
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
use std::path::{Path, PathBuf};
use std::time::Duration;
use windows::Win32::{
    Foundation::{ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION, HANDLE},
    Storage::FileSystem::*,
    System::SystemInformation::GetLocalTime,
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
    pub home: Option<PathBuf>,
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
    editor: bool,
    setup_home: Option<&'a Path>,
    options: Option<&'a crate::library::Cleanup>,
    leftover: bool,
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
        self.process_inner(reports, workers, None)
    }
    pub fn profiles(
        &mut self,
        reports: &[Report],
        workers: usize,
        index: &scan::Index<'_>,
    ) -> io::Result<()> {
        self.process_inner(reports, workers, Some(index))
    }
    fn process_inner(
        &mut self,
        reports: &[Report],
        workers: usize,
        index: Option<&scan::Index<'_>>,
    ) -> io::Result<()> {
        let mut removed = vec![Vec::new(); reports.len()];
        let mut totals: Vec<_> = reports
            .iter()
            .map(|r| Totals {
                skipped: r.skipped,
                ..Default::default()
            })
            .collect();
        let mut editors_removed = vec![0usize; reports.len()];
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
                    editor: hit.is_editor(),
                    setup_home: hit.setup_home(),
                    leftover: hit.is_leftover(),
                    options: index.and_then(|i| {
                        if hit.product_id == "wps-office" && i.wps_inventory() {
                            scan::office_policy()
                        } else {
                            i.policy(&hit.product_id)?.cleanup.as_ref()
                        }
                    }),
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
                    Ok(retries) => {
                        counts.removed += 1;
                        if job.leftover
                            && let Some(options) = job.options
                        {
                            removed[job.owner].push((job.path, job.product_id, options));
                        }
                        if job.editor {
                            editors_removed[job.owner] += 1;
                        }
                        self.products_with_removals
                            .insert(job.product_id.to_owned());
                        self.note(&format!("REMOVED | {description} | retries={retries}"))?;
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
        for ((r, items), count) in reports.iter().zip(removed).zip(&mut totals) {
            if let Some(home) = &r.home
                && !items.is_empty()
                && session::system()?
            {
                for (detail, result) in crate::post::tidy(home, &items) {
                    match result {
                        Ok(()) => {
                            count.removed += 1;
                            self.note(&format!("REMOVED | {detail}"))?;
                        }
                        Err(e) => {
                            count.skipped += 1;
                            self.note(&format!("SKIPPED | {detail} | {e}"))?;
                        }
                    }
                }
            }
        }
        for ((report, counts), n) in reports.iter().zip(totals).zip(editors_removed) {
            if n > 0 {
                self.note(&format!("WPS PARTIAL CLEANUP | {} | editors_removed={n} | user registration, settings and updater may remain", report.scope))?;
            }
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
    pub(crate) fn alert(&mut self, label: &str, events: usize) -> io::Result<()> {
        self.totals.review += 1;
        self.note(&format!("REVIEW ONLY | Defender PUA history | {label} | events={events} | current installation unknown"))
    }

    pub fn pending(&mut self, message: &str) -> io::Result<()> {
        self.note(message)?;
        self.log.sync_data()
    }

    pub fn uninstall_result(&mut self, result: io::Result<String>) -> io::Result<()> {
        self.product_uninstall("wps-office", "WPS Office", result)
    }

    pub(crate) fn product_uninstall(
        &mut self,
        id: &str,
        label: &str,
        result: io::Result<String>,
    ) -> io::Result<()> {
        match result {
            Ok(detail) => {
                self.products_found.insert(id.into());
                self.products_with_removals.insert(id.into());
                self.totals.removed += 1;
                self.note(&format!("UNINSTALLED | {label} | {detail}"))
            }
            Err(e) => {
                self.totals.failed += 1;
                self.note(&format!("UNINSTALL FAILED | {label} | {e}"))
            }
        }
    }

    // One final pass over all validated profile roots. No discovery hit,
    // removal job or profile batch determines what gets protected.
    pub fn enforce_acls(
        &mut self,
        homes: &[(String, PathBuf)],
        index: &scan::Index<'_>,
        wps: bool,
        mut protect: impl FnMut(&Path, &str) -> io::Result<bool>,
    ) -> io::Result<()> {
        let mut seen = HashSet::new();
        let paths: Vec<_> = index
            .hardening()
            .chain(wps.then_some(("wps-office", crate::library::WPS_TARGET)))
            .filter(|(_, path)| seen.insert(path.to_ascii_lowercase()))
            .collect();
        let (mut created, mut unchanged, mut failed) = (0, 0, 0);
        self.note(&format!(
            "ACL START | profiles={} | approved_paths={}",
            homes.len(),
            paths.len()
        ))?;
        for (_, home) in homes {
            for &(id, relative) in &paths {
                let path = home
                    .join("AppData")
                    .join(relative.replace('/', std::path::MAIN_SEPARATOR_STR));
                let target = format!("{id} | {}", path.display());
                self.pending(&format!("ACL PENDING | {target}"))?;
                match protect(home, relative) {
                    Ok(true) => {
                        created += 1;
                        self.note(&format!("ACL CREATED | {target}"))?;
                    }
                    Ok(false) => {
                        unchanged += 1;
                        self.note(&format!(
                            "ACL UNCHANGED | {target} | existing path or missing parent"
                        ))?;
                    }
                    Err(e) => {
                        failed += 1;
                        self.note(&format!("ACL FAILED | {target} | {e}"))?;
                    }
                }
            }
        }
        self.totals.failed += failed;
        self.note(&format!(
            "ACL DONE | created={created} | unchanged={unchanged} | failed={failed}"
        ))?;
        self.log.sync_data()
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

const RETRY_MS: [u64; 3] = [50, 150, 450];
const SHARING: i32 = ERROR_SHARING_VIOLATION.0 as i32;
const LOCKED: i32 = ERROR_LOCK_VIOLATION.0 as i32;

// The Windows bindings return HRESULTs, while std::fs reports raw Win32 codes.
fn file_error(error: windows::core::Error) -> io::Error {
    for code in [SHARING, LOCKED] {
        if error.code() == windows::core::HRESULT::from_win32(code as u32) {
            return io::Error::from_raw_os_error(code);
        }
    }
    io::Error::other(error)
}

pub(crate) fn retry_locked<T>(
    attempt: impl FnMut() -> io::Result<T>,
    wait: impl FnMut(Duration),
) -> io::Result<(T, usize)> {
    retry_budget(3, attempt, wait)
}
fn retry_budget<T>(
    attempts: u8,
    mut attempt: impl FnMut() -> io::Result<T>,
    mut wait: impl FnMut(Duration),
) -> io::Result<(T, usize)> {
    let mut retries = 0;
    loop {
        let e = match attempt() {
            Ok(value) => return Ok((value, retries)),
            Err(e) => e,
        };
        let reason = match e.raw_os_error() {
            Some(SHARING) => "Windows sharing violation",
            Some(LOCKED) => "Windows lock violation",
            _ if retries == 0 => return Err(e),
            _ => return Err(io::Error::new(e.kind(), format!("{e} | retries={retries}"))),
        };
        let Some(&delay) = RETRY_MS
            .iter()
            .take(usize::from(attempts.saturating_sub(1)))
            .nth(retries)
        else {
            return Err(io::Error::other(format!(
                "{reason} | {e} | retries exhausted ({retries})"
            )));
        };
        wait(Duration::from_millis(delay));
        retries += 1;
    }
}

fn remove_verified(job: &Action<'_>, this_exe: &Path) -> io::Result<usize> {
    let (_, retries) = retry_budget(
        job.options.map_or(3, |p| p.retry_count),
        || verify_and_mark(job, this_exe),
        std::thread::sleep,
    )?;
    // Never retry disposition after it succeeded. A new file may now own this path.
    match fs::symlink_metadata(job.path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(retries),
        Err(e) => Err(io::Error::other(format!(
            "Cannot confirm removal after close | {e} | retries={retries}"
        ))),
        Ok(_) => Err(io::Error::other(format!(
            "Path still exists after close | retries={retries}"
        ))),
    }
}

fn verify_and_mark(job: &Action<'_>, this_exe: &Path) -> io::Result<()> {
    let src = job.path;
    // The verified content hash survives closing the Authenticode read handle.
    // Re-pin the exact tree before the exclusive hash and disposition.
    let _pins = if let Some(home) = job.setup_home {
        if !session::system()? || !scan::in_setup_area(src, home) {
            return Err(invalid(
                "Installer requires LocalSystem and a verified profile setup path",
            ));
        }
        crate::wps_profile::pin_ancestors(src)?
    } else if job.leftover && !job.editor && job.options.is_some() {
        if !session::system()? {
            return Err(invalid("Reviewed profile cleanup needs SYSTEM"));
        }
        crate::wps_profile::pin_ancestors(src)?
    } else if job.editor {
        if !session::system()? {
            return Err(invalid("WPS editor removal requires LocalSystem"));
        }
        crate::wps::editors_closed()?;
        crate::wps_profile::pin_ancestors(src)?
    } else {
        Vec::new()
    };
    scan::check_path(src)?;
    if !session::fixed_disk(src) {
        return Err(invalid("Path is not on a fixed disk"));
    }
    if !src
        .extension()
        .is_some_and(|s| s.eq_ignore_ascii_case("exe"))
    {
        return Err(invalid("Expected an .exe file"));
    }
    if src
        .canonicalize()?
        .as_os_str()
        .eq_ignore_ascii_case(this_exe.as_os_str())
    {
        return Err(invalid("Path identifies the running cleaner"));
    }
    mark_exact(src, job.hash, false)
}

pub(crate) fn remove_link(src: &Path, hash: &str) -> io::Result<()> {
    if !src
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("lnk"))
        || !session::system()?
        || !session::fixed_disk(src)
    {
        return Err(invalid("Expected a local profile shortcut"));
    }
    let _pins = crate::wps_profile::pin_ancestors(src)?;
    scan::check_path(src)?;
    mark_exact(src, hash, true)
}

fn mark_exact(src: &Path, expected: &str, link: bool) -> io::Result<()> {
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
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    if len >= resolved.len() {
        return Err(invalid("Resolved path exceeds verification buffer"));
    }
    let actual = String::from_utf16(&resolved[..len]).map_err(io::Error::other)?;
    if !actual.strip_prefix(r"\\?\").is_some_and(|p| {
        src.as_os_str()
            .eq_ignore_ascii_case(std::ffi::OsStr::new(p))
    }) {
        return Err(invalid("Path redirected during verification"));
    }
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(handle, &mut info) }.map_err(file_error)?;
    if info.nNumberOfLinks != 1 {
        return Err(invalid("Expected exactly one hard link"));
    }
    for (flag, reason) in [
        (FILE_ATTRIBUTE_DIRECTORY, "Target is a directory"),
        (FILE_ATTRIBUTE_REPARSE_POINT, "Target is a reparse point"),
        (FILE_ATTRIBUTE_READONLY, "File is read-only"),
        (FILE_ATTRIBUTE_SYSTEM, "File has the system attribute"),
        (FILE_ATTRIBUTE_OFFLINE, "File is offline"),
    ] {
        if info.dwFileAttributes & flag.0 != 0 {
            return Err(invalid(reason));
        }
    }
    if link && f.metadata()?.len() > 65536 {
        return Err(invalid("Oversized shortcut"));
    }
    if scan::file_digest(f.try_clone()?)? != expected {
        return Err(invalid("SHA-256 no longer matches the approved hash"));
    }
    scan::check_path(src)?;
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
    .map_err(file_error)?;
    drop(f);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reviewed_retries_stop_at_four_attempts() {
        let mut attempts = 0;
        let mut waits = Vec::new();
        let result = retry_budget(
            4,
            || {
                attempts += 1;
                Err::<(), _>(io::Error::from_raw_os_error(SHARING))
            },
            |d| waits.push(d.as_millis()),
        );
        assert!(result.is_err());
        assert_eq!(attempts, 4);
        assert_eq!(waits, [50, 150, 450]);
    }

    #[test]
    fn transient_locks_rerun_the_entire_attempt() {
        let mut outcomes = [Some(SHARING), Some(LOCKED), None].into_iter();
        let mut waits = Vec::new();
        let (_, retries) = retry_locked::<()>(
            || match outcomes.next().unwrap() {
                Some(code) => Err(io::Error::from_raw_os_error(code)),
                None => Ok(()),
            },
            |delay| waits.push(delay.as_millis()),
        )
        .unwrap();
        assert_eq!(retries, 2);
        assert_eq!(waits, [50, 150]);
    }

    #[test]
    fn persistent_locks_report_exhaustion_and_stop() {
        for code in [SHARING, LOCKED] {
            let mut attempts = 0;
            let mut waits = 0;
            let error = retry_locked::<()>(
                || {
                    attempts += 1;
                    let status = windows::core::HRESULT::from_win32(code as u32);
                    Err(file_error(status.into()))
                },
                |_| waits += 1,
            )
            .unwrap_err();
            assert_eq!((attempts, waits), (3, 2));
            assert!(error.to_string().contains("retries exhausted (2)"));
            assert!(error.to_string().contains("violation"));
        }
    }

    #[test]
    fn access_denied_and_changed_files_stop_immediately() {
        let denied = retry_locked::<()>(
            || Err(io::Error::from_raw_os_error(5)),
            |_| panic!("Access denied is not a lock"),
        )
        .unwrap_err();
        assert_eq!(denied.raw_os_error(), Some(5));

        let mut attempts = 0;
        let changed = retry_locked::<()>(
            || {
                attempts += 1;
                match attempts {
                    1 => Err(io::Error::from_raw_os_error(SHARING)),
                    2 => Err(invalid("Hash changed")),
                    _ => panic!("A failed verification must stop retries"),
                }
            },
            |_| {},
        )
        .unwrap_err();
        assert_eq!(changed.kind(), io::ErrorKind::InvalidData);
        assert_eq!(changed.to_string(), "Hash changed | retries=1");
    }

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
    fn built_in_acl_baseline_covers_only_the_approved_paths() {
        let baseline = crate::library::Library::parse(include_bytes!("../approved.json")).unwrap();
        let index = scan::Index::fixture(&baseline.entries);
        let root = fixture("approved-acls");
        let homes = [
            ("a".to_owned(), root.join("A")),
            ("b".to_owned(), root.join("B")),
        ];
        let mut run = Run::start(&root).unwrap();
        let mut calls = HashSet::new();
        run.enforce_acls(&homes, &index, true, |p, relative| {
            assert!(calls.insert((p.to_owned(), relative.to_string())));
            Ok(true)
        })
        .unwrap();
        assert_eq!(calls.len(), 32);
        for (_, home) in &homes {
            for path in [
                "Local/Artificius Browser",
                "Local/InstallCore",
                "Local/JustAskJacky",
                "Local/OneBrowser",
                "Local/OneLaunch",
                "Local/PCAppStore",
                "Local/PDFView",
                "Local/Web Companion",
                "Local/Programs/GooPDF",
                "Local/Programs/MyPdfSoftware",
                "Local/Programs/OneBrowser",
                "Local/Programs/PDF Spark",
                "Local/Programs/SolidDocuments",
                "Local/Programs/UFile",
                "Roaming/DocumentTransform",
                "Local/Kingsoft/WPS Office",
            ] {
                assert!(calls.contains(&(home.clone(), path.to_string())));
            }
        }
        assert_eq!(run.finish(index.rule_count(), 2, 0).unwrap(), 0);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn all_reviewed_acls_run_once_per_profile_even_without_a_removal() {
        let root = fixture("workstation");
        let mut rules = scan::rules();
        for r in &mut rules {
            r.harden.clear();
        }
        for (id, dir) in [("one-browser", "OneBrowser"), ("one-launch", "OneLaunch")] {
            let rule = rules.iter_mut().find(|r| r.id == id).unwrap();
            rule.harden = vec![format!("Local/{dir}")];
            rule.validate().unwrap();
        }
        let index = scan::Index::fixture(&rules);
        let homes = [
            ("a".to_owned(), root.join("A")),
            ("b".to_owned(), root.join("B")),
        ];
        let mut run = Run::start(&root).unwrap();
        let mut calls = HashSet::new();
        run.enforce_acls(&homes, &index, true, |p, relative| {
            assert!(calls.insert((p.to_owned(), relative.to_string())));
            if p == homes[0].1 && relative == "Local/OneBrowser" {
                return Err(io::Error::other("denied"));
            }
            Ok(p == homes[1].1)
        })
        .unwrap();
        assert_eq!(calls.len(), 6);
        for (_, home) in &homes {
            for relative in [
                "Local/OneBrowser",
                "Local/OneLaunch",
                crate::library::WPS_TARGET,
            ] {
                assert!(calls.contains(&(home.clone(), relative.to_owned())));
            }
        }
        let text = log_of(&root);
        assert!(text.contains("ACL DONE | created=3 | unchanged=2 | failed=1"));
        assert!(!text.contains("REMOVED |"));
        let fallback = scan::Index::build(&rules, Vec::new());
        run.enforce_acls(&homes, &fallback, false, |_, _| panic!("untrusted feed"))
            .unwrap();
        assert_eq!(run.finish(2, 2, 0).unwrap(), 1);
        fs::remove_dir_all(root).unwrap();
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
        assert!(skipped.is_empty());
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
    fn alias_and_pattern_reviews_never_queue_files_or_change_folders() {
        let root = fixture("name-reviews");
        let unchanged = root.join("Example.exe");
        fs::write(&unchanged, pe()).unwrap();
        let lib = crate::library::Library::parse(br#"{"schema":1,"entries":[
            {"id":"example","label":"Example","aliases":["Example App"],"source":"https://example.org/app"},
            {"id":"demo","label":"Demo","regex":"Demo [0-9]+","source":"https://example.org/demo"}
        ]}"#).unwrap();
        let index = scan::Index::new(&lib.entries);
        let hits = ["Example App", "Demo 4"]
            .iter()
            .map(|name| index.registration(name).unwrap())
            .collect();
        let mut run = Run::start(&root).unwrap();
        process(&mut run, hits, Default::default()).unwrap();
        assert_eq!(run.finish(index.rule_count(), 1, 0).unwrap(), 0);
        let log = log_of(&root);
        assert!(log.contains("REVIEW ONLY | Example | Windows Installed apps | alias"));
        assert!(log.contains("REVIEW ONLY | Demo | Windows Installed apps | regex"));
        assert!(log.contains("DONE | removed=0 | review=2 | skipped=0 | failed=0"));
        assert!(index.hardening().next().is_none());
        assert_eq!(fs::read(unchanged).unwrap(), pe());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn removal_conditions_narrow_verified_hashes_and_preserve_unmatched_copies() {
        use crate::library::{FileScope, RemoveIf};
        for (case, scope, bytes, approval, remove_setup, remove_app) in [
            ("setup", FileScope::Installer, 68, true, true, false),
            ("app", FileScope::AppData, 68, true, false, true),
            ("size", FileScope::Installer, 69, true, false, false),
            ("unreviewed", FileScope::Installer, 68, false, false, false),
        ] {
            let root = fixture(case);
            let dir = root.join("OB");
            fs::create_dir(&dir).unwrap();
            let setup = root.join("setup.exe");
            let app = dir.join("OneBrowser.exe");
            fs::write(&setup, pe()).unwrap();
            fs::write(&app, pe()).unwrap();
            let mut rules = sample_rules(&app);
            let old = rules.clone();
            let rule = rules.iter_mut().find(|r| r.id == "one-browser").unwrap();
            rule.remove_if = Some(RemoveIf { scope, bytes });
            rule.validate().unwrap();
            let index = scan::Index::build(&rules, if approval { rules.clone() } else { old });
            let (mut hits, _, stats) =
                scan::installers_with_stats(&index, &root, 1, false).unwrap();
            hits.extend(scan::folders(&index, std::slice::from_ref(&root)).0);
            assert_eq!(hits.len(), 2);
            let mut run = Run::start(&root).unwrap();
            process(&mut run, hits, stats).unwrap();
            run.alert("Example PUA alert", 1).unwrap();
            assert_eq!(run.finish(index.rule_count(), 1, 0).unwrap(), 0);
            assert_eq!(!setup.exists(), remove_setup);
            assert_eq!(!app.exists(), remove_app);
            let log = log_of(&root);
            assert!(log.contains("REVIEW ONLY | Defender PUA history"));
            assert!(log.contains("removeIf condition failed"));
            assert_eq!(
                log.matches("REMOVED |").count(),
                usize::from(remove_setup || remove_app)
            );
            fs::remove_dir_all(root).unwrap();
        }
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
        let (mut hits, skipped, scan) =
            scan::installers_with_stats(&index, &root, 2, false).unwrap();
        assert!(skipped.is_empty());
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
            scan::installers_with_stats(&scan::Index::fixture(&r), &root, 2, false).unwrap();
        fs::write(&a, [pe(), vec![1]].concat()).unwrap();
        fs::hard_link(&b, root.join("other.exe")).unwrap();
        let mut run = Run::start(&root).unwrap();
        process(&mut run, found, scan).unwrap();
        assert_eq!(run.finish(r.len(), 1, 0).unwrap(), 1);
        assert!(log_of(&root).contains("products_found=1 | products_with_removals=0"));
        assert!(log_of(&root).contains("SHA-256 no longer matches the approved hash"));
        assert!(log_of(&root).contains("Expected exactly one hard link"));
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
            scan::installers_with_stats(&scan::Index::fixture(&r), &root, 2, false).unwrap();
        let lock = File::open(&a).unwrap();
        let mut run = Run::start(&root).unwrap();
        run.current_exe = b.canonicalize().unwrap();
        process(&mut run, found, scan).unwrap();
        assert_eq!(run.finish(r.len(), 1, 0).unwrap(), 1);
        drop(lock);
        let text = log_of(&root);
        assert!(text.contains("Path identifies the running cleaner"));
        assert!(
            text.lines().any(|line| {
                line.contains("locked.exe") && line.contains("retries exhausted (2)")
            })
        );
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
            scan::installers_with_stats(&scan::Index::fixture(&r), &root, 2, false).unwrap();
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
