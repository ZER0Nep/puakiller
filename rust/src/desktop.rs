//! Token-scoped profile discovery and noninteractive scans.
use crate::cleanup::{Report, Run};
use crate::scan::{self, Hit, Index};
use crate::session;
use std::collections::HashSet;
use std::io;
use std::path::PathBuf;
use windows::{
    Win32::{System::Com::*, UI::Shell::*},
    core::GUID,
};
use winreg::{RegKey, enums::*};

fn known(id: &GUID) -> Option<PathBuf> {
    unsafe {
        let p = SHGetKnownFolderPath(id, KF_FLAG_DONT_VERIFY, None).ok()?;
        let path = p.to_string().ok().map(PathBuf::from);
        CoTaskMemFree(Some(p.0.cast()));
        path
    }
}

fn registrations(parent: &RegKey, index: &Index<'_>, results: &mut Vec<Hit>) -> usize {
    let mut errors = 0;
    for view in [KEY_WOW64_32KEY, KEY_WOW64_64KEY] {
        let reg = parent.open_subkey_with_flags(
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
            KEY_READ | view,
        );
        let reg = match reg {
            Ok(k) => k,
            Err(e) => {
                if e.kind() != std::io::ErrorKind::NotFound {
                    errors += 1;
                }
                continue;
            }
        };
        for entry in reg.enum_keys() {
            let Ok(key) = entry.and_then(|k| reg.open_subkey_with_flags(k, KEY_READ | view)) else {
                errors += 1;
                continue;
            };
            let Ok(name) = key.get_value::<String, _>("DisplayName") else {
                continue;
            };
            if let Some(r) = index.registered(&name)
                && !results.iter().any(|h| h.label == r.label)
            {
                results.push(Hit::registered(r));
            }
        }
    }
    errors
}

const PROFILE_LIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";

fn user_sid(sid: &str) -> bool {
    // Windows local and AD profiles, plus Entra ID profiles. Excludes service
    // accounts, Default, Public and stale .bak registry keys.
    let Some(tail) = sid
        .strip_prefix("S-1-5-21-")
        .or_else(|| sid.strip_prefix("S-1-12-1-"))
    else {
        return false;
    };
    let mut fields = tail.split('-');
    fields.clone().count() == 4
        && fields.all(|n| {
            !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) && n.parse::<u32>().is_ok()
        })
}

fn registered_profiles() -> io::Result<Vec<ProfileEntry>> {
    let key = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(PROFILE_LIST, KEY_READ | KEY_WOW64_64KEY)?;
    let mut profiles = Vec::new();
    for entry in key.enum_keys() {
        let sid = match entry {
            Ok(s) => s,
            Err(e) => {
                profiles.push(Err(e));
                continue;
            }
        };
        if !user_sid(&sid) {
            continue;
        }
        let path = key
            .open_subkey_with_flags(&sid, KEY_READ | KEY_WOW64_64KEY)
            .and_then(|k| k.get_value::<String, _>("ProfileImagePath"))
            .and_then(|p| session::expand(&p));
        profiles.push(
            path.map(|p| (sid.clone(), p))
                .map_err(|e| io::Error::other(format!("{sid}: {e}"))),
        );
    }
    Ok(profiles)
}

fn scan_locations(
    index: &Index<'_>,
    roots: &[PathBuf],
    downloads: Option<PathBuf>,
    report: &mut Report,
    workers: usize,
) {
    let mut safe = Vec::new();
    for root in roots {
        if scan::ordinary(root) && root.is_dir() {
            safe.push(root.clone());
        } else if std::fs::symlink_metadata(root)
            .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
        {
            continue;
        } else {
            report.notes.push(format!(
                "SKIPPED | unavailable or redirected | {}",
                root.display()
            ));
            report.skipped += 1;
        }
    }
    let (matches, skips, stats) = scan::folders_with_stats(index, &safe, workers);
    report.scan = stats;
    report.hits.extend(matches);
    if skips > 0 {
        report.notes.push(format!(
            "SKIPPED | {skips} unsafe, unreadable or over-limit application entries"
        ));
        report.skipped += skips;
    }
    if let Some(dir) = downloads {
        if std::fs::symlink_metadata(&dir).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
            report.notes.push(format!("ABSENT | {}", dir.display()));
        } else {
            match scan::installers_with_stats(index, &dir, workers) {
                Ok((items, n, stats)) => {
                    report.scan.files += stats.files;
                    report.scan.bytes_hashed += stats.bytes_hashed;
                    report.hits.extend(items);
                    if n > 0 {
                        report.notes.push(format!(
                            "SKIPPED | {n} unreadable, redirected or over-limit downloads | {}",
                            dir.display()
                        ));
                    }
                    report.skipped += n;
                }
                Err(e) => {
                    report
                        .notes
                        .push(format!("SKIPPED | {} | {e}", dir.display()));
                    report.skipped += 1;
                }
            }
        }
    } else {
        report.notes.push("SKIPPED | Downloads unavailable".into());
        report.skipped += 1;
    }
}

type ProfileEntry = io::Result<(String, PathBuf)>;

fn profile(index: &Index<'_>, sid: &str, home: &std::path::Path, workers: usize) -> Report {
    let mut report = Report {
        scope: home.display().to_string(),
        ..Default::default()
    };
    // Only consult hives already loaded by Windows. Files are scanned
    // independently, including for users currently signed out.
    match RegKey::predef(HKEY_USERS).open_subkey_with_flags(sid, KEY_READ | KEY_WOW64_64KEY) {
        Ok(hive) => {
            report.skipped = registrations(&hive, index, &mut report.hits);
            if report.skipped > 0 {
                report.notes.push(format!(
                    "SKIPPED | unreadable registration entries: {}",
                    report.skipped
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            report
                .notes
                .push("REGISTRY | user hive offline | scanning profile files".into());
        }
        Err(e) => {
            report.notes.push(format!("SKIPPED | registry | {e}"));
            report.skipped += 1;
        }
    }
    let local = home.join("AppData").join("Local");
    let roots = [
        local.join("Programs"),
        local,
        home.join("AppData").join("Roaming"),
    ];
    scan_locations(
        index,
        &roots,
        Some(home.join("Downloads")),
        &mut report,
        workers,
    );
    report
}

fn all_profiles(mut log: Run, index: &Index<'_>, profiles: Vec<ProfileEntry>) -> io::Result<u8> {
    let mut seen = HashSet::new();
    let mut homes = Vec::new();
    let mut unavailable = 0;
    for entry in profiles {
        let (sid, home) = match entry {
            Ok(v) => v,
            Err(e) => {
                unavailable += 1;
                log.note(&format!("SKIPPED | profile registration | {e}"))?;
                continue;
            }
        };
        if !user_sid(&sid)
            || !session::fixed_disk(&home)
            || home.parent().is_none()
            || !scan::ordinary(&home)
            || !home.is_dir()
        {
            log.note(&format!(
                "SKIPPED | {sid} | profile unavailable or redirected | {}",
                home.display()
            ))?;
            unavailable += 1;
            continue;
        }
        let label = home.display().to_string();
        if !seen.insert(label.to_lowercase()) {
            log.note(&format!("DUPLICATE | {label}"))?;
            continue;
        }
        homes.push((sid, home));
    }
    let workers = crate::work::limit();
    // The calling thread participates. Split the budget among active profiles
    // so parallel installer hashing can never multiply it by the profile count.
    for batch in homes.chunks(workers) {
        for (_, home) in batch {
            log.note(&format!("PROFILE | {}", home.display()))?;
        }
        let per_profile = workers / batch.len();
        let reports = crate::work::map(batch, workers, |(sid, home)| {
            profile(index, sid, home, per_profile)
        });
        log.process(&reports, workers)?;
    }
    let scanned = homes.len();
    if scanned == 0 && unavailable == 0 {
        log.note("SKIPPED | no registered user profiles found")?;
        unavailable = 1;
    }
    log.note(&format!(
        "PROFILES | scanned={scanned} | skipped={unavailable}"
    ))?;
    log.finish(index.rule_count(), scanned, unavailable)
}
enum CatalogSource {
    Embedded,
    #[cfg(feature = "online")]
    GitHub(crate::update::Update),
}

pub fn run(edition: crate::Edition) -> io::Result<u8> {
    if std::env::args_os().len() != 1 {
        return Err(io::Error::other(
            "No arguments supported. Launch the EXE directly.",
        ));
    }
    let catalog_for_run = match edition {
        crate::Edition::Offline => CatalogSource::Embedded,
        #[cfg(feature = "online")]
        crate::Edition::Online => CatalogSource::GitHub(crate::update::begin()),
    };
    let system = session::system()?;
    let base = known(if system {
        &FOLDERID_ProgramData
    } else {
        &FOLDERID_LocalAppData
    })
    .ok_or_else(|| io::Error::other("Windows could not resolve the log directory"))?;
    let mut log = if system {
        Run::machine(&base)?
    } else {
        Run::start(&base)?
    };
    let workers = crate::work::limit();
    log.note(&format!(
        "WORKERS | scan_limit={workers} | removal_limit={}",
        workers.min(2)
    ))?;
    let profiles = if system {
        Some(registered_profiles().inspect_err(|e| {
            let _ = log.note(&format!("ERROR | ProfileList unavailable | {e}"));
        })?)
    } else {
        None
    };
    // Keep the exclusive checkpoint handle until every action has finished.
    #[cfg(feature = "online")]
    let checkpoint = std::cell::OnceCell::new();
    let (catalog, approvals, status) = match catalog_for_run {
        CatalogSource::Embedded => {
            let (catalog, status) = crate::catalog::local();
            (catalog, None, status)
        }
        #[cfg(feature = "online")]
        CatalogSource::GitHub(request) => {
            let (catalog, reviewed, status) =
                crate::catalog::online(request.finish(), |sequence, digest| {
                    crate::checkpoint::remember(log.base(), sequence, digest)
                        .is_ok_and(|lock| checkpoint.set(lock).is_ok())
                });
            // An empty online approval list is intentional, including on fallback.
            (catalog, Some(reviewed), status)
        }
    };
    log.note(&status)?;
    let index = match approvals {
        Some(reviewed) => Index::build(&catalog.entries, reviewed),
        None => Index::new(&catalog.entries),
    };
    let mut report = Report::default();
    report.skipped = registrations(
        &RegKey::predef(HKEY_LOCAL_MACHINE),
        &index,
        &mut report.hits,
    );
    if let Some(profiles) = profiles {
        report.scope = "machine registrations".into();
        log.process(&[report], workers)?;
        return all_profiles(log, &index, profiles);
    }
    report.scope = "current profile".into();
    report.skipped += registrations(&RegKey::predef(HKEY_CURRENT_USER), &index, &mut report.hits);
    if report.skipped > 0 {
        report.notes.push(format!(
            "SKIPPED | unreadable registration entries: {}",
            report.skipped
        ));
    }
    let mut roots = vec![base.join("Programs"), base];
    if let Some(roaming) = known(&FOLDERID_RoamingAppData) {
        roots.push(roaming);
    } else {
        report
            .notes
            .push("SKIPPED | RoamingAppData unavailable".into());
        report.skipped += 1;
    }
    scan_locations(
        &index,
        &roots,
        known(&FOLDERID_Downloads),
        &mut report,
        workers,
    );
    log.process(&[report], workers)?;
    log.finish(index.rule_count(), 1, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn only_interactive_profile_sids() {
        for sid in ["S-1-5-21-1-222-333-1001", "S-1-12-1-4294967295-2-3-4"] {
            assert!(user_sid(sid));
        }
        for sid in [
            "S-1-5-18",
            "S-1-5-19",
            "S-1-5-20",
            "S-1-5-21-1-2-3-4.bak",
            "S-1-5-21-1-2-3",
            "S-1-5-21-1-2-3-4_Classes",
            "S-1-5-80-1234",
            "S-1-12-1-1-2-3-4-5",
        ] {
            assert!(!user_sid(sid));
        }
    }

    #[test]
    fn discovery_reads_registry_without_touching_profiles() {
        let _identity = session::system().unwrap();
        let data = known(&FOLDERID_ProgramData).unwrap();
        assert!(session::fixed_disk(&data));
        let root = session::expand(r"%SystemDrive%\Users").unwrap();
        assert!(root.is_absolute() && session::fixed_disk(&root));
        assert!(!session::fixed_disk(std::path::Path::new(
            r"\\server\share\profile"
        )));
        let list = registered_profiles().unwrap();
        for entry in list.into_iter().flatten() {
            assert!(user_sid(&entry.0));
        }
    }

    #[test]
    fn multiple_offline_profiles_remove_and_report() {
        session::connect_output();
        let dir = std::env::temp_dir().join(format!("pua-multi-test-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let a = dir.join("Test-A");
        let b = dir.join("Test-B");
        let c = dir.join("Test-C");
        let x = a.join("AppData/Local/Programs/OB/OneBrowser.exe");
        let y = b.join("AppData/Roaming/OneBrowser/Application/OneBrowser.exe");
        let z = b.join("Downloads/sample.exe");
        let ignored = dir.join("NoRegistration/AppData/Local/OB/OneBrowser.exe");
        let keep = b.join("Downloads/normal.exe");
        let mut sample = [0u8; 68];
        sample[..2].copy_from_slice(b"MZ");
        sample[60] = 64;
        sample[64..].copy_from_slice(b"PE\0\0");
        for exe in [&x, &y, &z, &ignored] {
            fs::create_dir_all(exe.parent().unwrap()).unwrap();
            fs::write(exe, sample).unwrap();
        }
        fs::create_dir(&c).unwrap();
        fs::write(&keep, [sample.as_slice(), &[2]].concat()).unwrap();
        let mut rules = scan::rules();
        rules
            .iter_mut()
            .find(|r| r.label == "OneBrowser")
            .unwrap()
            .hashes
            .push(scan::file_digest(fs::File::open(&z).unwrap()).unwrap());
        let run = Run::start(&dir).unwrap();
        let profiles = vec![
            Ok(("S-1-5-21-0-0-0-1000".into(), a.clone())),
            Ok(("S-1-12-1-0-0-0-1001".into(), b)),
            Ok(("S-1-5-21-0-0-0-1002".into(), a)),
            Ok(("S-1-5-21-0-0-0-1003".into(), dir.join("Gone"))),
            Ok(("S-1-5-21-0-0-0-1004".into(), c)),
        ];
        assert_eq!(
            all_profiles(run, &scan::Index::fixture(&rules), profiles).unwrap(),
            1
        );
        assert!(ignored.exists() && keep.exists());
        assert!(!x.exists() && !y.exists() && !z.exists());
        let file = fs::read_dir(dir.join("PUA-Killer/Logs"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let text = fs::read_to_string(file).unwrap();
        let debug = format!(
            "DEBUG | active_rules={} | profiles_scanned=3 | files_scanned=4 | bytes_hashed=273",
            rules.len()
        );
        for needle in [
            "Test-A",
            "Test-B",
            "Test-C",
            "DUPLICATE",
            "PROFILES | scanned=3 | skipped=1",
            debug.as_str(),
            "products_found=1 | products_with_removals=1",
            "DONE | removed=3 | review=0 | skipped=1 | failed=0",
        ] {
            assert!(text.contains(needle), "{needle}");
        }
        assert_eq!(text.matches("REMOVED |").count(), 3);
        assert!(!text.contains("NoRegistration"));
        fs::remove_dir_all(dir).unwrap();
    }
}
