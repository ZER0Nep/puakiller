//! Token-scoped profile discovery and noninteractive scans.
use crate::cleanup::{Report, Run};
use crate::scan::{self, Hit, Index};
use crate::session;
use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};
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

fn skip(report: &mut Report, path: impl std::fmt::Display, reason: impl std::fmt::Display) {
    report.notes.push(format!("SKIPPED | {path} | {reason}"));
    report.skipped += 1;
}

fn registrations(
    parent: &RegKey,
    hive: &str,
    index: &Index<'_>,
    report: &mut Report,
    handled_by_uninstaller: bool,
    custom_wps: bool,
) {
    const UNINSTALL: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";
    for (view, bits) in [(KEY_WOW64_32KEY, 32), (KEY_WOW64_64KEY, 64)] {
        let path = format!(r"{hive}\{UNINSTALL} ({bits}-bit)");
        let reg = parent.open_subkey_with_flags(UNINSTALL, KEY_READ | view);
        let reg = match reg {
            Ok(k) => k,
            Err(e) => {
                if e.kind() != std::io::ErrorKind::NotFound {
                    skip(report, &path, e);
                }
                continue;
            }
        };
        for entry in reg.enum_keys() {
            let subkey = match entry {
                Ok(k) => k,
                Err(e) => {
                    skip(report, &path, format_args!("cannot enumerate subkey ({e})"));
                    continue;
                }
            };
            let key = match reg.open_subkey_with_flags(&subkey, KEY_READ | view) {
                Ok(k) => k,
                Err(e) => {
                    skip(report, format_args!(r"{path}\{subkey}"), e);
                    continue;
                }
            };
            let Ok(name) = key.get_value::<String, _>("DisplayName") else {
                continue;
            };
            let publisher = key.get_value::<String, _>("Publisher").unwrap_or_default();
            let Some(hit) = index.installed(&name, &publisher, hive == "HKLM") else {
                continue;
            };
            let office = hit.product_id == "wps-office";
            if office
                && custom_wps
                && let Some(home) = report.home.clone()
                && crate::wps::is_wps(&name, &publisher)
                && let Ok(location) = key.get_value::<String, _>("InstallLocation")
            {
                crate::wps_profile::custom(&home, &location, report);
            }
            if office && handled_by_uninstaller {
                // The vendor uninstall path logs its own results.
                continue;
            }
            if !report.hits.iter().any(|h| h.label == hit.label) {
                if office && hive != "HKLM" {
                    report
                        .notes
                        .push("WPS | registration retained | full uninstall unconfirmed; see WPS OWNER and UNINSTALL diagnostics".into());
                }
                report.hits.push(hit);
            }
        }
    }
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
        profiles.push(path.map(|p| (sid.clone(), p)).map_err(|e| {
            io::Error::other(format!(r"HKLM\{PROFILE_LIST}\{sid}\ProfileImagePath | {e}"))
        }));
    }
    Ok(profiles)
}

fn append_scan(report: &mut Report, (hits, notes, stats): (Vec<Hit>, Vec<String>, scan::Stats)) {
    report.scan.files += stats.files;
    report.scan.bytes_hashed += stats.bytes_hashed;
    report.skipped += notes.len();
    report.notes.extend(notes);
    report.hits.extend(hits);
}

fn scan_installers(
    index: &Index<'_>,
    dir: &Path,
    recursive: bool,
    wps_home: Option<&Path>,
    report: &mut Report,
    workers: usize,
) {
    // Missing optional desktop folders are normal for a new or signed-out
    // profile. The scanner rechecks each existing path before enumeration.
    if std::fs::symlink_metadata(dir).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
        report.notes.push(format!("ABSENT | {}", dir.display()));
        return;
    }
    let result = match wps_home {
        Some(home) => scan::profile_downloads(index, home, workers),
        None => scan::installers_with_stats(index, dir, workers, recursive),
    };
    match result {
        Ok(result) => append_scan(report, result),
        Err(e) => skip(report, dir.display(), e),
    }
}

enum InstallerRoots<'a> {
    RegisteredProfile(&'a Path, bool),
    CurrentDownloads(Option<PathBuf>),
}

fn scan_locations(
    index: &Index<'_>,
    roots: &[PathBuf],
    installers: InstallerRoots<'_>,
    report: &mut Report,
    workers: usize,
) {
    let mut safe = Vec::new();
    for root in roots {
        match scan::check_path(root).and_then(|_| std::fs::metadata(root)) {
            Ok(m) if m.is_dir() => safe.push(root.clone()),
            Ok(_) => skip(report, root.display(), "expected an application directory"),
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => skip(report, root.display(), e),
        }
    }
    append_scan(report, scan::folders_with_stats(index, &safe, workers));
    match installers {
        InstallerRoots::RegisteredProfile(home, wps) => {
            // Only literal children of the already validated local ProfileList
            // home. Never resolve a user's shell folder overrides under SYSTEM.
            for name in [
                "Desktop",
                "Documents",
                "Downloads",
                "Music",
                "Pictures",
                "Videos",
            ] {
                let wps_home = (wps && name == "Downloads").then_some(home);
                scan_installers(index, &home.join(name), true, wps_home, report, workers);
            }
        }
        InstallerRoots::CurrentDownloads(Some(dir)) => {
            scan_installers(index, &dir, false, None, report, workers);
        }
        InstallerRoots::CurrentDownloads(None) => {
            skip(report, "Downloads", "known folder unavailable");
        }
    }
}

type ProfileEntry = io::Result<(String, PathBuf)>;

fn profile(index: &Index<'_>, sid: &str, home: &Path, workers: usize, wps: bool) -> Report {
    let mut report = Report {
        scope: home.display().to_string(),
        home: Some(home.to_owned()),
        ..Default::default()
    };
    match crate::hive::profile(sid, home) {
        Ok(crate::hive::Profile::Live(hive)) => registrations(
            &hive,
            &format!(r"HKU\{sid}"),
            index,
            &mut report,
            false,
            wps,
        ),
        Ok(crate::hive::Profile::Offline(records)) => {
            report.notes.push(format!(
                "REGISTRY | offline NTUSER.DAT | {} registrations",
                records.len()
            ));
            for (name, publisher) in records {
                if let Some(hit) = index.installed(&name, &publisher, false)
                    && !report.hits.iter().any(|h| h.product_id == hit.product_id)
                {
                    report.hits.push(hit);
                }
            }
        }
        Err(e) => skip(
            &mut report,
            format_args!(r"HKU\{sid} or {}\NTUSER.DAT", home.display()),
            e,
        ),
    }
    if wps {
        crate::wps_profile::inspect(home, &mut report);
    }
    let local = home.join("AppData").join("Local");
    let reviewed = index.policies().next().is_some();
    if wps || reviewed {
        match scan::profile_temp(index, home, workers) {
            Ok(result) => append_scan(&mut report, result),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => skip(&mut report, local.join("Temp").display(), e),
        }
    }
    if reviewed {
        let extra = [home.join("Apps"), home.join(r"AppData\LocalLow")];
        let dirs: Vec<_> = extra
            .into_iter()
            .filter(|d| scan::check_path(d).is_ok())
            .collect();
        let scoped: Vec<_> = index.policies().cloned().collect();
        let filtered = Index::build(&scoped, scoped.clone());
        append_scan(
            &mut report,
            scan::folders_with_stats(&filtered, &dirs, workers),
        );
    }
    let roots = [
        local.join("Programs"),
        local,
        home.join("AppData").join("Roaming"),
    ];
    scan_locations(
        index,
        &roots,
        InstallerRoots::RegisteredProfile(home, wps || reviewed),
        &mut report,
        workers,
    );
    report
}

fn all_profiles(
    mut log: Run,
    index: &Index<'_>,
    profiles: Vec<ProfileEntry>,
    wps: bool,
) -> io::Result<u8> {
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
        let checked = if !user_sid(&sid) {
            Err(io::Error::other("not an interactive profile SID"))
        } else if !session::fixed_disk(&home) || home.parent().is_none() {
            Err(io::Error::other(
                "profile must be a directory below a fixed drive root",
            ))
        } else {
            scan::check_path(&home)
                .and_then(|_| std::fs::metadata(&home))
                .and_then(|m| {
                    if m.is_dir() {
                        Ok(())
                    } else {
                        Err(io::Error::other("profile is not a directory"))
                    }
                })
        };
        if let Err(e) = checked {
            log.note(&format!(
                "SKIPPED | {} | profile {} | {e}",
                home.display(),
                sid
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
        if wps {
            for (sid, home) in batch {
                if let Err(e) = crate::wps::uninstall_profile(&mut log, sid, home, index) {
                    log.note(&format!(
                        "WPS OWNER FAILED | {} | {e} | continuing verified editor cleanup",
                        home.display()
                    ))?;
                }
            }
        }
        let per_profile = workers / batch.len();
        let reports = crate::work::map(batch, workers, |(sid, home)| {
            profile(index, sid, home, per_profile, wps)
        });
        log.profiles(&reports, workers, index)?;
        for (sid, home) in batch {
            crate::post::verify_profile(&mut log, index, sid, home, wps)?;
        }
    }
    let scanned = homes.len();
    if scanned == 0 && unavailable == 0 {
        log.note("SKIPPED | no registered user profiles found")?;
        unavailable = 1;
    }
    log.note(&format!(
        "PROFILES | scanned={scanned} | skipped={unavailable}"
    ))?;
    log.enforce_acls(&homes, index, wps, crate::hardening::protect)?;
    log.finish(index.rule_count(), scanned, unavailable)
}
enum CatalogSource {
    Embedded,
    #[cfg(feature = "online")]
    GitHub(crate::update::Update),
}

#[derive(Debug, PartialEq, Eq)]
enum WpsPolicy {
    Review,
    Machine,
    CurrentUser,
}

fn wps_policy(
    system: bool,
    trusted: bool,
    listed: bool,
    owner: impl FnOnce() -> bool,
) -> WpsPolicy {
    if !trusted || !listed {
        WpsPolicy::Review
    } else if system {
        WpsPolicy::Machine
    } else if owner() {
        WpsPolicy::CurrentUser
    } else {
        WpsPolicy::Review
    }
}

pub fn run(edition: crate::Edition) -> io::Result<u8> {
    // Refuse stale command lines rather than silently expanding them to a full scan.
    if std::env::args_os().len() != 1 {
        return Err(io::Error::other("Launch the EXE without arguments"));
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
    #[cfg(feature = "online")]
    let offline = approvals.is_none();
    let index = match approvals {
        Some(reviewed) => Index::build(&catalog.entries, reviewed),
        None => Index::new(&catalog.entries),
    };
    #[cfg(feature = "online")]
    let trusted = checkpoint.get().is_some() || offline;
    #[cfg(not(feature = "online"))]
    let trusted = true;
    let policy = wps_policy(system, trusted, index.wps_inventory(), || {
        session::require_standard_user().is_ok()
    });
    log.note(&format!(
        "WPS POLICY | action={policy:?} | SYSTEM={system} | trusted_catalog={trusted} | listed={}",
        index.wps_inventory()
    ))?;
    let mut report = Report::default();
    let mut machine_roots = Vec::new();
    for id in [&FOLDERID_ProgramFiles, &FOLDERID_ProgramFilesX86] {
        if let Some(path) = known(id)
            && session::fixed_disk(&path)
            && !machine_roots.contains(&path)
        {
            machine_roots.push(path);
        }
    }
    append_scan(
        &mut report,
        scan::program_files(&index, &machine_roots, workers),
    );
    let wps = policy == WpsPolicy::Machine;
    registrations(
        &RegKey::predef(HKEY_LOCAL_MACHINE),
        "HKLM",
        &index,
        &mut report,
        wps,
        false,
    );
    if let Some(profiles) = profiles {
        crate::alerts::report(&mut log, &catalog.detections)?;
        report.scope = "machine registrations and signed applications".into();
        log.process(&[report], workers)?;
        if wps {
            crate::wps::uninstall(&mut log, &machine_roots, &index)?;
        }
        if trusted {
            crate::wps_msi::reviewed(&mut log, &index, &machine_roots)?;
        }
        if wps || index.verify_registry() || index.policies().next().is_some() {
            crate::post::verify_machine(&mut log, &index)?;
        }
        return all_profiles(log, &index, profiles, wps);
    }
    report.scope = "current profile".into();
    let owner = policy == WpsPolicy::CurrentUser;
    // A failed WPS uninstall must not prevent the rest of the profile scan.
    if owner && let Err(e) = crate::wps::uninstall_current(&mut log, &base, &index) {
        log.uninstall_result(Err(e))?;
    }
    registrations(
        &RegKey::predef(HKEY_CURRENT_USER),
        "HKCU",
        &index,
        &mut report,
        owner,
        false,
    );
    let mut roots = vec![base.join("Programs"), base];
    if let Some(roaming) = known(&FOLDERID_RoamingAppData) {
        roots.push(roaming);
    } else {
        skip(&mut report, "RoamingAppData", "known folder unavailable");
    }
    scan_locations(
        &index,
        &roots,
        InstallerRoots::CurrentDownloads(known(&FOLDERID_Downloads)),
        &mut report,
        workers,
    );
    log.process(&[report], workers)?;
    if index.verify_registry() {
        crate::post::verify_current(&mut log, &index)?;
    }
    log.finish(index.rule_count(), 1, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn default_wps_policy_respects_identity_and_feed_trust() {
        use WpsPolicy::*;
        assert_eq!(wps_policy(false, true, true, || true), CurrentUser);
        assert_eq!(wps_policy(false, true, true, || false), Review);
        assert_eq!(
            wps_policy(true, true, true, || panic!(
                "SYSTEM must never select an owner"
            )),
            Machine
        );
        for system in [false, true] {
            assert_eq!(wps_policy(system, false, true, || panic!()), Review);
            assert_eq!(wps_policy(system, true, false, || panic!()), Review);
        }
    }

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
    fn registered_profile_recurses_only_in_six_local_installer_folders() {
        let home = std::env::temp_dir().join(format!("pua-roots-test-{}", std::process::id()));
        fs::create_dir(&home).unwrap();
        let targets = [
            home.join("Desktop").join("New").join("viewer.exe"),
            home.join("Documents")
                .join("Year")
                .join("May")
                .join("viewer.exe"),
            home.join("Downloads").join("Archive").join("viewer.exe"),
            home.join("Downloads").join("viewer.exe"),
            home.join("Music").join("Album").join("viewer.EXE"),
            home.join("Pictures").join("2026").join("viewer.exe"),
            home.join("Videos")
                .join("Clips")
                .join("More")
                .join("viewer.exe"),
        ];
        let excluded = [
            home.join("Saved Games").join("viewer.exe"),
            home.join("OneDrive").join("Pictures").join("viewer.exe"),
            home.join("Music").join("track.mp3"),
            home.join("Pictures").join("photo.jpg"),
            home.join("Videos").join("clip.mp4"),
            home.join("OneDrive").join("Desktop").join("viewer.exe"),
            home.join("viewer.exe"),
        ];
        let mut sample = [0u8; 68];
        sample[..2].copy_from_slice(b"MZ");
        sample[60] = 64;
        sample[64..].copy_from_slice(b"PE\0\0");
        for path in targets.iter().chain(&excluded) {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, sample).unwrap();
        }
        let mut rules = scan::rules();
        rules
            .iter_mut()
            .find(|r| r.id == "one-browser")
            .unwrap()
            .hashes
            .push(scan::file_digest(fs::File::open(&targets[0]).unwrap()).unwrap());
        // Discovery only, without approvals, the live registry or a cleanup run.
        let index = Index::build(&rules, Vec::new());
        let mut system = Report::default();
        scan_locations(
            &index,
            &[],
            InstallerRoots::RegisteredProfile(&home, false),
            &mut system,
            2,
        );
        assert_eq!(system.skipped, 0, "{:?}", system.notes);
        assert_eq!(system.scan.files, targets.len());
        assert_eq!(
            system.scan.bytes_hashed,
            (targets.len() * sample.len()) as u64
        );
        assert_eq!(system.hits.len(), targets.len());
        for target in &targets {
            assert!(system.hits.iter().any(|h| h.path() == target.as_path()));
        }
        assert!(system.hits.iter().all(|h| h.candidate().is_none()));

        let mut current = Report::default();
        scan_locations(
            &index,
            &[],
            InstallerRoots::CurrentDownloads(Some(home.join("Downloads"))),
            &mut current,
            2,
        );
        assert_eq!(current.skipped, 0, "{:?}", current.notes);
        assert_eq!(current.scan.files, 1);
        assert_eq!(current.scan.bytes_hashed, sample.len() as u64);
        assert_eq!(current.hits.len(), 1);
        assert_eq!(current.hits[0].path(), targets[3].as_path());
        for path in targets.iter().chain(&excluded) {
            assert_eq!(fs::read(path).unwrap(), sample);
        }
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn per_file_skips_and_metrics_accumulate_without_counting_absent_roots() {
        let home = std::env::temp_dir().join(format!("pua-skip-test-{}", std::process::id()));
        fs::create_dir(&home).unwrap();
        let mut report = Report::default();
        for name in ["first.exe", "second.exe"] {
            append_scan(
                &mut report,
                (
                    Vec::new(),
                    vec![format!("SKIPPED | {name} | test reason")],
                    scan::Stats {
                        files: 2,
                        bytes_hashed: 68,
                    },
                ),
            );
        }
        scan_locations(
            &Index::build(&[], Vec::new()),
            &[],
            InstallerRoots::RegisteredProfile(&home, false),
            &mut report,
            1,
        );
        assert_eq!(report.skipped, 2);
        assert_eq!(report.scan.files, 4);
        assert_eq!(report.scan.bytes_hashed, 136);
        assert_eq!(report.notes[0], "SKIPPED | first.exe | test reason");
        assert_eq!(report.notes[1], "SKIPPED | second.exe | test reason");
        assert_eq!(
            report
                .notes
                .iter()
                .filter(|n| n.starts_with("ABSENT | "))
                .count(),
            6
        );
        fs::remove_dir(home).unwrap();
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
        let music = a.join("Music/More/sample.exe");
        let pictures = b.join("Pictures/Album/sample.exe");
        let videos = c.join("Videos/Archive/sample.exe");
        let ignored = dir.join("NoRegistration/AppData/Local/OB/OneBrowser.exe");
        let keep = b.join("Downloads/normal.exe");
        let mut sample = [0u8; 68];
        sample[..2].copy_from_slice(b"MZ");
        sample[60] = 64;
        sample[64..].copy_from_slice(b"PE\0\0");
        for exe in [&x, &y, &z, &music, &pictures, &videos, &ignored] {
            fs::create_dir_all(exe.parent().unwrap()).unwrap();
            fs::write(exe, sample).unwrap();
        }
        fs::write(&keep, [sample.as_slice(), &[2]].concat()).unwrap();
        // This fixture simulates hash cleanup under a regular test account.
        // The ACL pass has a separate multi-profile test with a mock backend.
        let mut rules = scan::rules();
        for r in &mut rules {
            r.harden.clear();
        }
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
            all_profiles(run, &scan::Index::fixture(&rules), profiles, false).unwrap(),
            1
        );
        assert!(ignored.exists() && keep.exists());
        assert!(!x.exists() && !y.exists() && !z.exists());
        assert!(!music.exists() && !pictures.exists() && !videos.exists());
        let file = fs::read_dir(dir.join("PUA-Killer/Logs"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let text = fs::read_to_string(file).unwrap();
        let debug = format!(
            "DEBUG | active_rules={} | profiles_scanned=3 | files_scanned=7 | bytes_hashed=477",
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
            "DONE | removed=6 | review=0 | skipped=4 | failed=0",
        ] {
            assert!(text.contains(needle), "{needle}");
        }
        assert_eq!(text.matches("REMOVED |").count(), 6);
        assert!(!text.contains("NoRegistration"));
        fs::remove_dir_all(dir).unwrap();
    }
}
