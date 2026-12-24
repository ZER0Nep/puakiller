//! Built-in workstation policy. No package commands or arguments come from
//! the catalog. Verified profile registrations can uninstall as their exact,
//! non-elevated signed-in owner; machine registrations run only under SYSTEM.
//! Classic per-profile editors are handled independently in wps_profile.
use crate::{authenticode, cleanup::Run, hardening, scan, session, wps_access, wps_msi, wps_owner};
use std::{
    fs::{self, File},
    io,
    os::windows::{fs::OpenOptionsExt, process::CommandExt},
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use windows::Win32::{
    Foundation::{CloseHandle, ERROR_NO_MORE_FILES},
    Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ},
    System::{
        Diagnostics::ToolHelp::*, RemoteDesktop::ProcessIdToSessionId, Threading::CREATE_NO_WINDOW,
    },
};
use winreg::{RegKey, enums::*};

const KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";
const SIGNERS: &[&str] = &[
    "Zhuhai Kingsoft Office Software Co., Ltd.",
    "Zhuhai Kingsoft Office Software Co.,Ltd",
    "WPS SOFTWARE PTE. LTD.",
    "Beijing Kingsoft Office Software, Inc.",
];

pub(crate) fn version(value: &str) -> bool {
    let mut parts = value.split('.');
    (0..4).all(|_| {
        parts
            .next()
            .is_some_and(|p| (1..=6).contains(&p.len()) && p.bytes().all(|c| c.is_ascii_digit()))
    }) && parts.next().is_none()
}

pub(crate) fn office_name(name: &str) -> bool {
    let name = name.trim().to_ascii_lowercase();
    ["wps office", "kingsoft office"].iter().any(|product| {
        name == *product
            || name
                .strip_prefix(product)
                .and_then(|tail| tail.strip_prefix(" ("))
                .and_then(|v| v.strip_suffix(')'))
                .is_some_and(version)
    })
}

pub(crate) fn is_wps(name: &str, publisher: &str) -> bool {
    office_name(name)
        && (publisher.eq_ignore_ascii_case("Kingsoft Corp.")
            || publisher.eq_ignore_ascii_case("Kingsoft Office Software Inc.")
            || SIGNERS.iter().any(|s| s.eq_ignore_ascii_case(publisher)))
}

// Require the registered quiet command to describe precisely this known
// layout. Reconstruct the path and switch instead of interpreting any string.
fn quiet_target(roots: &[PathBuf], release: &str, quiet: &str) -> Option<(PathBuf, PathBuf)> {
    if !version(release) {
        return None;
    }
    for root in roots {
        let suite = root.join(r"Kingsoft\WPS Office");
        let app = suite.join(release).join(r"utility\uninst.exe");
        let command = quiet.strip_suffix(" /S")?;
        let path = command.strip_prefix('"')?.strip_suffix('"')?;
        if app
            .as_os_str()
            .eq_ignore_ascii_case(std::ffi::OsStr::new(path))
        {
            return Some((suite, app));
        }
    }
    None
}

fn quiet_from_registration(
    roots: &[PathBuf],
    release: &str,
    quiet: Option<&str>,
    uninstall: Option<&str>,
) -> io::Result<(String, &'static str)> {
    for (value, source) in [
        (quiet, "QuietUninstallString"),
        (uninstall, "UninstallString"),
    ] {
        if let Some(value) = value {
            if quiet_target(roots, release, value).is_some() {
                return Ok((value.to_owned(), source));
            }
            // WPS commonly registers only its quoted executable. Construct
            // the known /S switch after matching the entire path; never pass
            // through arbitrary arguments or ask a shell to interpret it.
            let path = value
                .strip_prefix('"')
                .and_then(|p| p.strip_suffix('"'))
                .unwrap_or(value);
            let candidate = format!("\"{path}\" /S");
            if quiet_target(roots, release, &candidate).is_some() {
                return Ok((candidate, source));
            }
        }
    }
    Err(io::Error::other(
        "No supported WPS uninstall command | expected exact utility\\uninst.exe path, optionally followed by /S",
    ))
}

pub(crate) const EDITORS: [&str; 4] = ["wps.exe", "et.exe", "wpp.exe", "wpspdf.exe"];

pub(crate) fn editors_closed() -> io::Result<()> {
    // Never force-close editors to remove an installation.
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).map_err(io::Error::other)?;
        let mut item = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut next = Process32FirstW(snapshot, &mut item);
        let result = loop {
            if let Err(e) = next {
                break if e.code() == ERROR_NO_MORE_FILES.to_hresult() {
                    Ok(())
                } else {
                    Err(io::Error::other(e))
                };
            }
            let len = item
                .szExeFile
                .iter()
                .position(|&n| n == 0)
                .unwrap_or(item.szExeFile.len());
            let name = String::from_utf16_lossy(&item.szExeFile[..len]);
            if EDITORS.iter().any(|n| name.eq_ignore_ascii_case(n)) {
                break Err(io::Error::other(format!(
                    "WPS editor open, preserving unsaved work | process={name:?} | pid={}",
                    item.th32ProcessID
                )));
            }
            next = Process32NextW(snapshot, &mut item);
        };
        let _ = CloseHandle(snapshot);
        result
    }
}

pub(crate) fn trusted_signer(file: &File, path: &std::path::Path) -> io::Result<&'static str> {
    for signer in SIGNERS {
        if authenticode::matches_publisher(file, path, signer)? {
            return Ok(signer);
        }
    }
    Err(io::Error::other("Unexpected WPS Office signer"))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    Machine,
    Owner,
}

enum VendorProcess {
    Current(std::process::Child),
    Owner(wps_owner::Process),
}
impl VendorProcess {
    fn try_wait(&mut self) -> io::Result<Option<u32>> {
        match self {
            Self::Current(child) => child
                .try_wait()
                .map(|s| s.map(|s| s.code().unwrap_or(-1) as u32)),
            Self::Owner(child) => child.try_wait(),
        }
    }
}

fn run_quiet(
    log: &mut Run,
    roots: &[PathBuf],
    release: &str,
    quiet: &str,
    scope: Scope,
    owner: Option<&wps_owner::Owner>,
) -> io::Result<String> {
    let (suite, exe) = quiet_target(roots, release, quiet)
        .ok_or_else(|| io::Error::other("No matching supported WPS quiet uninstall entry"))?;
    if scope == Scope::Owner && owner.is_none() {
        session::require_standard_user()?;
    } else if scope == Scope::Machine {
        let mut id = u32::MAX;
        unsafe { ProcessIdToSessionId(std::process::id(), &mut id) }.map_err(io::Error::other)?;
        if id != 0 || !session::system()? {
            return Err(io::Error::other(
                "Machine EXE removal requires noninteractive SYSTEM",
            ));
        }
    }
    let utility = exe.parent().unwrap();
    let mut pins = Vec::new();
    for p in utility.ancestors().collect::<Vec<_>>().into_iter().rev() {
        let f = hardening::pin_directory(p)?;
        if scope == Scope::Machine && p.starts_with(suite.parent().unwrap()) {
            wps_access::require_admin_control(&f)?;
        }
        pins.push(f);
    }
    let file = File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(&exe)?;
    scan::check_path(&exe)?;
    scan::verify_location(&file, &exe)?;
    if scope == Scope::Machine {
        wps_access::require_admin_control(&file)?;
    }
    let signer = trusted_signer(&file, &exe)?;
    log.note(&format!(
        "WPS UNINSTALL VERIFIED | exe={} | signer={signer:?} | bytes={}",
        exe.display(),
        file.metadata()?.len()
    ))?;
    log.pending(&format!(
        "WPS UNINSTALL START | exe={} | version={release} | identity={} | args=/S",
        exe.display(),
        owner.map_or_else(
            || if scope == Scope::Machine {
                "SYSTEM machine".into()
            } else {
                "current non-elevated owner".into()
            },
            |o| format!("non-elevated profile owner session={}", o.session)
        )
    ))?;
    let started = Instant::now();
    let mut child = if let Some(owner) = owner {
        VendorProcess::Owner(owner.spawn(&exe)?)
    } else {
        VendorProcess::Current(
            Command::new(&exe)
                .arg("/S")
                .current_dir(utility)
                .creation_flags(CREATE_NO_WINDOW.0)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        )
    };
    // Windows has already opened the verified image. Let the vendor remove it.
    drop(file);
    drop(pins);
    let mut next_progress = Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait()? {
            log.note(&format!(
                "WPS UNINSTALL EXIT | exe={} | exit_code={status} | elapsed_ms={}",
                exe.display(),
                started.elapsed().as_millis()
            ))?;
            if status != 0 {
                return Err(io::Error::other(format!(
                    "WPS uninstaller returned {status}"
                )));
            }
            break;
        }
        if started.elapsed() > Duration::from_secs(180) {
            return Err(io::Error::other(
                "WPS uninstall still running after 180s, removal unconfirmed; editor cleanup will recheck locks",
            ));
        }
        if started.elapsed() >= next_progress {
            log.note(&format!(
                "WPS UNINSTALL WAIT | exe={} | phase=process | elapsed_ms={}",
                exe.display(),
                started.elapsed().as_millis()
            ))?;
            next_progress += Duration::from_secs(10);
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    // Some vendor launchers return before their worker finishes. Give the
    // worker the rest of the same bounded deadline before declaring failure.
    loop {
        let result = if scope == Scope::Owner {
            confirm_version_gone(&suite.join(release))
        } else {
            confirm_version_gone(&suite.join(release).join(r"office6\wps.exe"))
        };
        match result {
            Ok(()) => break,
            Err(e) if started.elapsed() >= Duration::from_secs(180) => return Err(e),
            Err(_) => (),
        }
        if started.elapsed() >= next_progress {
            log.note(&format!(
                "WPS UNINSTALL WAIT | exe={} | phase=files | elapsed_ms={}",
                exe.display(),
                started.elapsed().as_millis()
            ))?;
            next_progress += Duration::from_secs(10);
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Ok(format!(
        "Verified WPS {} uninstall | version={release} | elapsed_ms={}",
        if scope == Scope::Owner {
            "profile-owner"
        } else {
            "machine EXE"
        },
        started.elapsed().as_millis()
    ))
}

fn confirm_version_gone(dir: &std::path::Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(io::Error::other(format!(
            "WPS path remains or cannot be checked, uninstall unconfirmed | path={}",
            dir.display()
        ))),
    }
}

fn attempt(
    log: &mut Run,
    reg: &RegKey,
    subkey: &str,
    roots: &[PathBuf],
    scope: Scope,
    index: &crate::scan::Index<'_>,
    owner: Option<&wps_owner::Owner>,
) -> io::Result<String> {
    let key = reg.open_subkey_with_flags(subkey, KEY_READ)?;
    let name: String = key.get_value("DisplayName")?;
    let publisher: String = key.get_value("Publisher")?;
    log.note(&format!("WPS REGISTRATION | key={subkey:?} | DisplayName={name:?} | Publisher={publisher:?} | DisplayVersion={:?} | InstallLocation={:?} | QuietUninstallString={:?} | WindowsInstaller={:?}",
        key.get_value::<String, _>("DisplayVersion").ok(), key.get_value::<String, _>("InstallLocation").ok(),
        key.get_value::<String, _>("QuietUninstallString").ok(), key.get_value::<u32, _>("WindowsInstaller").ok()))?;
    log.note(&format!(
        "WPS REGISTRATION | UninstallString={:?}",
        key.get_value::<String, _>("UninstallString").ok()
    ))?;
    if !is_wps(&name, &publisher)
        || index
            .installed(&name, &publisher, scope == Scope::Machine)
            .is_none()
    {
        return Err(io::Error::other("WPS product and publisher not verified"));
    }
    editors_closed()?;
    let detail = if key.get_value::<u32, _>("WindowsInstaller").ok() == Some(1) {
        if scope == Scope::Owner {
            return Err(io::Error::other(
                "Per-user MSI requires Windows Installed apps",
            ));
        }
        wps_msi::remove(subkey, &name, &publisher)?
    } else {
        if !["Kingsoft Office", "WPS Office"]
            .iter()
            .any(|n| subkey.eq_ignore_ascii_case(n))
        {
            return Err(io::Error::other("Unexpected WPS EXE registration ID"));
        }
        let release: String = key.get_value("DisplayVersion")?;
        let quiet = key.get_value::<String, _>("QuietUninstallString").ok();
        let uninstall = key.get_value::<String, _>("UninstallString").ok();
        let (quiet, source) =
            quiet_from_registration(roots, &release, quiet.as_deref(), uninstall.as_deref())?;
        log.note(&format!(
            "WPS UNINSTALL COMMAND | source={source} | command={quiet:?}"
        ))?;
        run_quiet(log, roots, &release, &quiet, scope, owner)?
    };
    drop(key);
    let started = Instant::now();
    loop {
        match reg.open_subkey_with_flags(subkey, KEY_READ) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(detail),
            _ if started.elapsed() >= Duration::from_secs(5) => {
                return Err(io::Error::other(format!(
                    "Cannot confirm WPS registration removal | key={subkey:?}"
                )));
            }
            _ => std::thread::sleep(Duration::from_millis(100)),
        }
    }
}

pub(crate) fn uninstall(
    log: &mut Run,
    roots: &[PathBuf],
    index: &crate::scan::Index<'_>,
) -> io::Result<()> {
    if !session::system()? {
        return Err(io::Error::other("WPS policy requires SYSTEM"));
    }
    registered(log, roots, Scope::Machine, index)
}

pub(crate) fn uninstall_current(
    log: &mut Run,
    local: &std::path::Path,
    index: &crate::scan::Index<'_>,
) -> io::Result<()> {
    session::require_standard_user()?;
    if !session::fixed_disk(local) {
        return Err(io::Error::other("WPS uninstall requires local AppData"));
    }
    registered(log, &[local.to_owned()], Scope::Owner, index)
}

fn registered(
    log: &mut Run,
    roots: &[PathBuf],
    scope: Scope,
    index: &crate::scan::Index<'_>,
) -> io::Result<()> {
    let (hive, label) = match scope {
        Scope::Machine => (HKEY_LOCAL_MACHINE, "HKLM"),
        Scope::Owner => (HKEY_CURRENT_USER, "HKCU"),
    };
    registered_at(log, roots, scope, index, &RegKey::predef(hive), label, None)
}

fn registered_at(
    log: &mut Run,
    roots: &[PathBuf],
    scope: Scope,
    index: &crate::scan::Index<'_>,
    parent: &RegKey,
    label: &str,
    owner: Option<&wps_owner::Owner>,
) -> io::Result<()> {
    let mut found = false;
    let mut attempted = std::collections::HashSet::new();
    for (view, bits) in [(KEY_WOW64_32KEY, 32), (KEY_WOW64_64KEY, 64)] {
        let reg = match parent.open_subkey_with_flags(KEY, KEY_READ | view) {
            Ok(r) => r,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                log.uninstall_result(Err(e))?;
                continue;
            }
        };
        // Snapshot names before any MSI/uninstaller changes the registry.
        let subkeys = match reg.enum_keys().collect::<io::Result<Vec<_>>>() {
            Ok(keys) => keys,
            Err(e) => {
                log.uninstall_result(Err(e))?;
                continue;
            }
        };
        for sub in subkeys {
            let Ok(key) = reg.open_subkey_with_flags(&sub, KEY_READ) else {
                continue;
            };
            let Ok(name) = key.get_value::<String, _>("DisplayName") else {
                continue;
            };
            if !office_name(&name)
                || index
                    .installed(
                        &name,
                        &key.get_value::<String, _>("Publisher").unwrap_or_default(),
                        scope == Scope::Machine,
                    )
                    .is_none()
            {
                continue;
            }
            found = true;
            let identity = (
                sub.to_ascii_lowercase(),
                key.get_value::<String, _>("DisplayVersion")
                    .unwrap_or_default(),
                key.get_value::<String, _>("QuietUninstallString")
                    .unwrap_or_default()
                    .to_ascii_lowercase(),
                key.get_value::<String, _>("UninstallString")
                    .unwrap_or_default()
                    .to_ascii_lowercase(),
            );
            drop(key);
            if !attempted.insert(identity) {
                log.note(&format!("WPS UNINSTALL DEBUG | duplicate registration view | {label} {bits}-bit | key={sub:?}"))?;
                continue;
            }
            log.pending(&format!("UNINSTALL CHECK | {name} | {label} {bits}-bit"))?;
            let result = attempt(log, &reg, &sub, roots, scope, index, owner);
            log.uninstall_result(result)?;
        }
    }
    if !found && scope == Scope::Owner && owner.is_none() {
        let suite = roots[0].join(r"Kingsoft\WPS Office");
        if !matches!(fs::symlink_metadata(&suite),Err(e) if e.kind()==io::ErrorKind::NotFound) {
            log.note("WPS | no current-user registration | checking for remaining installations")?;
            let remains = fs::read_dir(suite).map_or(true, |mut entries| {
                entries.any(|v| v.map_or(true, |e| e.file_name().to_str().is_some_and(version)))
            });
            if remains {
                log.uninstall_result(Err(io::Error::other(
                    "WPS files without a verified uninstall registration",
                )))?;
            }
        } else {
            log.note("WPS | no current-user installation found")?;
        }
    }
    Ok(())
}

pub(crate) fn uninstall_profile(
    log: &mut Run,
    sid: &str,
    home: &std::path::Path,
    index: &crate::scan::Index<'_>,
) -> io::Result<()> {
    if !session::system()? || !session::fixed_disk(home) {
        return Err(io::Error::other(
            "Profile uninstall requires SYSTEM and a local profile",
        ));
    }
    let root = match RegKey::predef(HKEY_USERS).open_subkey_with_flags(sid, KEY_READ) {
        Ok(root) => root,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            log.note(&format!(
                "WPS OWNER | {} | hive not loaded; using verified editor cleanup",
                home.display()
            ))?;
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    // Avoid acquiring another account's token unless this hive has a WPS entry.
    let listed = [KEY_WOW64_32KEY, KEY_WOW64_64KEY].iter().any(|view| {
        let Ok(reg) = root.open_subkey_with_flags(KEY, KEY_READ | *view) else {
            return false;
        };
        reg.enum_keys().flatten().any(|sub| {
            let Ok(key) = reg.open_subkey_with_flags(sub, KEY_READ) else {
                return false;
            };
            let name = key
                .get_value::<String, _>("DisplayName")
                .unwrap_or_default();
            let publisher = key.get_value::<String, _>("Publisher").unwrap_or_default();
            is_wps(&name, &publisher) && index.installed(&name, &publisher, false).is_some()
        })
    });
    if !listed {
        return Ok(());
    }
    let owner = match wps_owner::Owner::find(sid, |message| {
        log.note(&format!("WPS OWNER DEBUG | {} | {message}", home.display()))
    })? {
        Some(owner) => owner,
        None => {
            log.note(&format!("WPS OWNER | {} | no matching signed-in standard-user token; using verified editor cleanup", home.display()))?;
            return Ok(());
        }
    };
    log.note(&format!(
        "WPS OWNER | {} | sid={sid} | session={} | elevated=false",
        home.display(),
        owner.session
    ))?;
    registered_at(
        log,
        &[home.join(r"AppData\Local")],
        Scope::Owner,
        index,
        &root,
        &format!(r"HKU\{sid}"),
        Some(&owner),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    #[test]
    fn owner_uninstall_is_bound_to_the_current_local_directory() {
        let roots = [PathBuf::from(r"C:\Users\Owner\AppData\Local")];
        let quiet = r#""C:\Users\Owner\AppData\Local\Kingsoft\WPS Office\12.2.0.23196\utility\uninst.exe" /S"#;
        let version = "12.2.0.23196";
        assert!(quiet_target(&roots, version, quiet).is_some());
        for cmd in [
            quiet.replace("Owner", "Other"),
            quiet.replace("23196", "23197"),
            quiet.replace("WPS Office", "Kingsoft Antivirus"),
            quiet.replace("uninst.exe", "wps.exe"),
            quiet.replace(" /S", " /S extra"),
        ] {
            assert!(quiet_target(&roots, version, &cmd).is_none());
        }
        let folder = std::env::temp_dir().join(format!("wps-remains-{}", std::process::id()));
        fs::create_dir(&folder).unwrap();
        assert!(confirm_version_gone(&folder).is_err());
        fs::remove_dir(&folder).unwrap();
        assert!(confirm_version_gone(&folder).is_ok());
    }

    #[test]
    fn missing_quiet_command_uses_only_the_exact_registered_vendor_path() {
        let roots = [PathBuf::from(r"C:\Users\Owner\AppData\Local")];
        let release = "12.1.0.30319";
        let path =
            r"C:\Users\Owner\AppData\Local\Kingsoft\WPS Office\12.1.0.30319\utility\uninst.exe";
        let quoted = format!("\"{path}\"");
        let expected = format!("{quoted} /S");
        for value in [path, &quoted, &expected] {
            let (command, source) =
                quiet_from_registration(&roots, release, None, Some(value)).unwrap();
            assert_eq!(command, expected);
            assert_eq!(source, "UninstallString");
        }
        for bad in [
            format!("{quoted} /unknown"),
            path.replace("Owner", "Other"),
            path.replace("uninst.exe", "other.exe"),
            format!("{quoted} & calc.exe"),
        ] {
            assert!(quiet_from_registration(&roots, release, None, Some(&bad)).is_err());
        }
        assert!(quiet_from_registration(&roots, release, None, None).is_err());
    }

    #[test]
    fn narrow_office_identity() {
        assert!(is_wps("WPS Office (12.2.0.13489)", "Kingsoft Corp."));
        assert!(is_wps("Kingsoft Office", "WPS SOFTWARE PTE. LTD."));
        for name in [
            "Kingsoft Antivirus",
            "Kingsoft",
            "WPS Office Tools",
            "WPS Office (abc)",
            "WPS",
            "WPS Office (12.3)",
        ] {
            assert!(!is_wps(name, "Kingsoft Corp."));
        }
        assert!(!is_wps("WPS Office", "Other Corp."));
    }

    #[test]
    fn no_user_paths_other_switches_or_command_interpretation() {
        let roots = [Path::new(r"C:\Program Files (x86)").to_owned()];
        let version = "12.2.0.13489";
        let command =
            r#""C:\Program Files (x86)\Kingsoft\WPS Office\12.2.0.13489\utility\uninst.exe" /S"#;
        assert!(quiet_target(&roots, version, command).is_some());
        for input in [
            command.replace("Program Files (x86)", r"Users\Alice\AppData\Local"),
            command.replace("WPS Office", "Kingsoft Antivirus"),
            command.replace(" /S", ""),
            command.replace(" /S", " /s"),
            format!("{command} extra"),
            command.replace("uninst.exe", "other.exe"),
            command.replace(version, "11.2.0.1234"),
        ] {
            assert!(quiet_target(&roots, version, &input).is_none());
        }
        assert!(quiet_target(&roots, r"..\..\Other", command).is_none());
    }
}
