//! Built-in workstation policy. No package commands or arguments come from
//! the catalog. Only verified registrations in the calling account’s scope can uninstall.
//! Classic per-profile editors are handled independently in wps_profile.
use crate::{authenticode, cleanup::Run, hardening, scan, session, wps_access, wps_msi};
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
                break Err(io::Error::other("WPS editor open, preserving unsaved work"));
            }
            next = Process32NextW(snapshot, &mut item);
        };
        let _ = CloseHandle(snapshot);
        result
    }
}

pub(crate) fn verify_signer(file: &File, path: &std::path::Path) -> io::Result<()> {
    for signer in SIGNERS {
        if authenticode::matches_publisher(file, path, signer)? {
            return Ok(());
        }
    }
    Err(io::Error::other("Unexpected WPS Office signer"))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    Machine,
    Owner,
}

fn run_quiet(roots: &[PathBuf], release: &str, quiet: &str, scope: Scope) -> io::Result<String> {
    let (suite, exe) = quiet_target(roots, release, quiet)
        .ok_or_else(|| io::Error::other("No matching supported WPS quiet uninstall entry"))?;
    if scope == Scope::Owner {
        session::require_standard_user()?;
    } else {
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
    verify_signer(&file, &exe)?;
    let mut child = Command::new(&exe)
        .arg("/S")
        .current_dir(utility)
        .creation_flags(CREATE_NO_WINDOW.0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    // Windows has already opened the verified image. Let the vendor remove it.
    drop(file);
    drop(pins);
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            if !status.success() {
                return Err(io::Error::other(format!(
                    "WPS uninstaller returned {status}"
                )));
            }
            break;
        }
        if start.elapsed() > Duration::from_secs(180) {
            return Err(io::Error::other(
                "WPS uninstall still running, removal unconfirmed",
            ));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    if scope == Scope::Owner {
        confirm_version_gone(&suite.join(release))?;
        return Ok(format!(
            "Verified current-user WPS uninstall | version={release}"
        ));
    }
    let editor = suite.join(release).join(r"office6\wps.exe");
    if !matches!(fs::symlink_metadata(&editor), Err(e) if e.kind()==io::ErrorKind::NotFound) {
        return Err(io::Error::other("WPS editor removal unconfirmed"));
    }
    Ok(format!(
        "Verified WPS machine EXE removal | version={release}"
    ))
}

fn confirm_version_gone(dir: &std::path::Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(io::Error::other(
            "WPS version folder remains or cannot be checked, uninstall unconfirmed",
        )),
    }
}

fn attempt(
    reg: &RegKey,
    subkey: &str,
    roots: &[PathBuf],
    scope: Scope,
    index: &crate::scan::Index<'_>,
) -> io::Result<String> {
    let key = reg.open_subkey_with_flags(subkey, KEY_READ)?;
    let name: String = key.get_value("DisplayName")?;
    let publisher: String = key.get_value("Publisher")?;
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
        let quiet: String = key
            .get_value("QuietUninstallString")
            .map_err(|_| io::Error::other("WPS has no registered silent uninstaller"))?;
        run_quiet(roots, &release, &quiet, scope)?
    };
    drop(key);
    match reg.open_subkey_with_flags(subkey, KEY_READ) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(detail),
        _ => Err(io::Error::other("Cannot confirm WPS registration removal")),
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
    let mut found = false;
    for (view, bits) in [(KEY_WOW64_32KEY, 32), (KEY_WOW64_64KEY, 64)] {
        let reg = match RegKey::predef(hive).open_subkey_with_flags(KEY, KEY_READ | view) {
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
            drop(key);
            found = true;
            log.pending(&format!("UNINSTALL CHECK | {name} | {label} {bits}-bit"))?;
            log.uninstall_result(attempt(&reg, &sub, roots, scope, index))?;
        }
    }
    if !found && scope == Scope::Owner {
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
