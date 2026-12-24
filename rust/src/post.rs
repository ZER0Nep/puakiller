//! Follow-up checks never execute a shortcut or a command from a profile.
use crate::{
    cleanup::{self, Run},
    library::Cleanup,
    scan, wps, wps_profile,
};
use std::{
    collections::HashSet,
    fs,
    io::{self, Read, Seek},
    path::{Path, PathBuf},
};
use winreg::{RegKey, enums::*};

type Removed<'a> = (&'a Path, &'a str, &'a Cleanup);
type Outcome = (String, io::Result<()>);

// Parse only local LinkInfo paths. Never ask the Shell to resolve a target,
// read icons, contact a network share or process command-line arguments.
fn target(data: &[u8]) -> Option<String> {
    fn dword(d: &[u8], i: usize) -> Option<usize> {
        Some(u32::from_le_bytes(d.get(i..i + 4)?.try_into().ok()?) as usize)
    }
    const CLSID: [u8; 16] = [1, 20, 2, 0, 0, 0, 0, 0, 192, 0, 0, 0, 0, 0, 0, 70];
    if dword(data, 0)? != 76 || data.get(4..20)? != CLSID {
        return None;
    }
    let flags = dword(data, 20)?;
    if flags & 2 == 0 || flags & (0x20 | 0x100 | 0x200 | 0x1000 | 0x20000 | 0x2000000) != 0 {
        return None;
    }
    let mut at = 76;
    if flags & 1 != 0 {
        at += 2 + u16::from_le_bytes(data.get(76..78)?.try_into().ok()?) as usize;
    }
    let info = data.get(at..)?;
    let info = info.get(..dword(info, 0)?)?;
    let header = dword(info, 4)?;
    if !(header == 28 || header >= 36) || dword(info, 8)? != 1 || dword(info, 20)? != 0 {
        return None;
    }
    let string = |slot| -> Option<&str> {
        let off = dword(info, slot)?;
        if off < header {
            return None;
        }
        let field = info.get(off..)?;
        let bytes = &field[..field.iter().position(|&b| b == 0)?];
        if !bytes.is_ascii() {
            return None;
        }
        std::str::from_utf8(bytes).ok()
    };
    let path = string(16)?;
    if !string(24)?.is_empty() || !path.as_bytes().get(1..3).is_some_and(|s| s == b":\\") {
        return None;
    }
    if header >= 36 {
        for (i, expected) in [(28, path), (32, "")] {
            let offset = dword(info, i)?;
            if offset == 0 {
                continue;
            }
            if offset < header {
                return None;
            }
            let raw = info.get(offset..)?;
            let units: Vec<_> = expected
                .encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect();
            if !raw.starts_with(&units) {
                return None;
            }
        }
    }
    Some(path.to_owned())
}

fn orphan(link: &Path, items: &[Removed<'_>]) -> io::Result<Option<String>> {
    let _pins = wps_profile::pin_ancestors(link)?;
    let (mut f, n) = scan::open_binary(link, true)?;
    if !(104..=65536).contains(&n) {
        return Ok(None);
    }
    let mut data = vec![0; n as usize];
    f.read_exact(&mut data)?;
    let Some(value) = target(&data) else {
        return Ok(None);
    };
    let Some((exe, _, _)) = items.iter().find(|(path, _, opt)| {
        opt.remove_orphaned_shortcuts
            && path
                .as_os_str()
                .eq_ignore_ascii_case(std::ffi::OsStr::new(&value))
    }) else {
        return Ok(None);
    };
    if !matches!(fs::symlink_metadata(exe),Err(e) if e.kind()==io::ErrorKind::NotFound) {
        return Ok(None);
    }
    f.rewind()?;
    scan::file_digest(f).map(Some)
}

fn shortcuts(home: &Path, items: &[Removed<'_>], out: &mut Vec<Outcome>) {
    let start = home.join(r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs");
    let mut stack = vec![(start, 0)];
    let mut seen = 0;
    while let Some((dir, depth)) = stack.pop() {
        let files = match scan::check_path(&dir).and_then(|_| fs::read_dir(&dir)) {
            Ok(files) => files,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                out.push((dir.display().to_string(), Err(e)));
                continue;
            }
        };
        for file in files {
            seen += 1;
            if seen > 4096 {
                out.push((
                    dir.display().to_string(),
                    Err(io::Error::other("Start Menu scan limit")),
                ));
                return;
            }
            let file = match file {
                Ok(f) => f,
                Err(e) => {
                    out.push((dir.display().to_string(), Err(e)));
                    continue;
                }
            };
            let path = file.path();
            let Ok(kind) = file.file_type() else { continue };
            if kind.is_dir() && depth < 2 {
                stack.push((path, depth + 1));
                continue;
            }
            if !kind.is_file()
                || !path
                    .extension()
                    .is_some_and(|s| s.eq_ignore_ascii_case("lnk"))
            {
                continue;
            }
            let result = match orphan(&path, items) {
                Ok(Some(hash)) => cleanup::remove_link(&path, &hash),
                Ok(None) => continue,
                Err(e) => Err(e),
            };
            out.push((
                format!("orphaned Start Menu link | {}", path.display()),
                result,
            ));
        }
    }
}

fn empty_dir(dir: &Path) -> io::Result<bool> {
    let _pins = wps_profile::pin_ancestors(dir)?;
    scan::check_path(dir)?;
    if fs::read_dir(dir)?.next().transpose()?.is_some() {
        return Ok(false);
    }
    // Only the verified directory handle is eligible. Windows rejects a
    // nonempty directory even if another process added a file after enumeration.
    use std::os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    };
    use windows::Win32::{Foundation::HANDLE, Storage::FileSystem::*};
    let f = fs::OpenOptions::new()
        .access_mode(DELETE.0 | FILE_READ_ATTRIBUTES.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_BACKUP_SEMANTICS.0)
        .share_mode(0)
        .open(dir)?;
    let m = f.metadata()?;
    if !m.is_dir()
        || m.file_attributes()
            & (FILE_ATTRIBUTE_REPARSE_POINT.0
                | FILE_ATTRIBUTE_READONLY.0
                | FILE_ATTRIBUTE_SYSTEM.0
                | FILE_ATTRIBUTE_OFFLINE.0)
            != 0
    {
        return Err(io::Error::other("unsafe product directory"));
    }
    scan::verify_location(&f, dir)?;
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
    unsafe {
        SetFileInformationByHandle(
            HANDLE(f.as_raw_handle()),
            FileDispositionInfo,
            (&raw const disposition).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    }
    .map_err(io::Error::other)?;
    drop(f);
    if !matches!(fs::symlink_metadata(dir),Err(e) if e.kind()==io::ErrorKind::NotFound) {
        return Err(io::Error::other("directory removal unconfirmed"));
    }
    Ok(true)
}

fn directories(home: &Path, path: &Path, id: &str) -> Vec<PathBuf> {
    let Some(bin) = path.parent() else {
        return vec![];
    };
    if id == "wps-office" {
        let Some(version) = bin.parent() else {
            return vec![];
        };
        let Some(suite) = version.parent() else {
            return vec![];
        };
        if bin.ends_with("office6")
            && version
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(wps::version)
            && wps_profile::allowed_suite(home, suite)
        {
            return vec![bin.to_owned(), version.to_owned(), suite.to_owned()];
        }
    } else if let Ok(rel) = bin.strip_prefix(home.join("AppData")) {
        let rel = rel.to_string_lossy().replace('\\', "/");
        if crate::library::hardening_target(&rel).is_some_and(|leaf| {
            leaf.chars()
                .filter(char::is_ascii_alphanumeric)
                .collect::<String>()
                .eq_ignore_ascii_case(&id.replace('-', ""))
        }) {
            return vec![bin.to_owned()];
        }
    }
    vec![]
}

pub(crate) fn tidy(home: &Path, items: &[Removed<'_>]) -> Vec<Outcome> {
    let mut out = vec![];
    if items.iter().any(|(_, _, c)| c.remove_orphaned_shortcuts) {
        shortcuts(home, items, &mut out)
    }
    let mut dirs = HashSet::new();
    for (path, id, opt) in items {
        if opt.remove_empty_directories {
            dirs.extend(directories(home, path, id))
        }
    }
    let mut dirs: Vec<_> = dirs.into_iter().collect();
    dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
    for d in dirs {
        let res = match empty_dir(&d) {
            Ok(false) => continue,
            Ok(true) => Ok(()),
            Err(e) => Err(e),
        };
        out.push((format!("empty product folder | {}", d.display()), res))
    }
    for (path, id, c) in items {
        if c.verify_uninstall
            && !matches!(fs::symlink_metadata(path),Err(e) if e.kind()==io::ErrorKind::NotFound)
        {
            out.push((
                format!("VERIFY | {id} | {}", path.display()),
                Err(io::Error::other("removal no longer confirmed")),
            ))
        }
    }
    out
}

fn registrations(
    log: &mut Run,
    index: &scan::Index<'_>,
    root: &RegKey,
    scope: &str,
    office: bool,
) -> io::Result<()> {
    let mut seen = HashSet::new();
    for view in [KEY_WOW64_32KEY, KEY_WOW64_64KEY] {
        let reg = match root.open_subkey_with_flags(
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
            KEY_READ | view,
        ) {
            Ok(r) => r,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                log.note(&format!("VERIFY | {scope} | registry unavailable | {e}"))?;
                continue;
            }
        };
        for key in reg.enum_keys().flatten() {
            let Ok(app) = reg.open_subkey_with_flags(&key, KEY_READ) else {
                continue;
            };
            let Ok(name) = app.get_value::<String, _>("DisplayName") else {
                continue;
            };
            let publisher = app.get_value::<String, _>("Publisher").unwrap_or_default();
            let product = index.residual(&name, &publisher, scope == "machine", office);
            if let Some(id) = product
                && seen.insert(name.clone())
            {
                let location = app
                    .get_value::<String, _>("InstallLocation")
                    .unwrap_or_default();
                log.note(&format!("VERIFY | {scope} | {id} | registration remains | {name} | registered location={location}"))?;
            }
        }
    }
    if office {
        for exe in wps::EDITORS {
            let key = format!(r"Software\Classes\Applications\{exe}\shell\open\command");
            if let Ok(k) = root.open_subkey_with_flags(&key, KEY_READ)
                && let Ok(value) = k.get_value::<String, _>("")
                && value.to_ascii_lowercase().contains(r"\wps office\")
            {
                log.note(&format!(
                    "VERIFY | {scope} | WPS Explorer registration remains | {exe}"
                ))?;
            }
        }
    }
    Ok(())
}

pub(crate) fn verify_machine(log: &mut Run, index: &scan::Index<'_>) -> io::Result<()> {
    let root = RegKey::predef(HKEY_LOCAL_MACHINE);
    registrations(log, index, &root, "machine", index.wps_inventory())?;
    if index.wps_inventory()
        && let Ok(printers) = root
            .open_subkey_with_flags(r"SYSTEM\CurrentControlSet\Control\Print\Printers", KEY_READ)
    {
        for name in printers.enum_keys().flatten() {
            if name.to_ascii_lowercase().starts_with("wps ") {
                log.note(&format!(
                    "VERIFY | WPS printer registration remains | {name}"
                ))?;
            }
        }
    }
    Ok(())
}

pub(crate) fn verify_profile(
    log: &mut Run,
    index: &scan::Index<'_>,
    sid: &str,
    home: &Path,
    office: bool,
) -> io::Result<()> {
    if !office && !index.verify_registry() && index.policies().next().is_none() {
        return Ok(());
    }
    let scope = home.display().to_string();
    match crate::hive::profile(sid, home) {
        Ok(crate::hive::Profile::Live(hive)) => registrations(log, index, &hive, &scope, office)?,
        Ok(crate::hive::Profile::Offline(records)) => {
            let mut seen = HashSet::new();
            for (name, publisher) in records {
                if let Some(id) = index.residual(&name, &publisher, false, office)
                    && seen.insert(id.clone())
                {
                    log.note(&format!(
                        "VERIFY | {scope} | {id} | offline registration remains | {name}"
                    ))?;
                }
            }
        }
        Err(e) => log.note(&format!("VERIFY | {scope} | registry unavailable | {e}"))?,
    }
    if office {
        for note in wps_profile::remaining_versions(home) {
            log.note(&note)?;
        }
    }
    Ok(())
}

pub(crate) fn verify_current(log: &mut Run, index: &scan::Index<'_>) -> io::Result<()> {
    registrations(
        log,
        index,
        &RegKey::predef(HKEY_CURRENT_USER),
        "current user",
        false,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn link(path: &str) -> Vec<u8> {
        let mut b = vec![0u8; 76 + 28];
        b[0] = 76;
        b[4..20].copy_from_slice(&[1, 20, 2, 0, 0, 0, 0, 0, 192, 0, 0, 0, 0, 0, 0, 70]);
        b[20] = 2;
        b[80] = 28;
        b[84] = 1;
        b[92] = 28;
        b.extend(path.as_bytes());
        b.push(0);
        b[100] = (b.len() - 76) as u8;
        b.push(0);
        b[76] = (b.len() - 76) as u8;
        b
    }
    #[test]
    fn short_links_with_arguments_and_network_targets_are_preserved() {
        let path = r"C:\Users\Owner\Apps\Example\viewer.exe";
        let mut b = link(path);
        assert_eq!(target(&b).as_deref(), Some(path));
        for n in 0..b.len() {
            assert!(target(&b[..n]).is_none());
        }
        b[20] |= 32;
        assert!(target(&b).is_none());
        assert!(target(&link(r"\\server\share\file.exe")).is_none());
    }
    #[test]
    fn empty_only_and_exact_missing_targets() {
        let home = std::env::temp_dir().join(format!("pk-post-{}", std::process::id()));
        fs::create_dir(&home).unwrap();
        let suite = home.join(r"AppData\Local\Kingsoft\WPS Office");
        let dir = suite.join(r"12.0.0.1\office6");
        fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("wps.exe");
        let linkpath = home.join("WPS.lnk");
        fs::write(&linkpath, link(exe.to_str().unwrap())).unwrap();
        let items = [(exe.as_path(), "wps-office", scan::office_policy().unwrap())];
        assert!(orphan(&linkpath, &items).unwrap().is_some());
        fs::write(&exe, b"new installation").unwrap();
        assert!(orphan(&linkpath, &items).unwrap().is_none());
        fs::write(suite.join("notes.docx"), b"keep").unwrap();
        assert!(!empty_dir(&dir).unwrap());
        fs::remove_file(exe).unwrap();
        assert!(empty_dir(&dir).unwrap());
        assert!(!empty_dir(&suite).unwrap());
        assert!(suite.join("notes.docx").exists());
        assert!(directories(&home, &home.join(r"Documents\report.exe"), "example").is_empty());
        fs::remove_dir_all(home).unwrap();
    }
}
