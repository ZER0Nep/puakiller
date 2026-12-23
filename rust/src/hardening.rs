//! Create an empty, protected directory for an approved absent AppData target.
//! A user with delete-child rights on the parent may still replace the directory.
use crate::{library, scan, session};
use std::{
    fs::{File, OpenOptions},
    io,
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::{Component, Path},
};
use windows::{
    Win32::{
        Foundation::{ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, HANDLE, HLOCAL, LocalFree},
        Security::{Authorization::*, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES},
        Storage::FileSystem::*,
        System::SystemServices::FILE_PERSISTENT_ACLS,
    },
    core::HSTRING,
};

const ACL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)";

pub(crate) fn protect(home: &Path, relative: &str) -> io::Result<bool> {
    if !session::system()? {
        return Err(io::Error::other(
            "Directory protection requires LocalSystem",
        ));
    }
    create_if_absent(home, relative)
}

fn create_if_absent(home: &Path, relative: &str) -> io::Result<bool> {
    let invalid = || io::Error::other("Invalid AppData protection target");
    let leaf = library::hardening_target(relative).ok_or_else(invalid)?;
    let (scope, name) = relative.rsplit_once('/').ok_or_else(invalid)?;
    if leaf != name
        || leaf.is_empty()
        || leaf.contains(['\\', ':', '\0'])
        || leaf.ends_with(['.', ' '])
        || home.parent().is_none()
        || home.components().any(|c| matches!(c, Component::ParentDir))
        || !session::fixed_disk(home)
    {
        return Err(invalid());
    }
    let appdata = home.join("AppData");
    let parent = match scope {
        "Local" => appdata.join("Local"),
        "Local/Programs" => appdata.join("Local").join("Programs"),
        "Roaming" => appdata.join("Roaming"),
        _ => return Err(invalid()),
    };

    // Keep every ancestor pinned, including the home and drive root, until the
    // atomic create finishes. Never create missing parents or follow a junction.
    let mut pins = Vec::new();
    for path in parent.ancestors().collect::<Vec<_>>().into_iter().rev() {
        match pin_directory(path) {
            Ok(file) => pins.push(file),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        }
    }
    let directory = pins.last().ok_or_else(invalid)?;
    let mut flags = 0;
    unsafe {
        GetVolumeInformationByHandleW(
            HANDLE(directory.as_raw_handle()),
            None,
            None,
            None,
            Some(&mut flags),
            None,
        )
    }
    .map_err(io::Error::other)?;
    if flags & FILE_PERSISTENT_ACLS == 0 {
        return Err(io::Error::other("Volume lacks persistent ACL support"));
    }

    let path = HSTRING::from(parent.join(leaf).as_os_str());
    let mut sd = PSECURITY_DESCRIPTOR::default();
    let result = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            &HSTRING::from(ACL),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .map_err(io::Error::other)?;
        let attrs = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: false.into(),
        };
        let result = CreateDirectoryW(&path, Some(&attrs));
        let _ = LocalFree(Some(HLOCAL(sd.0)));
        result
    };
    drop(pins);
    match result {
        Ok(()) => Ok(true),
        Err(e)
            if e.code() == ERROR_ALREADY_EXISTS.to_hresult()
                || e.code() == ERROR_FILE_EXISTS.to_hresult() =>
        {
            Ok(false)
        }
        Err(e) => Err(io::Error::other(e)),
    }
}

fn pin_directory(path: &Path) -> io::Result<File> {
    // FILE_LIST_DIRECTORY participates in sharing checks. Opening for attributes
    // alone would not reliably prevent a rename. Exclude write and delete.
    let file = OpenOptions::new()
        .read(true)
        .access_mode(FILE_LIST_DIRECTORY.0 | FILE_READ_ATTRIBUTES.0)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_dir()
        || meta.file_attributes() & (FILE_ATTRIBUTE_REPARSE_POINT.0 | FILE_ATTRIBUTE_OFFLINE.0) != 0
    {
        return Err(io::Error::other("Unsafe AppData ancestor"));
    }
    scan::verify_location(&file, path)?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use windows::{
        Win32::{Foundation::ERROR_PRIVILEGE_NOT_HELD, Security::DACL_SECURITY_INFORMATION},
        core::PWSTR,
    };

    fn dacl(path: &Path) -> String {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let mut text = PWSTR::null();
        unsafe {
            GetNamedSecurityInfoW(
                &HSTRING::from(path.as_os_str()),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                None,
                None,
                &mut sd,
            )
            .ok()
            .unwrap();
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut text,
                None,
            )
            .unwrap();
            let result = text.to_string().unwrap();
            let _ = LocalFree(Some(HLOCAL(text.0.cast())));
            let _ = LocalFree(Some(HLOCAL(sd.0)));
            result
        }
    }

    #[test]
    fn only_a_new_leaf_is_protected() {
        let root = std::env::temp_dir().join(format!("pua-hardening-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let appdata = root.join("AppData");
        let parent = appdata.join("Local");
        let target = parent.join("OneLaunch");
        let attempt = || create_if_absent(&root, "Local/OneLaunch");
        if !session::system().unwrap() {
            assert!(protect(&root, "Local/OneLaunch").is_err());
        }
        assert!(!attempt().unwrap());
        assert!(!appdata.exists());
        fs::create_dir(&appdata).unwrap();
        // Windows grants symlink creation only with the appropriate privilege
        // or Developer Mode. Exercise the redirect check where available.
        let other = root.join("Other");
        fs::create_dir(&other).unwrap();
        match std::os::windows::fs::symlink_dir(&other, &parent) {
            Ok(()) => {
                assert!(attempt().is_err());
                assert!(fs::read_dir(&other).unwrap().next().is_none());
                fs::remove_dir(&parent).unwrap();
            }
            Err(e) if e.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD.0 as i32) => {}
            Err(e) => panic!("symlink fixture failed: {e}"),
        }
        fs::remove_dir(other).unwrap();
        fs::create_dir(&parent).unwrap();
        for invalid in [
            "Local/../OneLaunch",
            "Local/OneLaunch:stream",
            "Local/Programs",
        ] {
            assert!(create_if_absent(&root, invalid).is_err());
        }
        let pin = pin_directory(&parent).unwrap();
        assert!(fs::rename(&parent, appdata.join("Moved")).is_err());
        drop(pin);

        fs::write(&target, b"existing").unwrap();
        assert!(!attempt().unwrap());
        assert_eq!(fs::read(&target).unwrap(), b"existing");
        fs::remove_file(&target).unwrap();
        fs::create_dir(&target).unwrap();
        let original = dacl(&target);
        assert!(!attempt().unwrap());
        assert_eq!(dacl(&target), original);
        fs::remove_dir(&target).unwrap();

        let original_parent = dacl(&parent);
        assert!(attempt().unwrap());
        assert!(!attempt().unwrap());
        assert!(fs::read_dir(&target).unwrap().next().is_none());
        assert_eq!(
            dacl(&target).replace("D:PAI(", "D:P("),
            ACL.replace("FRFX", "0x1200a9")
        );
        assert_eq!(dacl(&parent), original_parent);
        fs::remove_dir(target).unwrap();
        fs::remove_dir(parent).unwrap();
        fs::remove_dir(appdata).unwrap();
        fs::remove_dir(root).unwrap();
    }
}
