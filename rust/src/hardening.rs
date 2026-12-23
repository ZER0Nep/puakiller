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
use crate::library::WPS_TARGET;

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
    let mut parent = match scope {
        "Local" => appdata.join("Local"),
        "Local/Kingsoft" if relative == WPS_TARGET => appdata.join("Local"),
        "Local/Programs" => appdata.join("Local").join("Programs"),
        "Roaming" => appdata.join("Roaming"),
        _ => return Err(invalid()),
    };

    // Keep every ancestor pinned, including the home and drive root, until the
    // atomic create finishes. All ancestors through Local must already exist.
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

    if relative == WPS_TARGET {
        // Kingsoft is shared with other products. Only this one intermediate
        // directory may be created, with its normal inherited permissions.
        parent.push("Kingsoft");
        let shared = match pin_directory(&parent) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                match std::fs::create_dir(&parent) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(e) => return Err(e),
                }
                // Verify the object actually present, even if another process
                // won the creation race. Never trust a replacement junction.
                pin_directory(&parent)?
            }
            Err(e) => return Err(e),
        };
        pins.push(shared);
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

pub(crate) fn pin_directory(path: &Path) -> io::Result<File> {
    // FILE_LIST_DIRECTORY participates in sharing checks. Opening for attributes
    // alone would not reliably prevent a rename. Exclude write and delete.
    let file = OpenOptions::new()
        .read(true)
        .access_mode(FILE_LIST_DIRECTORY.0 | FILE_READ_ATTRIBUTES.0 | READ_CONTROL.0)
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
    fn wps_only_protects_the_leaf_and_preserves_shared_data() {
        let root = std::env::temp_dir().join(format!("pua-wps-hardening-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let appdata = root.join("AppData");
        let local = appdata.join("Local");
        let shared = local.join("Kingsoft");
        let target = shared.join("WPS Office");
        let attempt = || create_if_absent(&root, WPS_TARGET);
        fs::create_dir(&appdata).unwrap();
        assert!(!attempt().unwrap());
        assert!(!local.exists());
        fs::create_dir(&local).unwrap();
        let other = local.join("Other");
        fs::create_dir(&other).unwrap();
        let inherited = dacl(&other);
        let original_local = dacl(&local);
        assert!(create_if_absent(&root, "Local/Kingsoft/Other").is_err());
        assert!(!shared.exists());
        match std::os::windows::fs::symlink_dir(&other, &shared) {
            Ok(()) => {
                assert!(attempt().is_err());
                assert!(fs::read_dir(&other).unwrap().next().is_none());
                fs::remove_dir(&shared).unwrap();
            }
            Err(e) if e.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD.0 as i32) => {}
            Err(e) => panic!("symlink fixture failed: {e}"),
        }

        assert!(attempt().unwrap());
        assert_eq!(dacl(&shared), inherited);
        assert_eq!(
            dacl(&target).replace("D:PAI(", "D:P("),
            ACL.replace("FRFX", "0x1200a9")
        );
        assert!(fs::read_dir(&target).unwrap().next().is_none());
        fs::remove_dir(&target).unwrap();

        let sibling = shared.join("OtherProduct.txt");
        fs::write(&sibling, b"preserve").unwrap();
        assert!(attempt().unwrap());
        assert!(!attempt().unwrap());
        fs::remove_dir(&target).unwrap();
        fs::create_dir(&target).unwrap();
        let original_target = dacl(&target);
        let document = target.join("document.txt");
        fs::write(&document, b"keep").unwrap();
        assert!(!attempt().unwrap());
        assert_eq!(fs::read(&document).unwrap(), b"keep");
        assert_eq!(fs::read(&sibling).unwrap(), b"preserve");
        assert_eq!(dacl(&target), original_target);
        assert_eq!(dacl(&shared), inherited);
        assert_eq!(dacl(&local), original_local);
        fs::remove_file(document).unwrap();
        fs::remove_file(sibling).unwrap();
        fs::remove_dir(target).unwrap();
        fs::remove_dir(shared).unwrap();
        fs::remove_dir(other).unwrap();
        fs::remove_dir(local).unwrap();
        fs::remove_dir(appdata).unwrap();
        fs::remove_dir(root).unwrap();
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
