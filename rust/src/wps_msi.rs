//! Machine MSI only. The caller checks the WPS policy and HKLM registration.
//! Never interpret an uninstall command or a path from the registry.
use crate::session;
use std::{io, sync::Mutex};
use windows::{
    Win32::{Foundation::ERROR_UNKNOWN_PRODUCT, System::ApplicationInstallationAndServicing::*},
    core::{HSTRING, PCWSTR, PWSTR, w},
};

// MsiSetInternalUI changes process-wide settings.
static INSTALLER: Mutex<()> = Mutex::new(());

use crate::library::product_code;
use crate::{authenticode, cleanup::Run, scan, wps_access, wps_profile};
use std::path::{Path, PathBuf};
use winreg::{RegKey, enums::*};

fn verify_marker(dir: &Path, m: &crate::library::MachineMsi) -> io::Result<()> {
    let path = dir.join(&m.filename);
    let pins = wps_profile::pin_ancestors(&path)?;
    wps_access::require_admin_control(
        pins.last()
            .ok_or_else(|| io::Error::other("missing product directory"))?,
    )?;
    let (mut f, _) = scan::open_binary(&path, true)?;
    wps_access::require_admin_control(&f)?;
    use std::io::Seek;
    if !authenticode::matches_publisher(&f, &path, &m.publisher)? {
        return Err(io::Error::other("installed marker signer mismatch"));
    }
    f.rewind()?;
    if scan::file_digest(f)? != m.sha256 {
        return Err(io::Error::other("installed marker hash mismatch"));
    }
    Ok(())
}

pub(crate) fn reviewed(
    log: &mut Run,
    index: &scan::Index<'_>,
    roots: &[PathBuf],
) -> io::Result<()> {
    for rule in index.policies() {
        let Some(m) = rule.cleanup.as_ref().and_then(|c| c.machine_msi.as_ref()) else {
            continue;
        };
        let key = format!(
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{}",
            m.product_code
        );
        for view in [KEY_WOW64_32KEY, KEY_WOW64_64KEY] {
            let machine = RegKey::predef(HKEY_LOCAL_MACHINE);
            let reg = match machine.open_subkey_with_flags(&key, KEY_READ | view) {
                Ok(k) => k,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => {
                    log.product_uninstall(&rule.id, &rule.label, Err(e))?;
                    break;
                }
            };
            log.pending(&format!(
                "UNINSTALL CHECK | {} | HKLM | {}",
                rule.id, m.product_code
            ))?;
            let result = (|| {
                let name = &rule.names[0];
                if !session::system()?
                    || reg.get_value::<u32, _>("WindowsInstaller")? != 1
                    || reg.get_value::<String, _>("DisplayName")? != *name
                    || reg.get_value::<String, _>("Publisher")? != m.publisher
                {
                    return Err(io::Error::other("machine registration mismatch"));
                }
                let location = property(
                    &HSTRING::from(m.product_code.as_str()),
                    INSTALLPROPERTY_INSTALLLOCATION,
                )?
                .ok_or_else(|| io::Error::other("missing Windows Installer location"))?;
                let dir = PathBuf::from(location);
                if !roots.iter().any(|root| root.join(&rule.folders[0]) == dir) {
                    return Err(io::Error::other(
                        "MSI outside verified Program Files folder",
                    ));
                }
                verify_marker(&dir, m)?;
                drop(reg);
                let result = remove_machine(&m.product_code, name, &m.publisher)?;
                if !matches!(machine.open_subkey_with_flags(&key,KEY_READ|view),Err(e) if e.kind()==io::ErrorKind::NotFound)
                    || !matches!(std::fs::symlink_metadata(dir.join(&m.filename)),Err(e) if e.kind()==io::ErrorKind::NotFound)
                {
                    return Err(io::Error::other(
                        "MSI registration or product marker removal unconfirmed",
                    ));
                }
                Ok(result)
            })();
            log.product_uninstall(&rule.id, &rule.label, result)?;
            break;
        }
    }
    Ok(())
}

// Only ERROR_UNKNOWN_PRODUCT proves absence. A missing property, truncation,
// malformed UTF-16 or access failure must never count as a successful removal.
fn property(code: &HSTRING, key: PCWSTR) -> io::Result<Option<String>> {
    let mut buffer = [0u16; 512];
    let mut len = buffer.len() as u32;
    let status = unsafe {
        MsiGetProductInfoExW(
            code,
            PCWSTR::null(),
            MSIINSTALLCONTEXT_MACHINE,
            key,
            Some(PWSTR(buffer.as_mut_ptr())),
            Some(&mut len),
        )
    };
    if status == ERROR_UNKNOWN_PRODUCT.0 {
        return Ok(None);
    }
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let len = len as usize;
    if len >= buffer.len() || buffer[len] != 0 || buffer[..len].contains(&0) {
        return Err(io::Error::other("Invalid MSI property"));
    }
    String::from_utf16(&buffer[..len])
        .map(Some)
        .map_err(io::Error::other)
}

fn installed(name: &str, publisher: &str, fields: [Option<&str>; 3]) -> bool {
    // State 5 is installed. State 1 is advertised only.
    fields == [Some("5"), Some(name), Some(publisher)]
}

pub(crate) fn remove(code: &str, name: &str, publisher: &str) -> io::Result<String> {
    if !session::system()? || !product_code(code) || !crate::wps::is_wps(name, publisher) {
        return Err(io::Error::other(
            "Expected SYSTEM and a valid WPS MSI identity",
        ));
    }
    remove_machine(code, name, publisher)
}

fn remove_machine(code: &str, name: &str, publisher: &str) -> io::Result<String> {
    if !session::system()? || !product_code(code) {
        return Err(io::Error::other("Invalid machine MSI request"));
    }
    let _lock = INSTALLER
        .lock()
        .map_err(|_| io::Error::other("MSI lock poisoned"))?;
    let product = HSTRING::from(code);
    if !installed(
        name,
        publisher,
        [
            property(&product, INSTALLPROPERTY_PRODUCTSTATE)?.as_deref(),
            property(&product, INSTALLPROPERTY_INSTALLEDPRODUCTNAME)?.as_deref(),
            property(&product, INSTALLPROPERTY_PUBLISHER)?.as_deref(),
        ],
    ) {
        return Err(io::Error::other("machine MSI identity mismatch"));
    }
    let previous = unsafe { MsiSetInternalUI(INSTALLUILEVEL_NONE, None) };
    if previous == INSTALLUILEVEL_NOCHANGE {
        return Err(io::Error::other("Cannot disable MSI UI"));
    }
    let status = unsafe {
        MsiConfigureProductExW(
            &product,
            INSTALLLEVEL_DEFAULT,
            INSTALLSTATE_ABSENT,
            w!("REBOOT=ReallySuppress MSIRESTARTMANAGERCONTROL=Disable"),
        )
    };
    // Restore before any error path, including a deferred removal (3010).
    if unsafe { MsiSetInternalUI(previous, None) } == INSTALLUILEVEL_NOCHANGE {
        return Err(io::Error::other("Cannot restore MSI UI level"));
    }
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if property(&product, INSTALLPROPERTY_PRODUCTSTATE)?.is_some() {
        return Err(io::Error::other("machine MSI still registered"));
    }
    Ok(format!("Verified removal of machine MSI {code}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_canonical_msi_product_codes() {
        let valid = "{12345678-ABCD-EF01-2345-678901234567}";
        assert!(product_code(valid));
        for invalid in [
            valid.to_lowercase(),
            valid[1..37].to_string(),
            valid.replace('-', "_"),
            valid.replace('A', "G"),
            format!("{valid}\0"),
            format!("{valid} /quiet"),
            "{00000000-0000-0000-0000-000000000000}".into(),
        ] {
            assert!(!product_code(&invalid));
        }
    }

    #[test]
    fn only_installed_exact_machine_identity() {
        let check = |fields| installed("WPS Office", "Kingsoft Corp.", fields);
        let name = Some("WPS Office");
        let publisher = Some("Kingsoft Corp.");
        assert!(check([Some("5"), name, publisher]));
        assert!(!check([Some("1"), name, publisher]));
        assert!(!check([None, name, publisher]));
        assert!(!check([Some("5"), Some("WPS Office Tools"), publisher]));
        assert!(!check([Some("5"), name, Some("Other")]));
    }
}
