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

fn product_code(code: &str) -> bool {
    code.len() == 38
        && code != "{00000000-0000-0000-0000-000000000000}"
        && code.bytes().enumerate().all(|(i, b)| match i {
            0 => b == b'{',
            37 => b == b'}',
            9 | 14 | 19 | 24 => b == b'-',
            _ => matches!(b, b'0'..=b'9' | b'A'..=b'F'),
        })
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
        return Err(io::Error::other("WPS machine MSI identity mismatch"));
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
        return Err(io::Error::other("WPS machine MSI still registered"));
    }
    Ok(format!("Verified removal of WPS machine MSI {code}"))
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
