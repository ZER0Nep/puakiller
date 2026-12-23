//! Verify the open file and read the subject of the signer Windows actually trusted.
use std::{
    fs::File,
    io,
    os::windows::{ffi::OsStrExt, io::AsRawHandle},
    path::Path,
    ptr, slice,
};
use windows::{
    Win32::{
        Foundation::{HANDLE, HLOCAL, HWND, INVALID_HANDLE_VALUE, LocalFree},
        Security::{Cryptography::*, WinTrust::*},
    },
    core::{PCSTR, PCWSTR},
};

/// The caller keeps this file open without write or delete sharing throughout verification.
pub(crate) fn matches_publisher(file: &File, path: &Path, expected: &str) -> io::Result<bool> {
    let mut name: Vec<_> = path.as_os_str().encode_wide().collect();
    if name.contains(&0) || expected.is_empty() || expected.contains('\0') || !expected.is_ascii() {
        return Err(io::Error::other("Invalid Authenticode path or publisher"));
    }
    name.push(0);
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(name.as_ptr()),
        hFile: HANDLE(file.as_raw_handle()),
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_WHOLECHAIN,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut info },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL
            | WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT
            | WTD_DISABLE_MD2_MD4,
        ..Default::default()
    };
    // Both calls must use the same structure while the file, path and info remain alive.
    let mut policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let window = HWND(INVALID_HANDLE_VALUE.0);
    let status = unsafe { WinVerifyTrust(window, &mut policy, ptr::from_mut(&mut data).cast()) };
    // WinVerifyTrust returns a LONG. Only zero indicates success.
    let result = if status != 0 {
        Err(io::Error::other(format!(
            "Authenticode trust verification failed (WinVerifyTrust 0x{status:08X})"
        )))
    } else if data.hWVTStateData.is_invalid() {
        Err(io::Error::other("Missing Authenticode trust state"))
    } else {
        unsafe { verified_signer_matches(data.hWVTStateData, expected) }
    };
    // Even an unsuccessful VERIFY can allocate provider state.
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe { WinVerifyTrust(window, &mut policy, ptr::from_mut(&mut data).cast()) };
    result
}

/// Safety: state must belong to a successful, still-open WinVerifyTrust call.
unsafe fn verified_signer_matches(state: HANDLE, expected: &str) -> io::Result<bool> {
    let missing = || io::Error::other("Missing or ambiguous Authenticode signer");
    // Only the primary signer and its leaf. Countersigners belong to the timestamp.
    let provider = unsafe { WTHelperProvDataFromStateData(state) };
    if unsafe { provider.as_ref() }.ok_or_else(missing)?.csSigners != 1 {
        return Err(missing());
    }
    let signer = unsafe { WTHelperGetProvSignerFromChain(provider, 0, false, 0) };
    if unsafe { signer.as_ref() }.ok_or_else(missing)?.dwError != 0 {
        return Err(missing());
    }
    let leaf = unsafe { WTHelperGetProvCertFromChain(signer, 0).as_ref() }.ok_or_else(missing)?;
    if leaf.dwError != 0 {
        return Err(missing());
    }
    let cert = unsafe { leaf.pCert.as_ref() }.ok_or_else(missing)?;
    let info = unsafe { cert.pCertInfo.as_ref() }.ok_or_else(missing)?;
    let subject = &info.Subject;
    if subject.pbData.is_null() || subject.cbData == 0 {
        return Err(missing());
    }
    let encoded = unsafe { slice::from_raw_parts(subject.pbData, subject.cbData as usize) };
    subject_matches(encoded, expected)
}

struct DecodedName(*mut CERT_NAME_INFO);
impl Drop for DecodedName {
    fn drop(&mut self) {
        unsafe {
            let _ = LocalFree(Some(HLOCAL(self.0.cast())));
        }
    }
}

fn subject_matches(encoded: &[u8], expected: &str) -> io::Result<bool> {
    // Decode the subject directly. Display-name APIs can substitute an organization
    // or alternate name and a NUL-terminated comparison can match a prefix.
    let mut name = DecodedName(ptr::null_mut());
    let mut size = 0;
    unsafe {
        CryptDecodeObjectEx(
            X509_ASN_ENCODING,
            X509_NAME,
            encoded,
            CRYPT_DECODE_ALLOC_FLAG,
            None,
            Some(ptr::from_mut(&mut name.0).cast()),
            &mut size,
        )
    }
    .map_err(io::Error::other)?;
    let invalid = || io::Error::other("Invalid Authenticode subject");
    let info = unsafe { name.0.as_ref() }.ok_or_else(invalid)?;
    // Even X509_NAME may discard a trailing UTF-8 NUL. Require lossless decoding.
    let mut der = vec![0u8; encoded.len()];
    let mut len = der.len() as u32;
    unsafe {
        CryptEncodeObject(
            X509_ASN_ENCODING,
            X509_NAME,
            name.0.cast(),
            Some(der.as_mut_ptr()),
            &mut len,
        )
    }
    .map_err(io::Error::other)?;
    if len as usize != encoded.len() || der != encoded {
        return Ok(false);
    }
    let mut matched = false;
    // All nested arrays are owned by the decoded name, which stays alive here.
    for i in 0..info.cRDN {
        let rdn = unsafe { &*info.rgRDN.add(i as usize) };
        for j in 0..rdn.cRDNAttr {
            let attr = unsafe { &*rdn.rgRDNAttr.add(j as usize) };
            let oid = PCSTR(attr.pszObjId.0);
            if oid.is_null() || unsafe { oid.as_bytes() != szOID_COMMON_NAME.as_bytes() } {
                continue;
            }
            let value = &attr.Value;
            if matched || value.pbData.is_null() || value.cbData == 0 {
                return Ok(false);
            }
            let bytes = unsafe { slice::from_raw_parts(value.pbData, value.cbData as usize) };
            // X509_NAME returns PrintableString as bytes and UTF8String as UTF-16.
            // All approved publisher names are ASCII.
            matched = if attr.dwValueType == CERT_RDN_PRINTABLE_STRING.0 as u32 {
                bytes.eq_ignore_ascii_case(expected.as_bytes())
            } else if attr.dwValueType == CERT_RDN_UTF8_STRING.0 as u32 {
                bytes.len() == expected.len() * 2
                    && bytes
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .zip(expected.bytes())
                        .all(|(unit, c)| unit[1] == 0 && unit[0].eq_ignore_ascii_case(&c))
            } else {
                false
            };
            if !matched {
                return Ok(false);
            }
        }
    }
    Ok(matched)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt;
    use windows::Win32::Storage::FileSystem::FILE_SHARE_READ;

    #[test]
    fn only_a_single_exact_subject_cn_matches() {
        // DER Name with one UTF8String CN=Acme.
        let mut name = b"\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04Acme".to_vec();
        assert!(subject_matches(&name, "ACME").unwrap());
        assert!(!subject_matches(&name, "Acm").unwrap());
        assert!(!subject_matches(&name, "Acme ").unwrap());
        assert!(!subject_matches(&name, "Acne").unwrap());
        name[11] = 0x13; // PrintableString.
        assert!(subject_matches(&name, "Acme").unwrap());
        name[10] = 10; // Organization instead of common name.
        assert!(!subject_matches(&name, "Acme").unwrap());
        name[10] = 3;
        name.extend_from_within(2..);
        name[1] *= 2;
        assert!(!subject_matches(&name, "Acme").unwrap());
    }

    #[test]
    fn embedded_and_trailing_nuls_never_authorize_a_prefix() {
        let name = b"\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04Ac\0e";
        assert!(!matches!(subject_matches(name, "Ac"), Ok(true)));
        assert!(!matches!(subject_matches(name, "Ac e"), Ok(true)));
        let trailing = b"\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04Acm\0";
        assert!(!matches!(subject_matches(trailing, "Acm"), Ok(true)));
    }

    fn verify(path: &Path, publisher: &str) -> io::Result<bool> {
        let file = File::options()
            .read(true)
            .share_mode(FILE_SHARE_READ.0)
            .open(path)?;
        matches_publisher(&file, path, publisher)
    }

    #[test]
    fn unsigned_test_executable_fails_trust() {
        let error = verify(&std::env::current_exe().unwrap(), "Acme").unwrap_err();
        assert!(error.to_string().contains("WinVerifyTrust 0x"), "{error}");
    }

    #[test]
    #[ignore = "requires an embedded Windows signature and cached revocation data"]
    fn trusted_windows_leaf_matches_without_accepting_its_organization() {
        let path =
            Path::new(&std::env::var_os("SystemRoot").unwrap()).join("System32/kernel32.dll");
        assert!(verify(&path, "Microsoft Windows").unwrap());
        assert!(!verify(&path, "Microsoft Corporation").unwrap());
    }
}
