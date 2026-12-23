//! Check the owner and effective write grants of an already pinned WPS object.
use std::{fs::File, io, mem::offset_of, os::windows::io::AsRawHandle, ptr};
use windows::{
    Win32::{
        Foundation::{GENERIC_EXECUTE, GENERIC_READ, HANDLE, HLOCAL, LocalFree},
        Security::{
            Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
            *,
        },
        Storage::FileSystem::{FILE_GENERIC_EXECUTE, FILE_GENERIC_READ},
        System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE},
    },
    core::BOOL,
};

// Allow only known read and execute rights for other principals. This excludes
// delete-child, ownership, DACL changes, generic write and unknown rights too.
const READ_EXECUTE: u32 =
    FILE_GENERIC_READ.0 | FILE_GENERIC_EXECUTE.0 | GENERIC_READ.0 | GENERIC_EXECUTE.0;

pub(crate) fn require_admin_control(file: &File) -> io::Result<()> {
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        GetSecurityInfo(
            HANDLE(file.as_raw_handle()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            None,
            Some(&mut sd),
        )
    }
    .ok()
    .map_err(io::Error::other)?;
    Descriptor(sd).check()
}

// GetSecurityInfo and the in-memory test fixtures each return one LocalAlloc
// allocation. All owner, ACL and ACE pointers borrow that allocation.
struct Descriptor(PSECURITY_DESCRIPTOR);
impl Drop for Descriptor {
    fn drop(&mut self) {
        unsafe {
            let _ = LocalFree(Some(HLOCAL(self.0.0)));
        }
    }
}

impl Descriptor {
    fn check(&self) -> io::Result<()> {
        let invalid = || io::Error::other("Missing or invalid WPS security descriptor");
        if self.0.is_invalid() || !unsafe { IsValidSecurityDescriptor(self.0) }.as_bool() {
            return Err(invalid());
        }
        let mut owner = PSID::default();
        let mut defaulted = BOOL::default();
        unsafe { GetSecurityDescriptorOwner(self.0, &mut owner, &mut defaulted) }
            .map_err(io::Error::other)?;
        if owner.is_invalid() || !unsafe { IsValidSid(owner).as_bool() && privileged(owner) } {
            return Err(io::Error::other(
                "WPS owner must be SYSTEM or Administrators",
            ));
        }

        let mut present = BOOL::default();
        let mut acl = ptr::null_mut();
        unsafe { GetSecurityDescriptorDacl(self.0, &mut present, &mut acl, &mut defaulted) }
            .map_err(io::Error::other)?;
        // A present but null DACL allows everyone full access.
        if !present.as_bool() || acl.is_null() || !unsafe { IsValidAcl(acl) }.as_bool() {
            return Err(invalid());
        }
        let header = unsafe { &*acl };
        for i in 0..u32::from(header.AceCount) {
            let mut raw = ptr::null_mut();
            unsafe { GetAce(acl, i, &mut raw) }.map_err(io::Error::other)?;
            let remaining = raw
                .addr()
                .checked_sub(acl.addr())
                .filter(|&offset| offset >= size_of::<ACL>())
                .and_then(|offset| usize::from(header.AclSize).checked_sub(offset))
                .ok_or_else(invalid)?;
            if remaining < size_of::<ACCESS_ALLOWED_ACE>() {
                return Err(invalid());
            }
            // Plain allow and deny ACEs share the same mask and variable SID
            // layout. Other forms have different semantics and are unsupported.
            let ace = unsafe { raw.cast::<ACCESS_ALLOWED_ACE>().read_unaligned() };
            let kind = u32::from(ace.Header.AceType);
            if !matches!(kind, ACCESS_ALLOWED_ACE_TYPE | ACCESS_DENIED_ACE_TYPE) {
                return Err(io::Error::other("Unsupported WPS access control entry"));
            }
            let len = usize::from(ace.Header.AceSize);
            let start = offset_of!(ACCESS_ALLOWED_ACE, SidStart);
            if len > remaining || len < start + offset_of!(SID, SubAuthority) {
                return Err(invalid());
            }
            // Check the entire variable-length SID lies within this ACE before
            // passing it to the native SID routines.
            let bytes = unsafe { raw.cast::<u8>().add(start) };
            let count = unsafe { *bytes.add(offset_of!(SID, SubAuthorityCount)) };
            let required = unsafe { GetSidLengthRequired(count) };
            let sid = PSID(bytes.cast());
            if required > SECURITY_MAX_SID_SIZE
                || required as usize != len - start
                || !unsafe { IsValidSid(sid) }.as_bool()
            {
                return Err(invalid());
            }
            if kind == ACCESS_DENIED_ACE_TYPE
                || u32::from(ace.Header.AceFlags) & INHERIT_ONLY_ACE.0 != 0
            {
                continue;
            }
            if ace.Mask & !READ_EXECUTE != 0 && !unsafe { privileged(sid) } {
                return Err(io::Error::other(
                    "WPS grants non-administrative write access",
                ));
            }
        }
        Ok(())
    }
}

/// Safety: sid must point to a complete, validated SID.
unsafe fn privileged(sid: PSID) -> bool {
    unsafe {
        IsWellKnownSid(sid, WinLocalSystemSid).as_bool()
            || IsWellKnownSid(sid, WinBuiltinAdministratorsSid).as_bool()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::{
        Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        },
        core::HSTRING,
    };

    fn fixture(value: &str) -> Descriptor {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &HSTRING::from(value),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
        }
        .unwrap();
        Descriptor(sd)
    }

    #[test]
    fn accepts_administrative_writers_and_ordinary_readers() {
        fixture("O:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)")
            .check()
            .unwrap();
        fixture("O:BAD:P(D;;FW;;;BU)(A;OICIIO;FA;;;BU)(A;;GRGX;;;AU)(A;;FA;;;BA)")
            .check()
            .unwrap();
    }

    #[test]
    fn rejects_untrusted_owners_missing_acls_and_unknown_ace_types() {
        for value in [
            "O:BUD:P(A;;FA;;;SY)",
            "D:P(A;;FA;;;BA)",
            "O:SY",
            "O:SYD:NO_ACCESS_CONTROL",
            "O:SYD:P(OA;;FR;00000000-0000-0000-0000-000000000001;;BU)",
        ] {
            assert!(fixture(value).check().is_err(), "{value}");
        }
    }

    #[test]
    fn rejects_indirect_or_inherited_non_admin_write_access() {
        for mask in [
            "FW",
            "GW",
            "GA",
            "WD",
            "WO",
            "SD",
            "0x4",
            "0x40",
            "0x100",
            "0x02000000",
        ] {
            let value = format!("O:BAD:P(A;;FA;;;SY)(A;ID;{mask};;;AU)");
            assert!(fixture(&value).check().is_err(), "{mask}");
        }
    }
}
