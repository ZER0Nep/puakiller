//! Use the existing process identity and output channels. Never request elevation.
use crate::scan;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use windows::{
    Win32::{
        Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree},
        Security::{Authorization::*, *},
        Storage::FileSystem::*,
        System::{
            Console::*, Environment::ExpandEnvironmentStringsW, Threading::*,
            WindowsProgramming::DRIVE_FIXED,
        },
    },
    core::{HSTRING, PWSTR},
};

static OUTPUT: OnceLock<Option<STD_HANDLE>> = OnceLock::new();
fn available(stream: STD_HANDLE) -> bool {
    unsafe {
        let Ok(h) = GetStdHandle(stream) else {
            return false;
        };
        !h.is_invalid()
            && (matches!(GetFileType(h), FILE_TYPE_DISK | FILE_TYPE_PIPE)
                || GetConsoleMode(h, &mut CONSOLE_MODE::default()).is_ok())
    }
}
pub fn connect_output() {
    OUTPUT.get_or_init(|| {
        // Preserve the launcher's redirected pipes, including a stderr-only runner.
        let find = || {
            [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE]
                .into_iter()
                .find(|h| available(*h))
        };
        if let Some(h) = find() {
            return Some(h);
        }
        // This only connects to an existing parent console. Explorer has none.
        unsafe { AttachConsole(ATTACH_PARENT_PROCESS).ok()? };
        find()
    });
}

pub fn emit(line: &str) {
    fn send(mut out: impl Write, line: &str) {
        let _ = writeln!(out, "{line}").and_then(|_| out.flush());
    }
    match OUTPUT.get().copied().flatten() {
        Some(STD_OUTPUT_HANDLE) => send(io::stdout().lock(), line),
        Some(STD_ERROR_HANDLE) => send(io::stderr().lock(), line),
        _ => {}
    }
}

pub fn system() -> io::Result<bool> {
    // Query TokenUser, not group membership or an environment variable.
    let mut handle = HANDLE::default();
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) }
        .map_err(io::Error::other)?;
    let mut bytes = [0usize; 32];
    let mut used = 0;
    let query = unsafe {
        GetTokenInformation(
            handle,
            TokenUser,
            Some(bytes.as_mut_ptr().cast()),
            std::mem::size_of_val(&bytes) as u32,
            &mut used,
        )
    };
    unsafe {
        let _ = CloseHandle(handle);
    }
    query.map_err(io::Error::other)?;
    if (used as usize) < std::mem::size_of::<TOKEN_USER>() {
        return Err(io::Error::other("Incomplete token user"));
    }
    let user = unsafe { &*bytes.as_ptr().cast::<TOKEN_USER>() };
    Ok(unsafe { IsWellKnownSid(user.User.Sid, WinLocalSystemSid) }.as_bool())
}

// Never run code from a profile with an elevated token or from a service.
pub(crate) fn require_standard_user() -> io::Result<()> {
    let mut id = 0;
    unsafe {
        windows::Win32::System::RemoteDesktop::ProcessIdToSessionId(std::process::id(), &mut id)
    }
    .map_err(io::Error::other)?;
    if id == 0 || system()? {
        return Err(io::Error::other(
            "Per-user WPS uninstall requires the profile owner's desktop session",
        ));
    }
    let mut handle = HANDLE::default();
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) }
        .map_err(io::Error::other)?;
    let mut elevation = TOKEN_ELEVATION::default();
    let mut used = 0;
    let size = size_of::<TOKEN_ELEVATION>() as u32;
    let result = unsafe {
        GetTokenInformation(
            handle,
            TokenElevation,
            Some((&raw mut elevation).cast()),
            size,
            &mut used,
        )
    };
    unsafe {
        let _ = CloseHandle(handle);
    }
    result.map_err(io::Error::other)?;
    if used != size || elevation.TokenIsElevated != 0 {
        return Err(io::Error::other(
            "Per-user WPS uninstall requires a non-elevated user",
        ));
    }
    Ok(())
}

pub fn expand(value: &str) -> io::Result<PathBuf> {
    if value.contains('\0') {
        return Err(io::Error::other("Invalid profile path"));
    }
    let input = HSTRING::from(value);
    let mut buf = vec![0u16; 32768];
    let n = unsafe { ExpandEnvironmentStringsW(&input, Some(&mut buf)) } as usize;
    if n <= 1 || n > buf.len() {
        return Err(io::Error::other("Invalid profile path"));
    }
    Ok(PathBuf::from(
        String::from_utf16(&buf[..n - 1])
            .map_err(io::Error::other)?
            .replace('/', r"\"),
    ))
}

pub fn fixed_disk(dir: &Path) -> bool {
    use std::path::{Component, Prefix};
    let Some(Component::Prefix(prefix)) = dir.components().next() else {
        return false;
    };
    let Prefix::Disk(letter) = prefix.kind() else {
        return false;
    };
    let root = HSTRING::from(format!("{}:\\", letter as char));
    dir.is_absolute() && unsafe { GetDriveTypeW(&root) } == DRIVE_FIXED
}

const PRIVATE_ACL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

struct Local(*mut std::ffi::c_void);
impl Drop for Local {
    fn drop(&mut self) {
        unsafe {
            let _ = LocalFree(Some(HLOCAL(self.0)));
        }
    }
}

// ProgramData allows ordinary users to create directories. Create a protected
// directory atomically and fail closed on a pre-existing, untrusted directory.
pub fn machine_directory(parent: &Path) -> io::Result<PathBuf> {
    if !fixed_disk(parent) || !scan::ordinary(parent) || !parent.is_dir() {
        return Err(io::Error::other("Unsafe ProgramData directory"));
    }
    let base = parent.join("PUA-Killer");
    let name = HSTRING::from(base.as_os_str());
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            &HSTRING::from(PRIVATE_ACL),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .map_err(io::Error::other)?;
        let _memory = Local(sd.0);
        let attrs = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: false.into(),
        };
        if let Err(e) = CreateDirectoryW(&name, Some(&attrs))
            && e.code() != windows::Win32::Foundation::ERROR_ALREADY_EXISTS.to_hresult()
        {
            return Err(io::Error::other(e));
        }
    }
    if !base.is_dir() || !scan::ordinary(&base) {
        return Err(io::Error::other("Unsafe PUA-Killer directory"));
    }
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let mut owner = PSID::default();
        GetNamedSecurityInfoW(
            &name,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            &mut sd,
        )
        .ok()
        .map_err(io::Error::other)?;
        let _memory = Local(sd.0);
        if owner.0.is_null()
            || !(IsWellKnownSid(owner, WinLocalSystemSid).as_bool()
                || IsWellKnownSid(owner, WinBuiltinAdministratorsSid).as_bool())
        {
            return Err(io::Error::other(
                "Unsafe owner for ProgramData PUA-Killer directory",
            ));
        }
        let mut sddl = PWSTR::null();
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut sddl,
            None,
        )
        .map_err(io::Error::other)?;
        let _text = Local(sddl.0.cast());
        let acl = sddl.to_string().map_err(io::Error::other)?;
        if acl.replace("D:PAI(", "D:P(") != PRIVATE_ACL {
            return Err(io::Error::other(
                "Unsafe permissions for ProgramData PUA-Killer directory",
            ));
        }
    }
    Ok(base)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn protected_dacl_round_trip() {
        unsafe {
            let mut sd = PSECURITY_DESCRIPTOR::default();
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &HSTRING::from(PRIVATE_ACL),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
            .unwrap();
            let _memory = Local(sd.0);
            let mut text = PWSTR::null();
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut text,
                None,
            )
            .unwrap();
            let _out = Local(text.0.cast());
            assert_eq!(text.to_string().unwrap(), PRIVATE_ACL);
        }
    }

    #[test]
    fn machine_log_rejects_an_existing_user_directory() {
        let root = std::env::temp_dir().join(format!("pua-perms-test-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let base = root.join("PUA-Killer");
        std::fs::create_dir(&base).unwrap();
        assert!(machine_directory(&root).is_err());
        std::fs::remove_dir(base).unwrap();
        std::fs::remove_dir(root).unwrap();
    }
}
