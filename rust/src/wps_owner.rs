//! Launch a verified vendor uninstaller only as the matching profile owner.
//! No credentials, scheduled tasks, impersonation, or elevated child tokens.
use crate::session;
use std::{ffi::c_void, io, path::Path, ptr};
use windows::{
    Win32::{
        Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree, WAIT_OBJECT_0, WAIT_TIMEOUT},
        Security::{Authorization::ConvertSidToStringSidW, *},
        System::{Environment::*, RemoteDesktop::*, Threading::*},
    },
    core::{HSTRING, PWSTR},
};

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

fn token_sid(token: HANDLE) -> io::Result<String> {
    let mut buffer = [0usize; 64];
    let mut used = 0;
    unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            Some(buffer.as_mut_ptr().cast()),
            size_of_val(&buffer) as u32,
            &mut used,
        )
    }
    .map_err(io::Error::other)?;
    if used < size_of::<TOKEN_USER>() as u32 {
        return Err(io::Error::other("Incomplete owner token identity"));
    }
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    let mut sid = PWSTR::null();
    unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid) }.map_err(io::Error::other)?;
    let value = unsafe { sid.to_string() }.map_err(io::Error::other);
    unsafe {
        let _ = LocalFree(Some(HLOCAL(sid.0.cast())));
    }
    value
}

fn token_value<T: Default>(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> io::Result<T> {
    let mut value = T::default();
    let mut used = 0;
    unsafe {
        GetTokenInformation(
            token,
            class,
            Some((&raw mut value).cast()),
            size_of::<T>() as u32,
            &mut used,
        )
    }
    .map_err(io::Error::other)?;
    if used != size_of::<T>() as u32 {
        return Err(io::Error::other("Incomplete owner token information"));
    }
    Ok(value)
}

fn matches_owner(
    expected: &str,
    actual: &str,
    session: u32,
    token_session: u32,
    elevated: bool,
) -> bool {
    expected == actual && session != 0 && token_session == session && !elevated
}

pub(crate) struct Owner {
    token: Handle,
    pub(crate) session: u32,
}
impl Owner {
    pub(crate) fn find(
        expected_sid: &str,
        mut debug: impl FnMut(&str) -> io::Result<()>,
    ) -> io::Result<Option<Self>> {
        if !session::system()? {
            return Err(io::Error::other(
                "Owner-token uninstall requires LocalSystem",
            ));
        }
        let mut rows = ptr::null_mut();
        let mut count = 0;
        unsafe { WTSEnumerateSessionsW(None, 0, 1, &mut rows, &mut count) }
            .map_err(io::Error::other)?;
        // Copy IDs before releasing WTS-owned memory. Disconnected signed-in
        // sessions also have an owner token; signed-out profiles do not.
        let ids = if count == 0 || rows.is_null() {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(rows, count as usize) }
                .iter()
                .filter(|r| r.SessionId != 0)
                .map(|r| r.SessionId)
                .collect()
        };
        if !rows.is_null() {
            unsafe {
                WTSFreeMemory(rows.cast());
            }
        }
        debug(&format!("interactive_sessions={}", ids.len()))?;
        for id in ids {
            let mut raw = HANDLE::default();
            if let Err(e) = unsafe { WTSQueryUserToken(id, &mut raw) } {
                debug(&format!("session={id} | WTSQueryUserToken failed | {e}"))?;
                continue;
            }
            let mut token = Handle(raw);
            if token_sid(token.0)? != expected_sid {
                continue;
            }
            if token_value::<TOKEN_ELEVATION>(token.0, TokenElevation)?.TokenIsElevated != 0 {
                debug(&format!(
                    "session={id} | selecting linked non-elevated token"
                ))?;
                token = Handle(
                    token_value::<TOKEN_LINKED_TOKEN>(token.0, TokenLinkedToken)?.LinkedToken,
                );
            }
            let sid = token_sid(token.0)?;
            let elevated =
                token_value::<TOKEN_ELEVATION>(token.0, TokenElevation)?.TokenIsElevated != 0;
            let token_session = token_value::<u32>(token.0, TokenSessionId)?;
            if !matches_owner(expected_sid, &sid, id, token_session, elevated) {
                return Err(io::Error::other(format!(
                    "Owner token rejected | expected_sid={expected_sid:?} | actual_sid={sid:?} | session={id} | token_session={token_session} | elevated={elevated}"
                )));
            }
            if token_value::<TOKEN_TYPE>(token.0, TokenType)? != TokenPrimary {
                return Err(io::Error::other("Owner token is not a primary token"));
            }
            return Ok(Some(Self { token, session: id }));
        }
        Ok(None)
    }

    pub(crate) fn spawn(&self, exe: &Path) -> io::Result<Process> {
        let name = exe
            .to_str()
            .ok_or_else(|| io::Error::other("Invalid WPS uninstaller path"))?;
        if name.contains(['\0', '"']) || !exe.is_absolute() {
            return Err(io::Error::other("Invalid WPS uninstaller path"));
        }
        let mut env = Environment(ptr::null_mut());
        unsafe { CreateEnvironmentBlock(&mut env.0, Some(self.token.0), false) }
            .map_err(io::Error::other)?;
        let mut command: Vec<u16> = format!("\"{name}\" /S").encode_utf16().chain([0]).collect();
        let mut desktop: Vec<u16> = "winsta0\\default".encode_utf16().chain([0]).collect();
        let startup = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            lpDesktop: PWSTR(desktop.as_mut_ptr()),
            ..Default::default()
        };
        let mut info = PROCESS_INFORMATION::default();
        unsafe {
            CreateProcessAsUserW(
                Some(self.token.0),
                &HSTRING::from(exe.as_os_str()),
                Some(PWSTR(command.as_mut_ptr())),
                None,
                None,
                false,
                CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
                Some(env.0),
                &HSTRING::from(exe.parent().unwrap().as_os_str()),
                &startup,
                &mut info,
            )
        }
        .map_err(io::Error::other)?;
        let _thread = Handle(info.hThread);
        Ok(Process(Handle(info.hProcess)))
    }
}

struct Environment(*mut c_void);
impl Drop for Environment {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = DestroyEnvironmentBlock(self.0);
            }
        }
    }
}

pub(crate) struct Process(Handle);
impl Process {
    pub(crate) fn try_wait(&self) -> io::Result<Option<u32>> {
        match unsafe { WaitForSingleObject(self.0.0, 0) } {
            WAIT_TIMEOUT => Ok(None),
            WAIT_OBJECT_0 => {
                let mut code = 0;
                unsafe { GetExitCodeProcess(self.0.0, &mut code) }.map_err(io::Error::other)?;
                Ok(Some(code))
            }
            _ => Err(io::Error::last_os_error()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_same_non_elevated_interactive_owner_qualifies() {
        assert!(matches_owner("owner", "owner", 3, 3, false));
        for (sid, session, token_session, elevated) in [
            ("other", 3, 3, false),
            ("owner", 0, 0, false),
            ("owner", 3, 4, false),
            ("owner", 3, 3, true),
        ] {
            assert!(!matches_owner(
                "owner",
                sid,
                session,
                token_session,
                elevated
            ));
        }
    }

    #[test]
    fn reads_current_token_without_launching_a_process() {
        let mut raw = HANDLE::default();
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) }.unwrap();
        let token = Handle(raw);
        assert!(token_sid(token.0).unwrap().starts_with("S-1-"));
        let _: TOKEN_ELEVATION = token_value(token.0, TokenElevation).unwrap();
        let _: u32 = token_value(token.0, TokenSessionId).unwrap();
    }
}
