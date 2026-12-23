//! Fetch data over Windows' TLS stack, without redirects or any user data.
//! Do not download binaries, run commands, or persist the response.
use std::{
    ffi::c_void,
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use windows::{Win32::Networking::WinHttp::*, core::w};

struct Handle(*mut c_void);
impl Handle {
    fn open(raw: *mut c_void) -> Option<Self> {
        if raw.is_null() { None } else { Some(Self(raw)) }
    }
}
impl Drop for Handle {
    fn drop(&mut self) {
        // Each non-null handle is owned here, and children drop before their parents.
        unsafe {
            let _ = WinHttpCloseHandle(self.0);
        }
    }
}

fn request(started: Instant) -> Option<Vec<u8>> {
    // All calls are synchronous on a worker thread. The buffers below stay
    // valid for the duration of their WinHTTP call. Use OS certificate checks.
    unsafe {
        let session = Handle::open(WinHttpOpen(
            w!("PUA-Killer/signed-v1"),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            None,
            None,
            0,
        ))?;
        WinHttpSetTimeouts(session.0, 1500, 2000, 2000, 5000).ok()?;
        let conn = Handle::open(WinHttpConnect(
            session.0,
            w!("raw.githubusercontent.com"),
            443,
            0,
        ))?;
        let req = Handle::open(WinHttpOpenRequest(
            conn.0,
            w!("GET"),
            w!("/TOTH-INC/puakiller/main/library/signed-v5.json"),
            None,
            None,
            null(),
            WINHTTP_FLAG_SECURE,
        ))?;
        let disabled =
            WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION;
        WinHttpSetOption(
            Some(req.0),
            WINHTTP_OPTION_DISABLE_FEATURE,
            Some(&disabled.to_ne_bytes()),
        )
        .ok()?;
        WinHttpSendRequest(req.0, None, None, 0, 0, 0).ok()?;
        WinHttpReceiveResponse(req.0, null_mut()).ok()?;
        let mut status = 0u32;
        let mut len = 4u32;
        WinHttpQueryHeaders(
            req.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            None,
            Some((&raw mut status).cast()),
            &mut len,
            null_mut(),
        )
        .ok()?;
        if status != 200 {
            return None;
        }
        let mut bytes = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            if started.elapsed() > Duration::from_secs(6) {
                return None;
            }
            let mut used = 0;
            WinHttpReadData(req.0, buf.as_mut_ptr().cast(), buf.len() as u32, &mut used).ok()?;
            if used == 0 {
                break;
            }
            if used as usize > buf.len()
                || bytes.len() + used as usize > crate::catalog::MAX_ENVELOPE
            {
                return None;
            }
            bytes.extend_from_slice(&buf[..used as usize]);
        }
        Some(bytes)
    }
}

pub struct Update {
    started: Instant,
    receiver: std::sync::mpsc::Receiver<Vec<u8>>,
}
impl Update {
    pub fn finish(self) -> Option<Vec<u8>> {
        let remaining = Duration::from_secs(6).saturating_sub(self.started.elapsed());
        self.receiver.recv_timeout(remaining).ok()
    }
}
pub fn begin() -> Update {
    let start = Instant::now();
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let _ = std::thread::Builder::new()
        .name("catalog".into())
        .spawn(move || {
            if let Some(data) = request(start) {
                let _ = tx.send(data);
            }
        });
    Update {
        started: start,
        receiver: rx,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[ignore = "online test against the production signed feed without scanning any files"]
    fn public_catalog_without_scanning() {
        let (_, _, status) = crate::catalog::online(super::begin().finish(), |seq, digest| {
            seq > 0 && digest.len() == 64
        });
        println!("{status}");
        assert!(status.starts_with("GitHub | live library"));
        assert!(status.contains("Ed25519 verified"));
    }
}
