//! Per-account rollback protection for authenticated online catalogs.
//! Each advancement appends a checksummed record. Interrupted writes fail
//! closed without replacing a path or truncating the previous checkpoint.
use crate::{scan, session};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
use std::path::Path;
use windows::Win32::{Foundation::HANDLE, Storage::FileSystem::*};

// The v1 projection and full v2 catalog intentionally have different digests
// at the same sequence. Never let one edition overwrite the other's history.
const NAME: &str = "catalog-v2.checkpoint";
const MAGIC: &[u8; 24] = b"PUA-Killer checkpoint v1";
const SIZE: usize = 128;
const MAX_BYTES: u64 = 8 * 1024 * 1024;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid catalog checkpoint")
}

fn valid_digest(bytes: &[u8]) -> bool {
    bytes.len() == 64
        && bytes
            .iter()
            .all(|&b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

// Verify the actual opened handle before any writes, including for a new file.
fn verify(file: &File, path: &Path) -> io::Result<()> {
    let handle = HANDLE(file.as_raw_handle());
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(handle, &mut info) }.map_err(io::Error::other)?;
    if info.nNumberOfLinks != 1
        || info.dwFileAttributes
            & (FILE_ATTRIBUTE_DIRECTORY.0
                | FILE_ATTRIBUTE_REPARSE_POINT.0
                | FILE_ATTRIBUTE_READONLY.0
                | FILE_ATTRIBUTE_SYSTEM.0
                | FILE_ATTRIBUTE_OFFLINE.0)
            != 0
        || !scan::ordinary(path)
    {
        return Err(invalid());
    }
    let mut buf = vec![0u16; 32768];
    let n = unsafe { GetFinalPathNameByHandleW(handle, &mut buf, FILE_NAME_NORMALIZED) } as usize;
    if n == 0 || n >= buf.len() {
        return Err(invalid());
    }
    let actual = String::from_utf16(&buf[..n]).map_err(io::Error::other)?;
    if !actual.strip_prefix(r"\\?\").is_some_and(|p| {
        path.as_os_str()
            .eq_ignore_ascii_case(std::ffi::OsStr::new(p))
    }) {
        return Err(invalid());
    }
    Ok(())
}

/// Called only after verification of the signed payload. Retain the returned
/// handle for the entire scan so two different releases cannot run concurrently.
pub fn remember(base: &Path, sequence: u64, digest: &str) -> io::Result<File> {
    if sequence == 0
        || !valid_digest(digest.as_bytes())
        || !session::fixed_disk(base)
        || !scan::ordinary(base)
    {
        return Err(invalid());
    }
    // Pin the verified working directory against rename or redirection on open.
    let directory = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(base)?;
    if !scan::ordinary(base) || !directory.metadata()?.is_dir() {
        return Err(invalid());
    }
    let path = base.join(NAME);
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_WRITE_THROUGH.0);
    let (mut file, created) = match options.open(&path) {
        Ok(file) => (file, false),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            (options.create_new(true).open(&path)?, true)
        }
        Err(e) => return Err(e),
    };
    verify(&file, &path)?;
    let len = file.metadata()?.len();
    if (!created && len == 0) || len > MAX_BYTES || len % SIZE as u64 != 0 {
        return Err(invalid());
    }
    let mut data = vec![0; len as usize];
    file.read_exact(&mut data)?;
    let mut previous = 0;
    for record in data.as_chunks::<SIZE>().0 {
        let version = u64::from_le_bytes(record[24..32].try_into().unwrap());
        if &record[..24] != MAGIC
            || version <= previous
            || !valid_digest(&record[32..96])
            || Sha256::digest(&record[..96])[..] != record[96..]
            || version > sequence
            || (version == sequence && &record[32..96] != digest.as_bytes())
        {
            return Err(invalid());
        }
        previous = version;
    }
    if sequence > previous {
        if len == MAX_BYTES {
            return Err(invalid());
        }
        let mut record = [0; SIZE];
        record[..24].copy_from_slice(MAGIC);
        record[24..32].copy_from_slice(&sequence.to_le_bytes());
        record[32..96].copy_from_slice(digest.as_bytes());
        let checksum = Sha256::digest(&record[..96]);
        record[96..].copy_from_slice(&checksum);
        file.write_all(&record)?;
    }
    file.sync_all()?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn fixture(case: &str) -> PathBuf {
        let base =
            std::env::temp_dir().join(format!("pua-checkpoint-{case}-{}", std::process::id()));
        fs::create_dir(&base).unwrap();
        base
    }

    #[test]
    fn monotonic_exclusive_and_scoped() {
        let a = fixture("user");
        let b = fixture("system");
        let first = "a".repeat(64);
        let second = "b".repeat(64);
        assert!(remember(&a, 0, &first).is_err());
        assert!(remember(&a, 1, &"G".repeat(64)).is_err());
        assert!(!a.join(NAME).exists());
        let held = remember(&a, 2, &first).unwrap();
        assert!(remember(&a, 3, &second).is_err());
        assert!(remember(&b, 1, &second).is_ok());
        drop(held);
        assert!(remember(&a, 2, &first).is_ok());
        assert!(remember(&a, 2, &second).is_err());
        assert!(remember(&a, 4, &second).is_ok());
        assert!(remember(&a, 2, &first).is_err());
        assert!(remember(&a, 4, &second).is_ok());
        assert_eq!(fs::metadata(a.join(NAME)).unwrap().len(), (SIZE * 2) as u64);
        fs::remove_dir_all(a).unwrap();
        fs::remove_dir_all(b).unwrap();
    }

    #[test]
    fn invalid_or_interrupted_state_is_never_overwritten() {
        let base = fixture("damaged");
        let path = base.join(NAME);
        let digest = "d".repeat(64);
        assert!(remember(&base, 1, &digest).is_ok());
        let mut damaged = fs::read(&path).unwrap();
        damaged[32] = b'a';
        for bytes in [vec![], b"unrelated".to_vec(), vec![0; SIZE - 1], damaged] {
            fs::write(&path, &bytes).unwrap();
            assert!(remember(&base, 2, &digest).is_err());
            assert_eq!(fs::read(&path).unwrap(), bytes);
        }
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn linked_state_is_rejected_even_with_a_valid_record() {
        let base = fixture("links");
        let path = base.join(NAME);
        let other = base.join("other");
        let digest = "e".repeat(64);
        assert!(remember(&base, 1, &digest).is_ok());
        fs::hard_link(&path, &other).unwrap();
        assert!(remember(&base, 2, &digest).is_err());
        fs::remove_file(&path).unwrap();
        if std::os::windows::fs::symlink_file(&other, &path).is_ok() {
            assert!(remember(&base, 2, &digest).is_err());
        }
        assert_eq!(fs::metadata(&other).unwrap().len(), SIZE as u64);
        fs::remove_dir_all(base).unwrap();
    }
}
