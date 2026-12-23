//! Read only the pinned file. Even FILE_VER_GET_NEUTRAL can substitute strings
//! from an external .mui file, which isn't covered by the editor's signature.
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
};

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Missing or ambiguous WPS version information",
    )
}

fn word(data: &[u8], at: usize) -> io::Result<usize> {
    let b = data.get(at..at + 2).ok_or_else(invalid)?;
    Ok(u16::from_le_bytes([b[0], b[1]]) as usize)
}

fn dword(data: &[u8], at: usize) -> io::Result<usize> {
    Ok(word(data, at)? | (word(data, at + 2)? << 16))
}

// Offsets are 32-bit PE fields on our 64-bit target. Bound reads separately
// from file size so a large editor never needs to be buffered in full.
fn read_at(mut file: &File, offset: usize, len: usize) -> io::Result<Vec<u8>> {
    file.seek(SeekFrom::Start(offset as u64))?;
    let mut bytes = vec![0; len];
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn resources(file: &File) -> io::Result<(usize, Vec<u8>)> {
    let dos = read_at(file, 0, 64)?;
    let pe = dword(&dos, 60)?;
    let header = read_at(file, pe, 24)?;
    let sections = word(&header, 6)?;
    let size = word(&header, 20)?;
    if !dos.starts_with(b"MZ") || !header.starts_with(b"PE\0\0") || !(1..=96).contains(&sections) {
        return Err(invalid());
    }
    let optional = read_at(file, pe + 24, size)?;
    let dirs = match word(&optional, 0)? {
        0x10b => 96,  // PE32
        0x20b => 112, // PE32+
        _ => return Err(invalid()),
    };
    let rva = dword(&optional, dirs + 16)?;
    let len = dword(&optional, dirs + 20)?;
    if dword(&optional, dirs - 4)? < 3 || !(16..=16 * 1024 * 1024).contains(&len) {
        return Err(invalid());
    }
    let table = read_at(file, pe + 24 + size, sections * 40)?;
    for section in table.as_chunks::<40>().0.iter() {
        if let Some(delta) = rva.checked_sub(dword(section, 12)?)
            && delta + len <= dword(section, 16)?
        {
            return Ok((rva, read_at(file, dword(section, 20)? + delta, len)?));
        }
    }
    Err(invalid())
}

// The resource tree has three levels: RT_VERSION, VS_VERSION_INFO, language.
// Only an unambiguous single-language leaf qualifies.
fn version(data: &[u8], base: usize) -> io::Result<&[u8]> {
    const DIRECTORY: usize = 1 << 31;
    let mut at = 0;
    for id in [Some(16), Some(1), None] {
        let count = word(data, at + 12)? + word(data, at + 14)?;
        let rows = data.get(at + 16..at + 16 + 8 * count).ok_or_else(invalid)?;
        let mut matches = rows
            .as_chunks::<8>()
            .0
            .iter()
            .filter(|r| id.is_none() || dword(*r, 0).ok() == id);
        let entry = matches.next().ok_or_else(invalid)?;
        let offset = dword(entry, 4)?;
        if matches.next().is_some() || (offset & DIRECTORY != 0) != id.is_some() {
            return Err(invalid());
        }
        at = offset & !DIRECTORY;
    }
    let start = dword(data, at)?.checked_sub(base).ok_or_else(invalid)?;
    data.get(start..start + dword(data, at + 4)?)
        .ok_or_else(invalid)
}

fn text(data: &[u8]) -> io::Result<String> {
    let words: Vec<_> = data
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u16::from_le_bytes([p[0], p[1]]))
        .collect();
    String::from_utf16(&words).map_err(|_| invalid())
}

struct Block<'a> {
    key: String,
    value: &'a [u8],
    children: &'a [u8],
}

// VERSIONINFO children have DWORD alignment. Binary values count bytes,
// string values count UTF-16 code units, including the terminating NUL.
fn only<'a>(mut data: &'a [u8], key: Option<&str>) -> io::Result<Block<'a>> {
    let mut found = None;
    while !data.is_empty() {
        let size = word(data, 0)?;
        let item = data.get(..size).ok_or_else(invalid)?;
        let length = word(item, 2)?
            * match word(item, 4)? {
                0 => 1,
                1 => 2,
                _ => return Err(invalid()),
            };
        let end = 6 + 2 * item[6..]
            .as_chunks::<2>()
            .0
            .iter()
            .position(|p| *p == [0, 0])
            .ok_or_else(invalid)?;
        let name = text(&item[6..end])?;
        if key.is_none_or(|k| name.eq_ignore_ascii_case(k)) {
            if found.is_some() {
                return Err(invalid());
            }
            let start = (end + 5) & !3;
            found = Some(Block {
                key: name,
                value: item.get(start..start + length).ok_or_else(invalid)?,
                children: item.get((start + length + 3) & !3..).unwrap_or_default(),
            });
        }
        data = data.get((size + 3) & !3..).unwrap_or_default();
    }
    found.ok_or_else(invalid)
}

fn identity(data: &[u8]) -> io::Result<(String, String)> {
    // The PE resource can include zero padding past the root's declared
    // length (e.g. a 900-byte VERSIONINFO in a 904-byte resource).
    let (body, pad) = data.split_at_checked(word(data, 0)?).ok_or_else(invalid)?;
    if pad.len() > 7 || pad.iter().any(|b| *b != 0) {
        return Err(invalid());
    }
    let root = only(body, Some("VS_VERSION_INFO"))?;
    let info = only(root.children, Some("StringFileInfo"))?;
    let table = only(info.children, None)?;
    if table.key.len() != 8 || !table.key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid());
    }
    let field = |key| {
        let bytes = only(table.children, Some(key))?.value;
        if !bytes.len().is_multiple_of(2) {
            return Err(invalid());
        }
        text(bytes.strip_suffix(&[0, 0]).ok_or_else(invalid)?)
    };
    Ok((field("ProductName")?, field("OriginalFilename")?))
}

fn check(data: &[u8], editor: &str) -> io::Result<()> {
    let (product, original) = identity(data)?;
    if product != "WPS Office" || !original.eq_ignore_ascii_case(editor) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Unexpected WPS product or original filename",
        ));
    }
    Ok(())
}

pub(crate) fn verify(file: &File, editor: &str) -> io::Result<()> {
    let (base, data) = resources(file)?;
    check(version(&data, base)?, editor)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(key: &str, value: &str, children: &[Vec<u8>]) -> Vec<u8> {
        let wide = |s: &str| {
            s.encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>()
        };
        let mut b = vec![0, 0, 0, 0, 1, 0];
        b.extend(wide(key));
        b.resize(b.len().next_multiple_of(4), 0);
        if !value.is_empty() {
            let bytes = wide(value);
            b[2..4].copy_from_slice(&((bytes.len() / 2) as u16).to_le_bytes());
            b.extend(bytes);
        }
        for child in children {
            b.resize(b.len().next_multiple_of(4), 0);
            b.extend(child);
        }
        let len = b.len() as u16;
        b[..2].copy_from_slice(&len.to_le_bytes());
        b
    }

    #[test]
    fn exact_embedded_identity_and_bounds() {
        let fixture = |name, product| {
            let table = block(
                "040904B0",
                "",
                &[
                    block("OriginalFilename", name, &[]),
                    block("ProductName", product, &[]),
                ],
            );
            block(
                "VS_VERSION_INFO",
                "",
                &[block("StringFileInfo", "", &[table])],
            )
        };
        let good = fixture("WPS.EXE", "WPS Office");
        check(&good, "wps.exe").unwrap();
        let mut padded = good.clone();
        padded.extend([0; 4]);
        check(&padded, "wps.exe").unwrap();
        padded.push(1);
        assert!(check(&padded, "wps.exe").is_err());
        assert!(check(&good, "et.exe").is_err());
        assert!(check(&fixture("wps.exe\0other", "WPS Office"), "wps.exe").is_err());
        assert!(check(&fixture("wps.exe", "WPS Office Helper"), "wps.exe").is_err());
        for n in 0..good.len() {
            assert!(check(&good[..n], "wps.exe").is_err());
        }
        assert!(version(&[0xff; 64], 0).is_err());
    }

    #[test]
    fn reads_real_windows_pe_without_execution() {
        let path = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join(r"System32\cmd.exe");
        let file = File::open(path).unwrap();
        let (base, data) = resources(&file).unwrap();
        let (product, original) = identity(version(&data, base).unwrap()).unwrap();
        assert!(!product.is_empty() && original.eq_ignore_ascii_case("cmd.exe"));
        assert!(verify(&file, "wps.exe").is_err());
    }
}
