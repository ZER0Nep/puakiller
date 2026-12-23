//! Read only the two installed-app branches of an unloaded local user hive.
//! Never mount the profile, expand strings, replay logs, or interpret commands.
//! REGF offsets are relative to the first bin and point to a signed cell size.
//! Layout reference: libyal/libregf Windows NT Registry File (REGF) format.
use crate::scan;
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::Path,
};

fn invalid() -> io::Error {
    io::Error::other("invalid or over-limit registry hive")
}
fn part(b: &[u8], start: usize, len: usize) -> io::Result<&[u8]> {
    b.get(start..)
        .and_then(|v| v.get(..len))
        .ok_or_else(invalid)
}
fn word(b: &[u8], off: usize) -> io::Result<usize> {
    Ok(u16::from_le_bytes(part(b, off, 2)?.try_into().map_err(|_| invalid())?) as usize)
}
fn num(b: &[u8], off: usize) -> io::Result<u32> {
    Ok(u32::from_le_bytes(
        part(b, off, 4)?.try_into().map_err(|_| invalid())?,
    ))
}
fn string(b: &[u8]) -> io::Result<String> {
    if !b.len().is_multiple_of(2) {
        return Err(invalid());
    }
    let units = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u16::from_le_bytes([p[0], p[1]]))
        .collect::<Vec<_>>();
    let s = String::from_utf16(&units).map_err(|_| invalid())?;
    let s = s.trim_end_matches('\0');
    if s.contains('\0') {
        return Err(invalid());
    }
    Ok(s.to_owned())
}
fn named(b: &[u8], vk: bool, expected: &str) -> io::Result<bool> {
    let (start, len, compressed) = if vk {
        (20, word(b, 2)?, word(b, 16)? & 1 != 0)
    } else {
        (76, word(b, 72)?, word(b, 2)? & 32 != 0)
    };
    let bytes = part(b, start, len)?;
    if compressed {
        return Ok(bytes.eq_ignore_ascii_case(expected.as_bytes()));
    }
    Ok(bytes.len() == expected.len() * 2
        && bytes
            .as_chunks::<2>()
            .0
            .iter()
            .zip(expected.bytes())
            .all(|(p, c)| p[1] == 0 && p[0].eq_ignore_ascii_case(&c)))
}
struct Reader {
    f: File,
    end: u64,
    budget: usize,
    reads: usize,
}
impl Reader {
    fn cell(&mut self, offset: u32, limit: usize) -> io::Result<Vec<u8>> {
        let at = 4096 + u64::from(offset);
        if self.reads == 0 || !offset.is_multiple_of(8) || offset < 32 || at + 8 > self.end {
            return Err(invalid());
        }
        self.reads -= 1;
        self.f.seek(SeekFrom::Start(at))?;
        let mut size = [0; 4];
        self.f.read_exact(&mut size)?;
        let signed = i32::from_le_bytes(size);
        let len = signed.unsigned_abs() as usize;
        if signed >= 0 || !len.is_multiple_of(8) || at + len as u64 > self.end {
            return Err(invalid());
        }
        let n = (len - 4).min(limit);
        self.budget = self.budget.checked_sub(n).ok_or_else(invalid)?;
        let mut bytes = vec![0; n];
        self.f.read_exact(&mut bytes)?;
        Ok(bytes)
    }
    fn node(&mut self, id: u32) -> io::Result<Vec<u8>> {
        let b = self.cell(id, 65536)?;
        if b.len() < 76 || !b.starts_with(b"nk") {
            return Err(invalid());
        }
        Ok(b)
    }
    fn index(&mut self, id: u32, top: bool, out: &mut Vec<u32>, max: usize) -> io::Result<()> {
        let b = self.cell(id, 4 + 8 * max)?;
        let count = word(&b, 2)?;
        if count == 0 || count > max {
            return Err(invalid());
        }
        let width = match part(&b, 0, 2)? {
            b"lf" | b"lh" => 8,
            b"li" => 4,
            b"ri" if top => {
                for i in 0..count {
                    self.index(num(&b, 4 + i * 4)?, false, out, max)?;
                }
                return Ok(());
            }
            _ => return Err(invalid()),
        };
        if out.len() + count > max {
            return Err(invalid());
        }
        for i in 0..count {
            out.push(num(&b, 4 + i * width)?);
        }
        Ok(())
    }
    fn children(&mut self, b: &[u8]) -> io::Result<Vec<u32>> {
        let n = num(b, 20)? as usize;
        if n > 16384 {
            return Err(invalid());
        }
        let mut ids = Vec::with_capacity(n);
        if n > 0 {
            self.index(num(b, 28)?, true, &mut ids, n)?;
        }
        if ids.len() != n {
            return Err(invalid());
        }
        Ok(ids)
    }
    fn child(&mut self, node: &[u8], name: &str) -> io::Result<Option<Vec<u8>>> {
        for offset in self.children(node)? {
            let item = self.node(offset)?;
            if named(&item, false, name)? {
                return Ok(Some(item));
            }
        }
        Ok(None)
    }
    fn values(&mut self, node: &[u8]) -> io::Result<Option<(String, String)>> {
        let count = num(node, 36)? as usize;
        if count == 0 {
            return Ok(None);
        }
        if count > 1024 {
            return Err(invalid());
        }
        let list = self.cell(num(node, 40)?, 4 * count)?;
        let mut name = String::new();
        let mut publisher = String::new();
        for i in 0..count {
            let b = self.cell(num(&list, i * 4)?, 65536)?;
            if !b.starts_with(b"vk") {
                return Err(invalid());
            }
            let dst = if named(&b, true, "DisplayName")? {
                &mut name
            } else if named(&b, true, "Publisher")? {
                &mut publisher
            } else {
                continue;
            };
            if !matches!(num(&b, 12)?, 1 | 2) {
                continue;
            }
            let n = num(&b, 4)?;
            let len = (n & 0x7fff_ffff) as usize;
            if len == 0 || len > 1024 {
                continue;
            }
            *dst = if n >> 31 == 1 {
                string(part(part(&b, 8, 4)?, 0, len)?)?
            } else {
                let data = self.cell(num(&b, 8)?, len)?;
                string(part(&data, 0, len)?)?
            };
        }
        Ok((!name.is_empty()).then_some((name, publisher)))
    }
}

pub(crate) fn installed(home: &Path) -> io::Result<Vec<(String, String)>> {
    let path = home.join("NTUSER.DAT");
    scan::check_path(&path)?;
    // Never block a concurrent logon. Discard a changing snapshot.
    let (mut f, len) = scan::open_binary(&path, false)?;
    let modified = f.metadata()?.modified()?;
    let mut b = [0u8; 512];
    f.read_exact(&mut b)?;
    if !b.starts_with(b"regf") || num(&b, 20)? != 1 || num(&b, 28)? != 0 || num(&b, 32)? != 1 {
        return Err(invalid());
    }
    if num(&b, 4)? != num(&b, 8)? {
        return Err(io::Error::other(
            "offline registry needs transaction recovery",
        ));
    }
    let mut checksum = 0;
    for i in (0..508).step_by(4) {
        checksum ^= num(&b, i)?;
    }
    if checksum.clamp(1, u32::MAX - 1) != num(&b, 508)? {
        return Err(invalid());
    }
    let end = 4096 + u64::from(num(&b, 40)?);
    if end > len || !end.is_multiple_of(4096) {
        return Err(invalid());
    }
    let mut reader = Reader {
        f,
        end,
        budget: 32 * 1024 * 1024,
        reads: 120000,
    };
    let root = reader.node(num(&b, 36)?)?;
    let Some(software) = reader.child(&root, "Software")? else {
        return Ok(vec![]);
    };
    let mut result = Vec::new();
    'branch: for wow in [false, true] {
        let mut node = software.clone();
        if wow {
            let Some(view) = reader.child(&node, "WOW6432Node")? else {
                continue;
            };
            node = view;
        }
        for key in ["Microsoft", "Windows", "CurrentVersion", "Uninstall"] {
            let Some(child) = reader.child(&node, key)? else {
                continue 'branch;
            };
            node = child;
        }
        for id in reader.children(&node)? {
            let app = reader.node(id)?;
            if let Some(record) = reader.values(&app)? {
                result.push(record);
            }
        }
    }
    let mut end_header = [0u8; 512];
    reader.f.rewind()?;
    reader.f.read_exact(&mut end_header)?;
    if b != end_header || reader.f.metadata()?.modified()? != modified {
        return Err(io::Error::other("profile changed during registry scan"));
    }
    Ok(result)
}

use winreg::{RegKey, enums::*};
pub(crate) enum Profile {
    Live(RegKey),
    Offline(Vec<(String, String)>),
}

pub(crate) fn profile(sid: &str, home: &Path) -> io::Result<Profile> {
    let loaded =
        || RegKey::predef(HKEY_USERS).open_subkey_with_flags(sid, KEY_READ | KEY_WOW64_64KEY);
    match loaded() {
        Ok(h) => return Ok(Profile::Live(h)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let snapshot = installed(home);
    match loaded() {
        Ok(h) => Ok(Profile::Live(h)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => snapshot.map(Profile::Offline),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::PathBuf};
    #[test]
    fn registration_rules_for_other_products_and_scopes() {
        for (scope, machine, user) in [
            ("allUsers", true, true),
            ("machine", true, false),
            ("user", false, true),
        ] {
            let rules:Vec<scan::Rule>=serde_json::from_value(serde_json::json!([{
                "id":"example","label":"Example","source":"https://example.org/viewer",
                "names":["Old Example"],"registry":{"uninstallNames":["Example Viewer"],"publishers":["Example Corp"],"scope":scope,"verifyUninstall":true}
            }])).unwrap();
            rules[0].validate().unwrap();
            let index = scan::Index::new(&rules);
            for (is_machine, expected) in [(true, machine), (false, user)] {
                assert_eq!(
                    index
                        .residual("Example Viewer", "Example Corp", is_machine, false)
                        .is_some(),
                    expected
                );
                assert!(
                    index
                        .installed("Old Example", "Example Corp", is_machine)
                        .is_none()
                );
                assert!(
                    index
                        .installed("Example Viewer", "Wrong", is_machine)
                        .is_none()
                );
                assert!(index.installed("Example Viewer", "", is_machine).is_none());
            }
        }
    }

    #[test]
    fn offline_fixture_in_both_views() {
        let Some(dir) = std::env::var_os("PUA_HIVE_FIXTURE") else {
            return;
        };
        let home = PathBuf::from(dir);
        let path = home.join("NTUSER.DAT");
        let before = fs::read(&path).unwrap();
        let Profile::Offline(rows) = profile("S-1-5-21-0-0-0-10424", &home).unwrap() else {
            panic!("expected unloaded profile")
        };
        assert_eq!(rows.len(), 3);
        assert!(rows.contains(&("Example Viewer".into(), "Example Corp".into())));
        assert!(rows.contains(&("WPS Office".into(), "Kingsoft Corp.".into())));
        let rules = scan::rules();
        let index = scan::Index::new(&rules);
        let ids = rows
            .iter()
            .filter_map(|(n, p)| index.residual(n, p, false, true))
            .collect::<Vec<_>>();
        assert_eq!(ids, ["wps-office"]);
        let rules:Vec<scan::Rule>=serde_json::from_value(serde_json::json!([{
            "id":"example","label":"Example","source":"https://example.org/",
            "registry":{"uninstallNames":["Example Viewer"],"scope":"user","publishers":["Example Corp"],"verifyUninstall":true}
        }])).unwrap();
        let index = scan::Index::new(&rules);
        let ids = rows
            .iter()
            .filter_map(|(n, p)| index.residual(n, p, false, false))
            .collect::<Vec<_>>();
        assert_eq!(ids, ["example"]);
        assert_eq!(before, fs::read(&path).unwrap());
        let scratch = std::env::temp_dir().join(format!("pua-hive-test-{}", std::process::id()));
        fs::create_dir(&scratch).unwrap();
        let copy = scratch.join("NTUSER.DAT");
        for pos in [0, 4, 508, 4096 + num(&before, 36).unwrap() as usize + 4] {
            let mut bad = before.clone();
            bad[pos] ^= 1;
            fs::write(&copy, bad).unwrap();
            assert!(installed(&scratch).is_err());
        }
        fs::write(&copy, &before[..515]).unwrap();
        assert!(installed(&scratch).is_err());
        fs::remove_file(copy).unwrap();
        fs::remove_dir(scratch).unwrap();
    }
    #[test]
    fn registry_hits_only_report() {
        let rules = scan::rules();
        let index = scan::Index::new(&rules);
        assert!(index.installed("WPS Office", "Other", false).is_none());
        let hit = index
            .installed("Kingsoft Office (1.2.3.4)", "KINGSOFT CORP.", true)
            .unwrap();
        assert!(hit.candidate().is_none());
        assert_eq!(hit.product_id, "wps-office");
    }
}
