//! Classic per-profile WPS editors. No user-controlled image is executed,
//! no hive is mounted and the original uninstaller remains available.
use crate::{
    cleanup::{self, Report},
    hardening, scan, wps, wps_version,
};
use std::{
    fs::{self, File},
    io::{self, Seek},
    path::{Path, PathBuf},
};

const SUITE: &str = r"AppData\Local\Kingsoft\WPS Office";
const MAX_EDITOR: u64 = 128 * 1024 * 1024;

pub(crate) struct VerifiedEditor(PathBuf, String);
impl VerifiedEditor {
    pub(crate) fn into_parts(self) -> (PathBuf, String) {
        (self.0, self.1)
    }
}

pub(crate) fn pin_ancestors(path: &Path) -> io::Result<Vec<File>> {
    let dir = path
        .parent()
        .ok_or_else(|| io::Error::other("Missing editor directory"))?;
    dir.ancestors()
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(hardening::pin_directory)
        .collect()
}

fn verify(mut file: &File, path: &Path, editor: &str) -> io::Result<()> {
    wps::verify_signer(file, path)?;
    file.rewind()?;
    wps_version::verify(file, editor)
}

fn inspect_one(
    path: &Path,
    editor: &str,
    check: fn(&File, &Path, &str) -> io::Result<()>,
) -> io::Result<(VerifiedEditor, u64)> {
    let (mut f, bytes) = scan::open_binary(path, true)?;
    if !(68..=MAX_EDITOR).contains(&bytes) {
        return Err(io::Error::other("Unexpected WPS editor size"));
    }
    check(&f, path, editor)?;
    f.rewind()?;
    let hash = scan::file_digest(f)?;
    Ok((VerifiedEditor(path.to_owned(), hash), bytes))
}

fn skipped(report: &mut Report, path: &Path, error: impl std::fmt::Display) {
    report.skipped += 1;
    report.notes.push(format!(
        "SKIPPED | {} | WPS editor check | {error}",
        path.display()
    ));
}

const SUITES: [&str; 5] = [
    SUITE,
    r"AppData\Local\Programs\Kingsoft\WPS Office",
    r"AppData\Local\Programs\WPS Office",
    r"Apps\Kingsoft\WPS Office",
    r"Apps\WPS Office",
];
pub(crate) fn allowed_suite(home: &Path, suite: &Path) -> bool {
    SUITES.iter().any(|d| suite == home.join(d)) || registered_suite(home, suite)
}

// Registered custom layouts are bounded to one vendor folder inside a local
// applications directory. The registry alone is never evidence for deletion.
fn registered_suite(home: &Path, suite: &Path) -> bool {
    [home.join("Apps"),home.join(r"AppData\Local\Programs")].iter().any(|base|{
        let Ok(rel)=suite.strip_prefix(base) else{return false};
        let parts:Vec<_>=rel.components().collect();
        matches!(parts.as_slice(),[std::path::Component::Normal(vendor),std::path::Component::Normal(product)]
            if product.eq_ignore_ascii_case("WPS Office") && vendor.to_str().is_some_and(|s| (2..=64).contains(&s.len())
                && s.trim()==s && s.bytes().all(|b|b.is_ascii_alphanumeric()||b" -_".contains(&b))))
    })
}

pub(crate) fn custom(home: &Path, location: &str, report: &mut Report) {
    let suite = PathBuf::from(location);
    if SUITES.iter().any(|d| suite == home.join(d)) {
        return;
    }
    if !registered_suite(home, &suite) {
        report.notes.push(format!(
            "REVIEW ONLY | WPS custom installation outside supported application folders | {}",
            suite.display()
        ));
        return;
    }
    if let Err(e) = discover_suite(suite.clone(), report, verify) {
        skipped(report, &suite, e)
    }
}

fn discover(
    home: &Path,
    report: &mut Report,
    check: fn(&File, &Path, &str) -> io::Result<()>,
) -> io::Result<()> {
    for rel in SUITES {
        let suite = home.join(rel);
        if let Err(e) = discover_suite(suite.clone(), report, check) {
            skipped(report, &suite, e)
        }
    }
    Ok(())
}

fn discover_suite(
    suite: PathBuf,
    report: &mut Report,
    check: fn(&File, &Path, &str) -> io::Result<()>,
) -> io::Result<()> {
    // Acquire the directory chain from the drive root down before reading
    // any child. Missing optional WPS directories are normal.
    let mut pins = Vec::new();
    for dir in suite.ancestors().collect::<Vec<_>>().into_iter().rev() {
        match hardening::pin_directory(dir) {
            Ok(f) => pins.push(f),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                skipped(report, dir, e);
                return Ok(());
            }
        }
    }
    for (n, item) in fs::read_dir(&suite)?.enumerate() {
        if n >= 512 {
            return Err(io::Error::other("WPS folder entry limit reached"));
        }
        let item = item?;
        if !item.file_name().to_str().is_some_and(wps::version) {
            continue;
        }
        let release = item.path();
        let _release = match hardening::pin_directory(&release) {
            Ok(f) => f,
            Err(e) => {
                skipped(report, &release, e);
                continue;
            }
        };
        let bin = release.join("office6");
        let _bin = match hardening::pin_directory(&bin) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                skipped(report, &bin, e);
                continue;
            }
        };
        for name in wps::EDITORS {
            let path = bin.join(name);
            match fs::symlink_metadata(&path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => {
                    skipped(report, &path, e);
                    continue;
                }
                Ok(_) => {}
            }
            report.scan.files += 1;
            match cleanup::retry_locked(|| inspect_one(&path, name, check), std::thread::sleep) {
                Ok(((editor, bytes), _)) => {
                    report.scan.bytes_hashed += bytes;
                    report.hits.push(scan::Hit::verified_editor(editor));
                }
                Err(e) => skipped(report, &path, e),
            }
        }
    }
    Ok(())
}

pub(crate) fn inspect(home: &Path, report: &mut Report) {
    if let Err(e) = discover(home, report, verify) {
        skipped(report, &home.join(SUITE), e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(name: &str) -> PathBuf {
        let home = std::env::temp_dir().join(format!("wps-{name}-{}", std::process::id()));
        fs::create_dir(&home).unwrap();
        home
    }
    #[test]
    fn exact_layout_independent_of_loaded_hive() {
        for user in ["offline", "loaded"] {
            let home = fixture(user);
            let root = home.join(SUITE);
            let bin = root.join(r"12.1.0.20000\office6");
            for dir in [
                &bin,
                &root.join(r"12.0\office6"),
                &root.join(r"12.1.0.20000\utility"),
                &home.join(r"AppData\Local\Kingsoft\Another\12.1.0.20000\office6"),
            ] {
                fs::create_dir_all(dir).unwrap();
                for name in wps::EDITORS.into_iter().chain([
                    "abc.exe",
                    "uninst.exe",
                    "update.exe",
                    "notes.docx",
                ]) {
                    fs::write(dir.join(name), [41; 130]).unwrap();
                }
            }
            let mut r = Report::default();
            discover(&home, &mut r, |mut file, _, _| {
                file.seek(io::SeekFrom::Start(123))?;
                Ok(())
            })
            .unwrap();
            assert_eq!(
                (r.scan.files, r.hits.len(), r.scan.bytes_hashed, r.skipped),
                (4, 4, 520, 0)
            );
            for h in r.hits {
                assert!(h.is_editor());
                let (p, hash) = h.candidate().unwrap();
                assert_eq!(p.parent(), Some(bin.as_path()));
                assert_eq!(hash, scan::file_digest(File::open(p).unwrap()).unwrap());
            }
            // Real verification rejects the unsigned placeholders.
            let mut r = Report::default();
            inspect(&home, &mut r);
            assert!(r.hits.is_empty());
            assert_eq!(r.skipped, 4);
            assert!(r.notes.iter().all(|l| l.contains("Authenticode")));
            fs::remove_dir_all(home).unwrap();
        }
    }

    #[test]
    fn custom_wps_locations_stay_inside_the_registered_profile() {
        let h = Path::new(r"C:\Users\Owner");
        assert!(registered_suite(h, &h.join(r"Apps\Vendor\WPS Office")));
        for p in [
            r"Documents\WPS Office",
            r"Apps\..\WPS Office",
            r"Apps\Vendor\Kingsoft Antivirus",
            r"C:\Users\Other\Apps\Vendor\WPS Office",
        ] {
            assert!(!registered_suite(h, &h.join(p)));
        }
    }

    #[test]
    fn no_suite_no_action_or_directory_creation() {
        let home = fixture("missing");
        let mut r = Report::default();
        inspect(&home, &mut r);
        assert!(r.hits.is_empty() && r.notes.is_empty() && !home.join(SUITE).exists());
        fs::remove_dir(home).unwrap();
    }
}
