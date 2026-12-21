//! Network data can add detections or retire rules. It cannot grant deletion authority.
use crate::library::Library;
use sha2::{Digest, Sha256};
const BUILTIN: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/catalog.json"));

pub fn embedded() -> Library {
    Library::parse(BUILTIN).expect("validated at build time")
}
pub fn approvals() -> Vec<crate::library::Rule> {
    let baseline = embedded();
    let mut trusted = Library::parse(include_bytes!("../approved.json"))
        .expect("validated at build time")
        .entries;
    trusted.retain_mut(|a| {
        let Some(b) = baseline
            .entries
            .iter()
            .find(|b| b.id == a.id && b.label == a.label && b.hash_filename == a.hash_filename)
        else {
            return false;
        };
        a.folders.retain(|d| b.folders.contains(d));
        a.hashes.retain(|h| b.hashes.contains(h));
        !a.hashes.is_empty()
    });
    trusted
}
fn status(name: &str, lib: &Library, bytes: &[u8]) -> String {
    let digest = format!("{:x}", Sha256::digest(bytes));
    format!(
        "{name} | {} rules | sha256={}",
        lib.entries.len(),
        &digest[..12]
    )
}
#[cfg(any(not(feature = "online"), test))]
pub fn local() -> (Library, String) {
    let lib = embedded();
    let msg = status("Offline | embedded library", &lib, BUILTIN);
    (lib, msg)
}
#[cfg(any(feature = "online", test))]
pub fn online(bytes: Option<Vec<u8>>) -> (Library, String) {
    if let Some(raw) = bytes
        && let Ok(lib) = Library::parse(&raw)
    {
        let msg = status("GitHub | live library", &lib, &raw);
        return (lib, msg);
    }
    let lib = embedded();
    let msg = status(
        "GitHub update unavailable or invalid | embedded fallback",
        &lib,
        BUILTIN,
    );
    (lib, msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{library::MAX_BYTES, scan::Index};
    use serde_json::{Value, json};

    fn sample() -> Value {
        json!({"schema":1,"entries":[{
            "id":"example","label":"Example","names":["Example Product"],
            "folders":["Example/App"],"markers":["Example.exe"],
            "source":"https://example.org/findings"
        }]})
    }
    fn feed(f: &Value) -> (Library, String) {
        online(Some(serde_json::to_vec(f).unwrap()))
    }
    #[test]
    fn complete_replacement_can_add_and_retire_rules() {
        let (live, msg) = feed(&sample());
        assert!(msg.starts_with("GitHub |"));
        let index = Index::new(&live.entries);
        assert!(index.registered("Example Product").is_some());
        assert!(index.registered("OneBrowser").is_none());
        let (local, msg) = local();
        assert!(msg.starts_with("Offline"));
        assert!(
            Index::new(&local.entries)
                .registered("OneBrowser")
                .is_some()
        );
        let (again, msg) = online(Some(BUILTIN.to_vec()));
        assert!(msg.starts_with("GitHub |"));
        assert_eq!(local.entries.len(), again.entries.len());
    }
    #[test]
    fn malformed_download_falls_back_atomically() {
        for (field, val) in [
            ("id", json!("bad/id")),
            ("names", json!(["Name", "Name"])),
            ("markers", json!(["con.exe"])),
            ("folders", json!(["../Windows"])),
            ("folders", json!(["C:\\Windows"])),
            ("markers", json!(["*.exe"])),
            ("label", json!("Kingsoft Office")),
            ("hashes", json!(["bad"])),
            ("source", json!("file:///local")),
            ("command", json!("anything")),
            ("hashFilename", json!("../file.exe")),
            ("hashFilename", Value::Null),
            ("label", json!("PDFView")),
        ] {
            let mut f = sample();
            f["entries"][0][field] = val;
            assert!(feed(&f).1.contains("fallback"), "{field}");
        }
        let mut f = sample();
        let dup = f["entries"][0].clone();
        f["entries"].as_array_mut().unwrap().push(dup);
        assert!(feed(&f).1.contains("fallback"));
        for data in [
            None,
            Some(vec![0; MAX_BYTES + 1]),
            Some(b"{".to_vec()),
            Some(br#"{"schema":1,"entries":[]}"#.to_vec()),
        ] {
            let (lib, msg) = online(data);
            assert!(msg.contains("fallback"));
            assert_eq!(lib.entries.len(), embedded().entries.len());
        }
    }
    #[test]
    fn only_a_separate_review_can_approve_a_hash() {
        let known = Library::parse(include_bytes!("../approved.json"))
            .unwrap()
            .entries;
        let pinned = known.iter().find(|r| r.id == "pdf-view").unwrap();
        assert_eq!(pinned.hash_filename.as_deref(), Some("PDFView.exe"));
        assert!(known.iter().all(|r| !r.hashes.is_empty()));
    }
}
