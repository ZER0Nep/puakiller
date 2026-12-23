//! Offline approvals are bundled. The online edition accepts approvals only
//! from a fresh, authenticated snapshot and otherwise performs detection only.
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
        if a != b
            && (a.remove_if.is_some()
                || b.remove_if.is_some()
                || a.cleanup.is_some()
                || b.cleanup.is_some())
        {
            return false;
        }
        if a != b {
            a.harden.clear();
        }
        a.folders.retain(|d| b.folders.contains(d));
        a.hashes.retain(|h| b.hashes.contains(h));
        !a.hashes.is_empty()
    });
    trusted
}
fn status(name: &str, lib: &Library, bytes: &[u8]) -> String {
    let digest = format!("{:x}", Sha256::digest(bytes));
    format!(
        "{name} | {} rules | {} alert rules | sha256={}",
        lib.entries.len(),
        lib.detections.len(),
        &digest[..12]
    )
}
pub fn local() -> (Library, String) {
    let lib = embedded();
    let msg = status("Offline | embedded library", &lib, BUILTIN);
    (lib, msg)
}
#[cfg(feature = "online")]
pub const MAX_ENVELOPE: usize = 1024 * 1024;

#[cfg(feature = "online")]
mod signed {
    use super::*;
    use crate::library::Rule;
    use ed25519_dalek::{Signature, VerifyingKey};
    use serde::Deserialize;
    use serde_json::value::RawValue;
    use std::collections::HashSet;

    pub(super) const KEY: &str = include_str!("../catalog-key.hex");
    const LIFETIME: u64 = 30 * 24 * 60 * 60;
    const CLOCK_SKEW: u64 = 300;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Envelope {
        payload: String,
        signature: String,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Payload<'a> {
        format: String,
        sequence: u64,
        issued: u64,
        expires: u64,
        #[serde(borrow)]
        catalog: &'a RawValue,
        approved: Vec<String>,
    }

    // Reject the positional array representation that serde can otherwise
    // accept for a struct. Library::parse still checks every field and limit.
    fn object(bytes: &[u8]) -> bool {
        bytes.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{')
    }

    fn hex<const N: usize>(s: &str) -> Option<[u8; N]> {
        if s.len() != N * 2 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return None;
        }
        let mut bytes = [0; N];
        for (i, dst) in bytes.iter_mut().enumerate() {
            *dst = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
        }
        Some(bytes)
    }

    pub(super) fn public_key(key: &str) -> Option<VerifyingKey> {
        let key = key
            .strip_suffix("\r\n")
            .or_else(|| key.strip_suffix('\n'))?;
        let verifier = VerifyingKey::from_bytes(&hex(key)?).ok()?;
        (!verifier.is_weak()).then_some(verifier)
    }

    fn authenticate(
        bytes: &[u8],
        verifier: &VerifyingKey,
        now: u64,
        remember: impl FnOnce(u64, &str) -> bool,
    ) -> Result<(Library, Vec<Rule>, String), &'static str> {
        if bytes.len() > MAX_ENVELOPE || !object(bytes) {
            return Err("invalid envelope");
        }
        let outer: Envelope = serde_json::from_slice(bytes).map_err(|_| "invalid envelope")?;
        let signature = Signature::from_bytes(&hex(&outer.signature).ok_or("invalid signature")?);
        let body = outer.payload.as_bytes();
        verifier
            .verify_strict(body, &signature)
            .map_err(|_| "invalid signature")?;
        if !object(body) {
            return Err("invalid payload");
        }
        let p: Payload<'_> = serde_json::from_slice(body).map_err(|_| "invalid payload")?;
        if p.format != "puakiller-library-v7" || p.sequence == 0 {
            return Err("invalid format or sequence");
        }
        if p.issued > now.saturating_add(CLOCK_SKEW)
            || p.expires <= now
            || !(1..=LIFETIME).contains(&p.expires.saturating_sub(p.issued))
        {
            return Err("expired or invalid validity period");
        }
        // Borrow the exact nested JSON. Re-encoding before validation could
        // accidentally erase duplicate fields or bypass the catalog byte cap.
        let raw = p.catalog.get().as_bytes();
        if !object(raw) {
            return Err("invalid catalog");
        }
        let lib = Library::parse(raw).map_err(|_| "invalid catalog")?;
        #[derive(Deserialize)]
        struct Shape<'a> {
            #[serde(borrow)]
            entries: Vec<&'a RawValue>,
            #[serde(default, borrow)]
            detections: Vec<&'a RawValue>,
        }
        let shape: Shape<'_> = serde_json::from_slice(raw).map_err(|_| "invalid catalog")?;
        if shape
            .entries
            .iter()
            .chain(&shape.detections)
            .any(|e| !object(e.get().as_bytes()))
        {
            return Err("invalid catalog entry");
        }
        if p.approved.len() > lib.entries.len() {
            return Err("invalid approvals");
        }
        let ids: HashSet<_> = p.approved.iter().map(String::as_str).collect();
        let approved: Vec<_> = lib
            .entries
            .iter()
            .filter(|rule| ids.contains(rule.id.as_str()) && !rule.hashes.is_empty())
            .cloned()
            .collect();
        // Catalog IDs are already unique and validated. Strict equality of
        // counts rejects duplicate IDs, unknown IDs and hashless approvals.
        if approved.len() != p.approved.len() {
            return Err("invalid approvals");
        }
        let digest = format!("{:x}", Sha256::digest(body));
        if !remember(p.sequence, &digest) {
            return Err("replay or checkpoint unavailable");
        }
        let message = format!(
            "GitHub | live library | Ed25519 verified | sequence={} | {} rules | {} alert rules | {} approved | sha256={}",
            p.sequence,
            lib.entries.len(),
            lib.detections.len(),
            approved.len(),
            &digest[..12]
        );
        Ok((lib, approved, message))
    }

    pub(super) fn select(
        bytes: Option<Vec<u8>>,
        key: &str,
        now: Option<u64>,
        remember: impl FnOnce(u64, &str) -> bool,
    ) -> (Library, Vec<Rule>, String) {
        let result = match (bytes, now, public_key(key)) {
            (None, _, _) => Err("download unavailable"),
            (_, None, _) => Err("system clock unavailable"),
            (_, _, None) => Err("invalid verification key"),
            (Some(raw), Some(time), Some(verifier)) => {
                authenticate(&raw, &verifier, time, remember)
            }
        };
        match result {
            Ok(snapshot) => snapshot,
            Err(reason) => {
                let lib = embedded();
                let msg = status(
                    &format!("GitHub | {reason} | embedded fallback | detection only"),
                    &lib,
                    BUILTIN,
                );
                (lib, Vec::new(), msg)
            }
        }
    }
}

#[cfg(feature = "online")]
pub fn online(
    bytes: Option<Vec<u8>>,
    remember: impl FnOnce(u64, &str) -> bool,
) -> (Library, Vec<crate::library::Rule>, String) {
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|t| t.as_secs());
    signed::select(bytes, signed::KEY, now, remember)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_separate_review_can_approve_a_hash() {
        let known = Library::parse(include_bytes!("../approved.json"))
            .unwrap()
            .entries;
        let pinned = known.iter().find(|r| r.id == "pdf-view").unwrap();
        assert_eq!(pinned.hash_filename.as_deref(), Some("PDFView.exe"));
        assert!(known.iter().all(|r| !r.hashes.is_empty()));
    }

    #[test]
    fn offline_catalog_has_reviewed_rules() {
        let (local, msg) = local();
        assert!(msg.starts_with("Offline"));
        assert!(
            crate::scan::Index::new(&local.entries)
                .registered("OneBrowser")
                .is_some()
        );
        assert!(!approvals().is_empty());
    }
}

#[cfg(all(test, feature = "online"))]
mod signed_tests {
    use super::*;
    use crate::{library::MAX_BYTES, scan::Index};
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::{Value, json};

    const NOW: u64 = 1_800_000_000;

    // Test fixtures only. Production verification always uses signed::KEY.
    fn test_key() -> SigningKey {
        SigningKey::from_bytes(&[0x35; 32])
    }
    fn encode(data: &[u8]) -> String {
        data.iter().map(|b| format!("{b:02x}")).collect()
    }
    fn public() -> String {
        format!("{}\n", encode(test_key().verifying_key().as_bytes()))
    }
    fn payload(catalog: &Value) -> Value {
        json!({
            "format":"puakiller-library-v7","sequence":42,
            "issued":NOW-300,"expires":NOW+600,
            "catalog":catalog,"approved":[]
        })
    }
    fn wrap(body: &str) -> Vec<u8> {
        let signature = test_key().sign(body.as_bytes());
        serde_json::to_vec(&json!({
            "payload":body,"signature":encode(&signature.to_bytes())
        }))
        .unwrap()
    }
    fn reject(bytes: Vec<u8>) {
        let (lib, approvals, msg) = signed::select(Some(bytes), &public(), Some(NOW), |_, _| {
            panic!("invalid data must never advance the checkpoint")
        });
        assert!(msg.contains("fallback") && msg.contains("detection only"));
        assert_eq!(lib.entries.len(), embedded().entries.len());
        assert!(approvals.is_empty());
    }

    fn sample() -> Value {
        json!({"schema":1,"entries":[{
            "id":"example","label":"Example","names":["Example Product"],
            "folders":["Example/App"],"markers":["Example.exe"],
            "source":"https://example.org/findings"
        }]})
    }
    fn feed(f: &Value) -> (Library, String) {
        let raw = wrap(&payload(f).to_string());
        let (lib, approvals, msg) = signed::select(Some(raw), &public(), Some(NOW), |_, _| true);
        assert!(approvals.is_empty());
        (lib, msg)
    }
    #[test]
    fn signed_catalog_can_add_a_signer_but_cannot_approve_it_for_deletion() {
        let entry = json!({
            "id":"example","label":"Example","source":"https://example.org/findings",
            "authenticode":{"filename":"Viewer.exe","publisher":"Example & Co."}
        });
        let mut f = json!({"schema":1,"entries":[entry]});
        let (live, msg) = feed(&f);
        assert!(msg.contains("Ed25519 verified"));
        assert_eq!(
            live.entries[0].authenticode.as_ref().unwrap().publisher,
            "Example & Co."
        );
        let mut p = payload(&f);
        p["approved"] = json!(["example"]);
        reject(wrap(&p.to_string()));
        for (field, value) in [
            ("hashes", json!(["a".repeat(64)])),
            ("markers", json!(["Other.exe"])),
            ("names", json!(["Example"])),
            ("authenticode", json!(null)),
            ("authenticode", json!(["Viewer.exe", "Example & Co."])),
            (
                "authenticode",
                json!({"filename":"*.exe","publisher":"Example"}),
            ),
            (
                "authenticode",
                json!({"filename":"Viewer.exe","publisher":"Example*"}),
            ),
            (
                "authenticode",
                json!({"filename":"dir/Viewer.exe","publisher":"Example"}),
            ),
            (
                "authenticode",
                json!({"filename":"Viewer.exe","publisher":"Example","delete":true}),
            ),
            (
                "authenticode",
                json!({"filename":"Kingsoft.exe","publisher":"Example"}),
            ),
            (
                "authenticode",
                json!({"filename":"PDFPrime.exe","publisher":"Example"}),
            ),
        ] {
            let mut bad = f.clone();
            bad["entries"][0][field] = value;
            reject(wrap(&payload(&bad).to_string()));
        }
        let mut dup = f["entries"][0].clone();
        dup["id"] = json!("different");
        dup["authenticode"]["filename"] = json!("VIEWER.EXE");
        f["entries"].as_array_mut().unwrap().push(dup);
        reject(wrap(&payload(&f).to_string()));
    }

    #[test]
    fn complete_replacement_can_add_and_retire_rules() {
        let (live, msg) = feed(&sample());
        assert!(msg.contains("Ed25519 verified"));
        let index = Index::build(&live.entries, vec![]);
        assert!(index.registered("Example Product").is_some());
        assert!(index.registered("OneBrowser").is_none());
        let (local, msg) = local();
        assert!(msg.starts_with("Offline"));
        assert!(
            Index::new(&local.entries)
                .registered("OneBrowser")
                .is_some()
        );
        let (again, msg) = feed(&serde_json::from_slice(BUILTIN).unwrap());
        assert!(msg.contains("Ed25519 verified"));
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
            Some(BUILTIN.to_vec()),
            Some(b"{".to_vec()),
            Some(br#"{"schema":1,"entries":[]}"#.to_vec()),
        ] {
            let (lib, approvals, msg) = online(data, |_, _| panic!("untrusted catalog"));
            assert!(msg.contains("fallback") && msg.contains("detection only"));
            assert_eq!(lib.entries.len(), embedded().entries.len());
            assert!(approvals.is_empty());
        }
    }

    #[test]
    fn trusted_key_and_exact_signed_bytes_are_required() {
        assert!(signed::public_key(signed::KEY).is_some());
        assert_ne!(signed::KEY.trim(), public().trim());
        let raw = wrap(&payload(&sample()).to_string());
        let (_, approvals, msg) = online(Some(raw.clone()), |_, _| panic!("test key trusted"));
        assert!(approvals.is_empty() && msg.contains("invalid signature"));
        let envelope: Value = serde_json::from_slice(&raw).unwrap();
        for (field, val) in [
            (
                "payload",
                json!(format!("{} ", envelope["payload"].as_str().unwrap())),
            ),
            (
                "signature",
                json!(envelope["signature"].as_str().unwrap().to_uppercase()),
            ),
            ("signature", json!("0".repeat(128))),
            ("signature", json!("bad")),
            ("extra", json!(false)),
        ] {
            let mut bad = envelope.clone();
            bad[field] = val;
            reject(serde_json::to_vec(&bad).unwrap());
        }
        let mut too_big = raw;
        too_big.resize(MAX_ENVELOPE + 1, b' ');
        reject(too_big);
        let body = payload(&sample()).to_string();
        reject(wrap(&body.replacen('{', "{\"sequence\":42,", 1)));
        reject(wrap(&body.replacen(
            "\"entries\"",
            &format!("{}\"entries\"", " ".repeat(MAX_BYTES)),
            1,
        )));
        reject(wrap(
            &body.replace("\"schema\":1", "\"schema\":1,\"schema\":1"),
        ));
    }

    #[test]
    fn reject_invalid_time_sequence_and_approvals_before_checkpoint() {
        for (field, value) in [
            ("format", json!("other")),
            ("format", json!("puakiller-library-v1")),
            ("format", json!("puakiller-library-v2")),
            ("format", json!("puakiller-library-v3")),
            ("format", json!("puakiller-library-v4")),
            ("sequence", json!(0)),
            ("sequence", json!(-1)),
            ("issued", json!(NOW + 301)),
            ("issued", json!(u64::MAX)),
            ("expires", json!(NOW)),
            ("expires", json!(NOW - 30)),
            ("expires", json!(NOW - 300 + 30 * 86400 + 1)),
            ("expires", json!(u64::MAX)),
            ("approved", json!(["absent"])),
            ("approved", json!(["example"])),
            ("approved", json!(["bad/id"])),
            ("unexpected", json!(1)),
        ] {
            let mut p = payload(&sample());
            p[field] = value;
            reject(wrap(&p.to_string()));
        }
        let mut p = payload(&sample());
        p["catalog"]["entries"][0]["hashes"] = json!(["1".repeat(64)]);
        p["approved"] = json!(["example", "example"]);
        reject(wrap(&p.to_string()));
        p["approved"] = json!(["example"]);
        p["issued"] = json!(NOW + 300);
        p["expires"] = json!(NOW + 300);
        reject(wrap(&p.to_string()));
        p["expires"] = json!(NOW + 300 + 30 * 86400);
        let body = serde_json::to_string_pretty(&p).unwrap();
        let raw = wrap(&body);
        let (_, approved, status) =
            signed::select(Some(raw.clone()), &public(), Some(NOW), |_, _| true);
        assert_eq!(approved.len(), 1);
        assert!(status.contains("Ed25519 verified"));
        let mut called = false;
        let (fallback, approved, status) =
            signed::select(Some(raw), &public(), Some(NOW), |seq, digest| {
                called = true;
                assert_eq!(seq, 42);
                assert_eq!(digest, format!("{:x}", Sha256::digest(body.as_bytes())));
                false
            });
        assert!(called && status.contains("replay"));
        assert!(approved.is_empty());
        assert_eq!(fallback.entries.len(), embedded().entries.len());
    }

    #[test]
    fn signed_inventory_is_never_an_approval() {
        let row: Value = serde_json::from_slice(include_bytes!(
            "../../library/entries/kingsoft-antivirus.json"
        ))
        .unwrap();
        let data = json!({"schema":1,"entries":[row]});
        let (live, status) = feed(&data);
        assert!(status.contains("verified"));
        assert!(
            crate::scan::Index::new(&live.entries)
                .registration("Kingsoft Antivirus")
                .unwrap()
                .candidate()
                .is_none()
        );
        let mut p = payload(&data);
        p["approved"] = json!(["kingsoft-antivirus"]);
        reject(wrap(&p.to_string()));
        p["catalog"]["entries"][0]["hashes"] = json!(["9".repeat(64)]);
        reject(wrap(&p.to_string()));
    }
    #[test]
    fn signed_display_match_is_pathless_and_not_approvable() {
        let mut v = sample();
        v["entries"].as_array_mut().unwrap().push(json!({
            "id":"demo","label":"Demo Cleaner","aliases":["Demo Pro"],
            "regex":"Demo Cleaner [0-9]+","exclude":["Demo Cleaner 5"],"source":"https://example.org/demo"
        }));
        let (live, status) = feed(&v);
        assert!(status.contains("verified"));
        let index = crate::scan::Index::new(&live.entries);
        assert!(index.registration("Demo Cleaner 5").is_none());
        for display in ["Demo Pro", "Demo Cleaner 4"] {
            let hit = index.registration(display).unwrap();
            assert!(hit.candidate().is_none());
            assert_eq!(hit.product_id, "demo");
        }
        let mut p = payload(&v);
        p["approved"] = json!(["demo"]);
        reject(wrap(&p.to_string()));
        p["catalog"]["entries"][1]["hashes"] = json!(["9".repeat(64)]);
        reject(wrap(&p.to_string()));
    }

    #[test]
    fn new_signed_alerts_stay_out_of_the_removal_index() {
        let mut v = sample();
        v["detections"] = json!([{"id":"viewer","label":"Viewer","detect":{"defenderAnyOf":["PUA:Win32/Example"],"minEvents":1},"source":"https://example.org/dupe"}]);
        let (live, status) = feed(&v);
        assert!(status.contains("verified"));
        assert_eq!(live.detections.len(), 1);
        assert_eq!(live.entries.len(), 1);
        let mut p = payload(&v);
        p["approved"] = json!(["viewer"]);
        reject(wrap(&p.to_string()));
    }

    #[test]
    fn signed_approval_allows_only_the_exact_new_product_and_file() {
        use std::fs;
        let dir = std::env::temp_dir().join(format!("pua-signed-fixture-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let mut bytes = vec![0u8; 68];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[60] = 64;
        bytes[64..].copy_from_slice(b"PE\0\0");
        let path = dir.join("Example.exe");
        let renamed = dir.join("Renamed.exe");
        fs::write(&path, &bytes).unwrap();
        fs::write(&renamed, &bytes).unwrap();
        let digest = format!("{:x}", Sha256::digest(&bytes));
        let mut p = payload(&sample());
        p["catalog"]["entries"][0]["hashes"] = json!([digest]);
        p["catalog"]["entries"][0]["hashFilename"] = json!("Example.exe");
        p["catalog"]["entries"][0]["removeIf"] = json!({"scope":"installer","bytes":68});
        for authorized in [false, true] {
            if authorized {
                p["approved"] = json!(["example"]);
            }
            let raw = wrap(&p.to_string());
            let (lib, reviewed, msg) = signed::select(Some(raw), &public(), Some(NOW), |_, _| true);
            assert!(msg.contains("Ed25519 verified"));
            assert_eq!(reviewed.len(), usize::from(authorized));
            let index = Index::build(&lib.entries, reviewed);
            let (hits, skipped) = crate::scan::installers(&index, &dir, 2).unwrap();
            assert_eq!(skipped, 0);
            assert_eq!(hits.len(), 1);
            assert_eq!(hits[0].path(), path);
            assert_eq!(
                hits[0].candidate(),
                authorized.then_some((path.as_path(), digest.as_str()))
            );
        }
        // Discovery tests never run the cleanup phase.
        fs::remove_file(renamed).unwrap();
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    #[ignore = "verify a supplied production signed snapshot without scanning"]
    fn production_snapshot_without_scanning() {
        let path = std::env::var_os("PUA_SIGNED_FEED").expect("path to signed-v7.json");
        let raw = std::fs::read(path).unwrap();
        let (_, _, msg) = online(Some(raw), |sequence, digest| {
            sequence > 0 && digest.len() == 64
        });
        println!("{msg}");
        assert!(msg.contains("Ed25519 verified"));
    }
}
