#[path = "src/library.rs"]
mod library;
use library::{Detection, Library, Rule};
use std::{env, fs, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-env-changed=PUA_RELEASE");
    let version = env::var("PUA_RELEASE").unwrap_or_else(|_| env!("CARGO_PKG_VERSION").to_string());
    let components: Vec<_> = version.split('.').collect();
    assert!(
        components.len() == 3
            && components
                .iter()
                .all(|n| n.parse::<u16>().is_ok_and(|v| v.to_string() == *n)),
        "invalid Windows version"
    );
    println!("cargo:rustc-env=PUA_RELEASE={version}");
    let dir = "../library/entries";
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    for name in [
        dir,
        "src/library.rs",
        "approved.json",
        "build/app.rc",
        "build/app.manifest",
    ] {
        println!("cargo:rerun-if-changed={name}");
    }
    let mut entries = Vec::new();
    let mut detections = Vec::new();
    for item in fs::read_dir(dir).expect("missing library/entries") {
        let item = item.unwrap();
        let path = item.path();
        assert!(
            item.file_type().unwrap().is_file()
                && path.extension().is_some_and(|s| s == "json")
                && item.metadata().unwrap().len() <= 32768,
            "invalid library entry {path:?}"
        );
        let raw = fs::read(&path).unwrap();
        let data: serde_json::Value = serde_json::from_slice(&raw).expect("invalid JSON");
        assert!(data.is_object(), "entry must be an object");
        if data.get("detect").is_some() {
            let rule: Detection =
                serde_json::from_slice(&raw).unwrap_or_else(|e| panic!("{path:?}: {e}"));
            assert_eq!(
                path.file_stem().unwrap().to_str(),
                Some(rule.id.as_str()),
                "mismatched id in {path:?}"
            );
            rule.validate().unwrap_or_else(|e| panic!("{path:?}: {e}"));
            detections.push(rule);
            continue;
        }
        let mut rule: Rule =
            serde_json::from_slice(&raw).unwrap_or_else(|e| panic!("{path:?}: {e}"));
        if rule.id == library::INVENTORY_ID {
            assert_eq!(
                data.as_object().unwrap().len(),
                4,
                "unexpected fields in inventory entry"
            );
        }
        assert_eq!(
            path.file_stem().unwrap().to_str(),
            Some(rule.id.as_str()),
            "mismatched id in {path:?}"
        );
        // Source entries show every protection path. The v3 wire format
        // reserves WPS for inventory, so bind its fixed target at build time.
        if rule.id == "wps-office" {
            assert_eq!(rule.harden, [library::WPS_TARGET], "unexpected WPS ACL");
            rule.harden.clear();
        }
        rule.validate().unwrap_or_else(|e| panic!("{path:?}: {e}"));
        entries.push(rule);
    }
    entries.sort_by(|a, b| a.id.cmp(&b.id));
    detections.sort_by(|a, b| a.id.cmp(&b.id));
    let mut data = serde_json::to_vec(&Library {
        schema: 1,
        entries,
        detections,
    })
    .unwrap();
    data.push(b'\n');
    Library::parse(&data).expect("invalid library");
    Library::parse(include_bytes!("approved.json")).expect("invalid approval list");
    fs::write(out.join("catalog.json"), data).unwrap();
    if env::var("TARGET").unwrap() != "x86_64-pc-windows-gnu" {
        return;
    }
    let manifest = out.join("app.manifest");
    let rc = out.join("app.rc");
    fs::write(
        &manifest,
        include_str!("build/app.manifest").replace("2.1.0", &version),
    )
    .unwrap();
    fs::write(
        &rc,
        include_str!("build/app.rc")
            .replace("2.1.0", &version)
            .replace("2,1,0", &version.replace('.', ","))
            .replace("build/app.manifest", manifest.to_str().unwrap()),
    )
    .unwrap();
    for bin in ["puakiller-l", "puakiller-o"] {
        let obj = out.join(format!("{bin}.o"));
        let mut cmd = Command::new("x86_64-w64-mingw32-windres");
        if bin == "puakiller-o" {
            if env::var_os("CARGO_FEATURE_ONLINE").is_none() {
                continue;
            }
            cmd.arg("-DONLINE");
        }
        assert!(
            cmd.arg("-i")
                .arg(&rc)
                .args(["-O", "coff", "-o"])
                .arg(&obj)
                .status()
                .unwrap()
                .success()
        );
        println!("cargo:rustc-link-arg-bin={bin}={}", obj.display());
    }
    println!("cargo:rustc-link-arg=-Wl,--no-insert-timestamp");
}
