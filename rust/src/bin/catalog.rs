//! Emit the exact reviewed data embedded by this build, without running a scan.
fn main() -> std::io::Result<()> {
    use std::io::Write;
    std::io::stdout()
        .lock()
        .write_all(include_bytes!(concat!(env!("OUT_DIR"), "/catalog.json")))
}
