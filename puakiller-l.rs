//! puakiller-l.exe for Windows x64.
//! Use the library included in the executable. No network request.

#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

use pua_killer::{Edition, run};
use std::process::ExitCode;

fn main() -> ExitCode {
    run(Edition::Offline)
}
