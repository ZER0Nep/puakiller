//! puakiller-o.exe for Windows x64.
//! Fetch the latest GitHub library, with the included rules as a fallback.

#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

use pua_killer::{Edition, run};
use std::process::ExitCode;

fn main() -> ExitCode {
    run(Edition::Online)
}
