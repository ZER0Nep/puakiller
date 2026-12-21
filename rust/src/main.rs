#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

#[cfg(any(windows, test))]
mod catalog;
#[cfg(windows)]
mod cleanup;
#[cfg(windows)]
mod desktop;
#[cfg(any(windows, test))]
mod library;
#[cfg(any(windows, test))]
mod scan;
#[cfg(windows)]
mod session;
#[cfg(all(windows, feature = "online"))]
mod update;
#[cfg(any(windows, test))]
mod work;

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    // One foreground invocation, no terminal, options, or interactive UI.
    session::connect_output();
    match desktop::run() {
        Ok(code) => std::process::ExitCode::from(code),
        Err(e) => {
            session::emit(&format!("ERROR | PUA Killer | {e} | exit=2"));
            std::process::ExitCode::from(2)
        }
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("Build for x86_64-pc-windows-gnu. See README.md.");
}
