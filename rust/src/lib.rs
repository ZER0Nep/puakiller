#[cfg(any(windows, test))]
mod alerts;
#[cfg(windows)]
mod authenticode;
#[cfg(any(windows, test))]
mod catalog;
#[cfg(all(windows, feature = "online"))]
mod checkpoint;
#[cfg(windows)]
mod cleanup;
#[cfg(windows)]
mod desktop;
#[cfg(windows)]
mod hardening;
#[cfg(windows)]
mod hive;
#[cfg(any(windows, test))]
mod library;
#[cfg(windows)]
mod post;
#[cfg(any(windows, test))]
mod scan;
#[cfg(windows)]
mod session;
#[cfg(all(windows, feature = "online"))]
mod update;
#[cfg(any(windows, test))]
mod work;
#[cfg(windows)]
mod wps;
#[cfg(windows)]
mod wps_access;
#[cfg(windows)]
mod wps_msi;
#[cfg(windows)]
mod wps_owner;
#[cfg(windows)]
mod wps_profile;
#[cfg(windows)]
mod wps_version;

/// Only the online binary opts in to fetching rules from GitHub.
pub enum Edition {
    Offline,
    #[cfg(feature = "online")]
    Online,
}

#[cfg(windows)]
pub fn run(edition: Edition) -> std::process::ExitCode {
    // One foreground invocation, no terminal or interactive UI.
    session::connect_output();
    match desktop::run(edition) {
        Ok(code) => std::process::ExitCode::from(code),
        Err(e) => {
            session::emit(&format!("ERROR | PUA Killer | {e} | exit=2"));
            std::process::ExitCode::from(2)
        }
    }
}

#[cfg(not(windows))]
pub fn run(_: Edition) -> std::process::ExitCode {
    eprintln!("Build for x86_64-pc-windows-gnu. See rust/README.md.");
    std::process::ExitCode::FAILURE
}
