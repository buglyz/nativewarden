//! Local agent hosting the unlocked vault for CLI, AutoFill, browser, and SSH clients.
//!
//! The agent keeps the vault unlocked in memory and serves local IPC requests over a Unix
//! domain socket (or named pipe on Windows). It runs inside the GUI app when open, or in a
//! standalone background process started by the CLI.
//!
//! - [`protocol`]: shared wire protocol.
//! - [`serve`] / [`serve_standalone`]: agent servers for GUI hosts and standalone processes
//!   (both require a Tokio runtime).
//! - [`Client`]: synchronous IPC client (no async runtime needed).
//! - [`stop_serving`]: stops an existing agent serving a profile.
//! - [`listen_for_fills`], [`serve_fills`], and [`FillClient`]: restricted AutoFill socket
//!   and client.
//!
//! When enabled in settings, the agent also listens as an SSH agent (speaking the OpenSSH
//! agent protocol parsed by `nw_core::ssh_agent`) and registers native messaging manifests
//! for installed browsers so the browser extension can launch `nw` (see [`tell_browsers`]).

#![warn(missing_docs)]

mod browsers;
mod client;
mod fill_client;
mod process;
pub mod protocol;
#[cfg(target_os = "macos")]
mod sandbox;
mod server;
mod ssh;
mod stop;

#[cfg(unix)]
#[path = "unix.rs"]
mod platform;
#[cfg(windows)]
#[path = "windows.rs"]
mod platform;

pub use browsers::{
    browser_program, browsers_told, is_what_browsers_reach, tell_browsers, untell_browsers,
};
pub use client::Client;
pub use fill_client::{FillClient, FillState, Unanswered};
pub use process::keep_memory_out_of_core_files;
pub use server::{
    FillListener, FillPeer, FillPeerCheck, ServeError, listen_for_fills, serve, serve_fills,
    serve_standalone,
};
pub use stop::{StopError, Stopped, runs_this_program, stop_serving};

/// Whether this process runs in the macOS App Sandbox, as a Mac App Store build does, the app and
/// the `nw` inside it alike; always false elsewhere. A core opened for such a process is told so
/// with [`nw_core::Core::set_sandboxed`], so a file the sandbox keeps from it is explained.
pub fn is_sandboxed() -> bool {
    #[cfg(target_os = "macos")]
    {
        sandbox::is_sandboxed()
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

/// Resolves the default [`nw_core::Paths`], accounting for MSIX package identity on Windows
/// (such as Microsoft Store builds) and for the App Sandbox on macOS (Mac App Store builds,
/// which keep everything in their app group container), so a store app and its bundled CLI
/// share the same data directory.
///
/// This lives here rather than in `nw-core` because querying package identity and entitlements
/// requires OS APIs that the core avoids.
pub fn default_paths() -> nw_core::Result<nw_core::Paths> {
    #[cfg(target_os = "macos")]
    if let Some(dir) = sandbox::sandbox_dir() {
        return Ok(nw_core::Paths::from_env_in(dir));
    }
    nw_core::Paths::from_env_as(platform::package_family().as_deref())
}
