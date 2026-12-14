//! File system locations used by the core.

use std::{
    env,
    path::{Path, PathBuf},
};

use crate::error::{Error, Result};

/// Environment variable that overrides all core storage paths to a single directory.
/// Tests use this to stay isolated from the real profile.
pub const DATA_DIR_VARIABLE: &str = "NW_DATA_DIR";

/// Default named pipe used by Windows' built-in `ssh` when no custom agent address is set.
/// The system OpenSSH Authentication Agent service owns this pipe when enabled.
pub const OPENSSH_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";

/// Returns the current user's home directory from the environment (used to expand `~` in SSH
/// paths and to find browsers' folders), or `None` if unset.
///
/// Inside the macOS App Sandbox, `HOME` is the app's own container, so the user's real home is
/// taken from in front of it (see [`outside_container`]).
pub fn home_dir() -> Option<PathBuf> {
    let home = env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .filter(|home| !home.is_empty())
        .map(PathBuf::from)?;
    Some(if cfg!(target_os = "macos") {
        outside_container(home)
    } else {
        home
    })
}

/// The home directory a sandboxed macOS process's `HOME` lies in: the App Sandbox sets `HOME` to
/// the app's container, `~/Library/Containers/<bundle identifier>/Data`. Any other path is
/// returned as it is.
fn outside_container(home: PathBuf) -> PathBuf {
    let mut parts: Vec<_> = home.components().collect();
    let is_container = parts.len() >= 4
        && parts[parts.len() - 1].as_os_str() == "Data"
        && parts[parts.len() - 3].as_os_str() == "Containers"
        && parts[parts.len() - 4].as_os_str() == "Library";
    if !is_container {
        return home;
    }
    parts.truncate(parts.len() - 4);
    parts.iter().collect()
}

/// Storage directories used by the core.
#[derive(Clone, Debug)]
pub struct Paths {
    /// Persistent state: account metadata, cached vault, and settings.
    pub data_dir: PathBuf,
    /// Ephemeral session state: the agent socket and lock file.
    pub runtime_dir: PathBuf,
}

impl Paths {
    /// Uses a single directory for both data and runtime files.
    pub fn in_dir(dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        Self {
            runtime_dir: dir.clone(),
            data_dir: dir,
        }
    }

    /// Resolves the platform's standard directories, or [`DATA_DIR_VARIABLE`] if set.
    pub fn from_env() -> Result<Self> {
        Self::from_env_as(None)
    }

    /// Uses `dir` for everything, unless [`DATA_DIR_VARIABLE`] is set. For a copy that must keep
    /// its files in one place the system gives it, such as a sandboxed macOS app's app group
    /// container.
    pub fn from_env_in(dir: impl Into<PathBuf>) -> Self {
        match env::var_os(DATA_DIR_VARIABLE).filter(|dir| !dir.is_empty()) {
            Some(dir) => Self::in_dir(dir),
            None => Self::in_dir(dir),
        }
    }

    /// Resolves directories for a process that may run inside a Windows MSIX/Store package.
    ///
    /// When running packaged on Windows, pass the package family name in `package` (which the
    /// caller queries from Windows) so files are stored in the package's `LocalState` folder.
    /// Ignored on other platforms or when `None`.
    pub fn from_env_as(package: Option<&str>) -> Result<Self> {
        if let Some(dir) = env::var_os(DATA_DIR_VARIABLE).filter(|dir| !dir.is_empty()) {
            return Ok(Self::in_dir(dir));
        }
        Self::usual_as(package)
    }

    /// Resolves the platform's standard directories, ignoring [`DATA_DIR_VARIABLE`].
    ///
    /// Used when launched by an external host without custom environment variables (such as a
    /// browser starting `nw` for native messaging). `package` behaves like [`Paths::from_env_as`].
    pub fn usual_as(package: Option<&str>) -> Result<Self> {
        let home =
            || home_dir().ok_or_else(|| Error::Storage("could not find home directory".into()));
        let set = |name: &str| {
            env::var_os(name)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        const NAME: &str = "nativewarden";

        if cfg!(target_os = "macos") {
            return Ok(Self::in_dir(
                home()?.join("Library/Application Support").join(NAME),
            ));
        }
        if cfg!(windows) {
            let base = match set("LOCALAPPDATA") {
                Some(dir) => dir,
                None => home()?.join("AppData").join("Local"),
            };
            return Ok(Self::in_dir(windows_dir(base, NAME, package)));
        }
        let data_dir = match set("XDG_DATA_HOME") {
            Some(dir) => dir,
            None => home()?.join(".local/share"),
        }
        .join(NAME);
        let runtime_dir = match set("XDG_RUNTIME_DIR") {
            Some(dir) => dir.join(NAME),
            None => data_dir.clone(),
        };
        Ok(Self {
            data_dir,
            runtime_dir,
        })
    }

    pub(crate) fn account_file(&self) -> PathBuf {
        self.data_dir.join("account.json")
    }

    pub(crate) fn vault_file(&self) -> PathBuf {
        self.data_dir.join("vault.json")
    }

    pub(crate) fn device_file(&self) -> PathBuf {
        self.data_dir.join("device-id")
    }

    pub(crate) fn settings_file(&self) -> PathBuf {
        self.data_dir.join("settings.json")
    }

    /// Stores the user key wrapped under a device-bound key for biometric/device unlock.
    /// See `Core::enable_device_unlock`.
    pub(crate) fn device_unlock_file(&self) -> PathBuf {
        self.data_dir.join("device-unlock.json")
    }

    /// Directory for the encrypted website icon cache. See the `icons` module.
    pub(crate) fn icons_dir(&self) -> PathBuf {
        self.data_dir.join("icons")
    }

    /// Path to the local agent's Unix domain socket.
    pub fn socket_file(&self) -> PathBuf {
        self.runtime_dir.join("agent.sock")
    }

    /// Named pipe path for the local agent on Windows.
    ///
    /// Windows named pipes share a machine-wide namespace, so the name is derived from the
    /// data directory to isolate profiles and users.
    pub fn pipe_name(&self) -> String {
        format!(r"\\.\pipe\nativewarden-{}", self.pipe_tag())
    }

    /// Returns a short hex digest uniquely identifying this profile's pipes.
    fn pipe_tag(&self) -> String {
        use sha2::{Digest, Sha256};
        let directory = self.data_dir.to_string_lossy().to_lowercase();
        let digest = Sha256::digest(directory.as_bytes());
        digest
            .iter()
            .take(8)
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    /// Path to the SSH agent's Unix domain socket (used as `SSH_AUTH_SOCK`).
    pub fn ssh_socket_file(&self) -> PathBuf {
        self.runtime_dir.join("ssh-agent.sock")
    }

    /// Dedicated Windows named pipe for the SSH agent, avoiding conflicts with [`OPENSSH_PIPE`].
    pub fn ssh_pipe_name(&self) -> String {
        format!(r"\\.\pipe\nativewarden-ssh-{}", self.pipe_tag())
    }

    /// Returns the SSH agent address for this platform (Unix socket path or Windows pipe name).
    pub fn ssh_agent_address(&self) -> String {
        if cfg!(windows) {
            self.ssh_pipe_name()
        } else {
            self.ssh_socket_file().to_string_lossy().into_owned()
        }
    }

    /// Lock file held by the running agent to ensure only one instance serves a profile.
    pub fn agent_lock_file(&self) -> PathBuf {
        self.runtime_dir.join("agent.lock")
    }

    /// Log file for background agent diagnostics.
    pub fn agent_log_file(&self) -> PathBuf {
        self.data_dir.join("agent.log")
    }
}

/// Computes the Windows data directory under `LOCALAPPDATA`.
///
/// Unpackaged installs use `%LOCALAPPDATA%\nativewarden`. Packaged (MSIX/Store) installs must
/// use their package `LocalState` directory instead: Windows virtualizes writes from packaged
/// apps elsewhere under `%LOCALAPPDATA%` into a private overlay while still reading pre-existing
/// files from the real path, which would split one profile's files across two locations.
fn windows_dir(local_app_data: PathBuf, name: &str, package: Option<&str>) -> PathBuf {
    match package.filter(|family| !family.is_empty()) {
        Some(family) => local_app_data
            .join("Packages")
            .join(family)
            .join("LocalState"),
        None => local_app_data.join(name),
    }
}

/// Creates a directory accessible only to the current user (mode `0700` on Unix).
pub fn create_private_dir(dir: &Path) -> Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .map_err(|error| Error::Storage(format!("could not create {}: {error}", dir.display())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sandboxed_home_is_taken_back_to_the_users_own() {
        // The App Sandbox's `HOME` for an app.
        assert_eq!(
            outside_container(PathBuf::from(
                "/Users/someone/Library/Containers/app.nativewarden/Data"
            )),
            PathBuf::from("/Users/someone")
        );
        // An ordinary home, and paths that only look a little like a container, are kept.
        for kept in [
            "/Users/someone",
            "/Users/someone/Library/Containers/app.nativewarden",
            "/Users/someone/Library/Containers/app.nativewarden/Data/more",
            "/Users/someone/Documents/Containers/app.nativewarden/Data",
        ] {
            assert_eq!(outside_container(PathBuf::from(kept)), PathBuf::from(kept));
        }
    }

    #[test]
    fn a_package_on_windows_keeps_its_files_in_the_folder_windows_gives_it() {
        let local = PathBuf::from("C:/Users/someone/AppData/Local");
        // Unpackaged or installer-based build: app-named folder under LocalAppData.
        assert_eq!(
            windows_dir(local.clone(), "nativewarden", None),
            local.join("nativewarden")
        );
        // MSIX/Store package: Windows-assigned LocalState directory for the package family.
        assert_eq!(
            windows_dir(
                local.clone(),
                "nativewarden",
                Some("12345Someone.NativeWarden_abcdefghjkmnp")
            ),
            local
                .join("Packages")
                .join("12345Someone.NativeWarden_abcdefghjkmnp")
                .join("LocalState")
        );
        // An empty package family name is treated as unpackaged.
        assert_eq!(
            windows_dir(local.clone(), "nativewarden", Some("")),
            local.join("nativewarden")
        );
    }
}
