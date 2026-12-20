//! Local on-disk storage for the core.
//!
//! Three private files (readable only by the current user):
//!
//! - `account.json`: logged-in account metadata, session tokens, and keys still wrapped with
//!   the master key. Nothing in it can decrypt the vault without the master password.
//! - `vault.json`: raw encrypted sync response cached from the server. Safe to delete (triggers
//!   a fresh sync).
//! - `device-id`: stable device UUID sent to servers. Persists across logout.

use std::{
    fs,
    io::{ErrorKind, Write},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use uuid::Uuid;

use crate::{
    api::ServerUrls,
    crypto::{KdfParams, LocalKey},
    error::{Error, Result},
    paths::{Paths, create_private_dir},
};

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Account {
    pub server: ServerUrls,
    pub email: String,
    pub kdf: KdfParams,
    /// The user key, wrapped with the master key.
    pub protected_user_key: String,
    /// The private key, wrapped with the user key.
    pub protected_private_key: Option<String>,
    pub refresh_token: Option<String>,
    pub access_token: String,
    /// Unix timestamp (seconds) after which the access token should be refreshed.
    pub access_token_expires_at: u64,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct VaultCache {
    /// Unix timestamp (seconds) when this snapshot was synced.
    pub synced_at: u64,
    /// Raw sync response JSON from the server.
    pub data: serde_json::Value,
}

/// Persisted data for biometric/device unlock; see `Core::enable_device_unlock`.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct DeviceUnlock {
    /// Opaque platform handle (Base64) used to regenerate the device-bound secret.
    pub handle: String,
    /// User key wrapped under the key derived from the device secret.
    pub wrapped_user_key: String,
}

/// User settings stored in `settings.json`.
///
/// The file is plaintext JSON authenticated with a MAC derived from the unlocked vault's user
/// key (see [`check_settings`]). Settings must be modified through the unlocked core; manual
/// edits invalidate the signature and are detected on the next unlock.
///
/// Fields missing from the JSON take their defaults, except as described for
/// `autotype_by_shortcut`. The derived (de)serializers are inherent functions here
/// (`remote = "Self"`) that the trait implementations below wrap.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, remote = "Self")]
pub struct Settings {
    /// Idle timeout in seconds before locking the vault. `0` disables idle auto-lock.
    pub lock_timeout_secs: u64,
    /// Lock the vault on system sleep, screen lock, or fast user switching. Applies to desktop
    /// apps; the headless CLI agent only uses `lock_timeout_secs`.
    pub lock_when_away: bool,
    /// Background sync interval in seconds. `0` disables automatic periodic syncing.
    pub sync_interval_secs: u64,
    /// Delay in seconds before clearing a copied secret from the clipboard if unchanged. `0`
    /// disables automatic clearing.
    pub clear_clipboard_secs: u64,
    /// Fetch and display website icons for logins via the server's icon service (which discloses
    /// login hostnames to that service).
    pub website_icons: bool,
    /// Run the built-in SSH agent so `ssh` and `git` can use SSH keys stored in the vault.
    pub ssh_agent: bool,
    /// Confirmation policy before the SSH agent signs with a vault key.
    pub ssh_agent_ask: SshAsk,
    /// Default options for the password generator.
    pub generator: crate::generator::PasswordOptions,
    /// Keep a menu bar / system tray icon visible while the app has no open windows.
    pub status_icon: bool,
    /// Enable Auto-Type: typing a login's fields into another desktop app's window; see
    /// [`crate::autotype`]. On by default on Windows, where typing into other apps needs no
    /// permission; off elsewhere.
    pub autotype: bool,
    /// Start Auto-Type with the global keyboard shortcut `autotype_shortcut` while `autotype` is
    /// on. Off by default, so no key combination is taken from other apps until asked for, and
    /// turned on whenever `autotype` is turned on (see [`crate::Core::set_settings`]). A file
    /// written before this setting existed has `autotype` but not this, and then it follows
    /// `autotype`, so a shortcut in use stays in use.
    pub autotype_by_shortcut: bool,
    /// Global auto-type shortcut string (e.g., `ctrl+alt+b`); see [`crate::Shortcut`].
    pub autotype_shortcut: String,
    /// Enable browser extension integration (install native messaging manifests and answer
    /// extension requests); see [`crate::browser`].
    pub browser: bool,
    /// When the browser extension is triggered on a page with a single matching login, auto-fill
    /// it immediately without showing the picker. Triggering it again shows the picker.
    pub browser_fills_at_once: bool,
    /// Registrable domains (e.g., `example.com`) excluded from "save new login" prompts in the
    /// browser. Existing logins on those sites still trigger password update prompts. Kept sorted.
    pub browser_never_saves: Vec<String>,
    /// Check for new versions in the background. Applies to builds that update themselves (the
    /// apps from GitHub Releases); store and package-manager builds ignore it.
    pub update_checks: bool,
}

impl Serialize for Settings {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        Settings::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for Settings {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let written = serde_json::Map::<String, serde_json::Value>::deserialize(deserializer)?;
        // Settings written before the shortcut had a setting of its own: the shortcut was on
        // exactly when Auto-Type was.
        let shortcut_follows =
            written.contains_key("autotype") && !written.contains_key("autotype_by_shortcut");
        let mut settings = Settings::deserialize(serde_json::Value::Object(written))
            .map_err(serde::de::Error::custom)?;
        if shortcut_follows {
            settings.autotype_by_shortcut = settings.autotype;
        }
        Ok(settings)
    }
}

impl Settings {
    /// Reads the subset of settings safe to consult before the vault is unlocked (`status_icon`,
    /// `ssh_agent`, `autotype`, `autotype_by_shortcut`, `autotype_shortcut`, `browser`, and
    /// `update_checks`) without verifying the file's signature. All other fields return
    /// defaults.
    ///
    /// Use `Core::settings` once unlocked to read the verified full settings or modify them.
    pub fn read(paths: &Paths) -> Result<Settings> {
        Ok(load_settings(paths))
    }

    /// Returns whether a `settings.json` file exists for the profile at `paths`.
    pub fn are_written(paths: &Paths) -> bool {
        paths.settings_file().exists()
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            lock_timeout_secs: 60 * 60,
            lock_when_away: true,
            sync_interval_secs: 60 * 60,
            clear_clipboard_secs: 90,
            website_icons: true,
            ssh_agent: false,
            ssh_agent_ask: SshAsk::Always,
            generator: crate::generator::PasswordOptions::default(),
            status_icon: true,
            autotype: cfg!(windows),
            autotype_by_shortcut: false,
            autotype_shortcut: crate::Shortcut::USUAL_TEXT.to_owned(),
            browser: false,
            browser_fills_at_once: true,
            browser_never_saves: Vec::new(),
            update_checks: true,
        }
    }
}

/// Confirmation policy when the SSH agent receives a signing request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshAsk {
    /// Prompt on every signing request.
    #[default]
    Always,
    /// Prompt once per key after each unlock; locking the vault clears prior approvals.
    UntilLocked,
    /// Never prompt while the vault is unlocked.
    Never,
}

impl SshAsk {
    /// Numeric representation used by the settings UI and FFI layer.
    pub fn as_number(self) -> u64 {
        match self {
            SshAsk::Always => 0,
            SshAsk::UntilLocked => 1,
            SshAsk::Never => 2,
        }
    }

    /// Converts a numeric setting value back to an [`SshAsk`] variant.
    pub fn from_number(number: u64) -> Option<SshAsk> {
        [SshAsk::Always, SshAsk::UntilLocked, SshAsk::Never]
            .into_iter()
            .find(|ask| ask.as_number() == number)
    }
}

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default()
}

/// Parses an ISO 8601 timestamp (as returned by the Bitwarden API or produced by
/// [`iso_timestamp`]) into Unix seconds, returning `None` for invalid or pre-epoch timestamps.
pub(crate) fn unix_seconds(text: &str) -> Option<u64> {
    let (date, time) = text.trim().split_once(['T', 't', ' '])?;
    let mut date = date.splitn(3, '-').map(|part| part.parse::<i64>().ok());
    let (year, month, day) = (date.next()??, date.next()??, date.next()??);

    // Split the time of day from the optional timezone suffix.
    let zone_at = time.find(['Z', 'z', '+', '-']).unwrap_or(time.len());
    let (time, zone) = time.split_at(zone_at);
    let offset = match zone {
        "" | "Z" | "z" => 0,
        _ => {
            let sign = if zone.starts_with('-') { -1 } else { 1 };
            let (hours, minutes) = zone[1..].split_once(':')?;
            let (hours, minutes) = (hours.parse::<i64>().ok()?, minutes.parse::<i64>().ok()?);
            // Reject out-of-range UTC offsets.
            if !(0..24).contains(&hours) || !(0..60).contains(&minutes) {
                return None;
            }
            sign * (hours * 3_600 + minutes * 60)
        }
    };
    let mut time = time.splitn(3, ':');
    let hour = time.next()?.parse::<i64>().ok()?;
    let minute = time.next()?.parse::<i64>().ok()?;
    let second = match time.next() {
        Some(second) => second.split('.').next()?.parse::<i64>().ok()?,
        None => 0,
    };
    // Bound components to valid calendar ranges and avoid arithmetic overflow below.
    let in_range = (1..=9_999).contains(&year)
        && (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && (0..24).contains(&hour)
        && (0..60).contains(&minute)
        && (0..=60).contains(&second);
    if !in_range {
        return None;
    }

    // Calendar date to days since Unix epoch (Howard Hinnant's `days_from_civil`, inverse of
    // `iso_timestamp`).
    let year = year - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let month_from_march = (month + 9) % 12;
    let day_of_year = (153 * month_from_march + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    u64::try_from(days * 86_400 + hour * 3_600 + minute * 60 + second - offset).ok()
}

/// Formats Unix seconds as a UTC ISO 8601 timestamp with millisecond precision for the Bitwarden API.
pub(crate) fn iso_timestamp(unix_seconds: u64) -> String {
    // Days since Unix epoch to calendar date (Howard Hinnant's `civil_from_days`). Shifting the
    // year start to March places the leap day at the end of the year.
    let days = (unix_seconds / 86_400) as i64 + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_from_march + 2) / 5 + 1;
    let month = if month_from_march < 10 {
        month_from_march + 3
    } else {
        month_from_march - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);

    let second_of_day = unix_seconds % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.000Z",
        second_of_day / 3_600,
        second_of_day % 3_600 / 60,
        second_of_day % 60
    )
}

pub(crate) fn load_account(paths: &Paths) -> Result<Option<Account>> {
    read_json(&paths.account_file())
}

pub(crate) fn save_account(paths: &Paths, account: &Account) -> Result<()> {
    write_json(paths, &paths.account_file(), account)
}

pub(crate) fn load_vault(paths: &Paths) -> Result<Option<VaultCache>> {
    read_json(&paths.vault_file())
}

pub(crate) fn save_vault(paths: &Paths, vault: &VaultCache) -> Result<()> {
    write_json(paths, &paths.vault_file(), vault)
}

/// Loads stored device-unlock metadata, ignoring corrupt or unreadable files (the user can
/// still unlock with the master password and re-enable device unlock).
pub(crate) fn load_device_unlock(paths: &Paths) -> Option<DeviceUnlock> {
    read_json(&paths.device_unlock_file()).ok().flatten()
}

pub(crate) fn save_device_unlock(paths: &Paths, device_unlock: &DeviceUnlock) -> Result<()> {
    write_json(paths, &paths.device_unlock_file(), device_unlock)
}

pub(crate) fn remove_device_unlock(paths: &Paths) -> Result<()> {
    let file = paths.device_unlock_file();
    match fs::remove_file(&file) {
        Err(error) if error.kind() != ErrorKind::NotFound => {
            Err(storage_error("remove", &file, error))
        }
        _ => Ok(()),
    }
}

/// Raw JSON key-value map representing `settings.json`.
pub(crate) type SettingsContents = serde_json::Map<String, serde_json::Value>;

/// JSON key holding the settings file MAC.
const SIGNATURE: &str = "signature";

/// Version prefix for the settings signature format.
const SIGNATURE_KIND: &str = "v1.";

/// Loads the limited set of pre-unlock settings before a verification key is available.
///
/// Only listener/UI startup flags (`status_icon`, `ssh_agent`, `autotype`,
/// `autotype_by_shortcut`, `autotype_shortcut`, and `browser`) and `update_checks` are read
/// unverified—none of them expose vault data while the vault is locked. Update checks run
/// whether or not the vault is open; editing the file can only turn them on or off.
/// Security-sensitive settings (auto-lock timeouts, SSH confirmation policy, password generator
/// defaults) remain at their defaults until verified on unlock. Unreadable files fall back to
/// defaults here and are flagged on unlock.
pub(crate) fn load_settings(paths: &Paths) -> Settings {
    let written: Settings = read_json(&paths.settings_file())
        .ok()
        .flatten()
        .unwrap_or_default();
    Settings {
        status_icon: written.status_icon,
        ssh_agent: written.ssh_agent,
        autotype: written.autotype,
        autotype_by_shortcut: written.autotype_by_shortcut,
        // Fall back to the default shortcut if the stored value is invalid.
        autotype_shortcut: crate::Shortcut::parse(&written.autotype_shortcut).map_or_else(
            |_| crate::Shortcut::USUAL_TEXT.to_owned(),
            |it| it.to_text(),
        ),
        browser: written.browser,
        update_checks: written.update_checks,
        ..Settings::default()
    }
}

/// Result of verifying `settings.json` against its MAC.
pub(crate) enum KeptSettings {
    /// No settings file exists yet; use defaults.
    Nothing,
    /// Signature is valid: parsed settings and raw key-value map (without `signature`) so
    /// unknown fields from newer versions are preserved on future writes.
    Genuine(Box<Settings>, SettingsContents),
    /// File exists but is unreadable, malformed, missing a valid signature, or modified.
    Altered,
}

/// Verifies `settings.json` using the local key derived from the unlocked vault.
///
/// The MAC covers canonicalized JSON (recursively sorted keys, no whitespace) rather than raw
/// formatting, so pretty-printing does not affect verification. Unknown fields from newer app
/// versions are included in the MAC and preserved.
pub(crate) fn check_settings(paths: &Paths, key: &LocalKey) -> KeptSettings {
    let bytes = match fs::read(paths.settings_file()) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == ErrorKind::NotFound => return KeptSettings::Nothing,
        Err(_) => return KeptSettings::Altered,
    };
    let Ok(serde_json::Value::Object(mut contents)) = serde_json::from_slice(&bytes) else {
        return KeptSettings::Altered;
    };
    let tag = contents
        .remove(SIGNATURE)
        .as_ref()
        .and_then(serde_json::Value::as_str)
        .and_then(|signature| signature.strip_prefix(SIGNATURE_KIND))
        .and_then(|code| data_encoding::BASE64.decode(code.as_bytes()).ok());
    let Some(tag) = tag else {
        return KeptSettings::Altered;
    };
    if !key.is_tag_of(&tag, &signed(&contents)) {
        return KeptSettings::Altered;
    }
    match serde_json::from_value(serde_json::Value::Object(contents.clone())) {
        Ok(settings) => KeptSettings::Genuine(Box::new(settings), contents),
        // Valid signature, but invalid settings schema.
        Err(_) => KeptSettings::Altered,
    }
}

/// Writes `settings` signed with `key` and returns the updated raw map (without `signature`).
///
/// Preserves unknown fields from `kept` (from the last verified load) without re-reading the
/// on-disk file, which might have been tampered with.
pub(crate) fn save_settings(
    paths: &Paths,
    settings: &Settings,
    kept: &SettingsContents,
    key: &LocalKey,
) -> Result<SettingsContents> {
    let encode = |error| Error::Storage(format!("could not encode settings: {error}"));
    let mut contents = kept.clone();
    contents.remove(SIGNATURE);
    if let serde_json::Value::Object(ours) = serde_json::to_value(settings).map_err(encode)? {
        contents.extend(ours);
    }
    let code = data_encoding::BASE64.encode(&key.tag(&signed(&contents)));
    let mut written = contents.clone();
    written.insert(
        SIGNATURE.to_owned(),
        format!("{SIGNATURE_KIND}{code}").into(),
    );
    let bytes = serde_json::to_vec_pretty(&written).map_err(encode)?;
    write_private(paths, &paths.settings_file(), &bytes)?;
    Ok(contents)
}

/// Deletes `settings.json`, resetting settings to defaults.
pub(crate) fn remove_settings(paths: &Paths) -> Result<()> {
    let file = paths.settings_file();
    match fs::remove_file(&file) {
        Err(error) if error.kind() != ErrorKind::NotFound => {
            Err(storage_error("remove", &file, error))
        }
        _ => Ok(()),
    }
}

/// Serializes `contents` canonically (keys sorted at every nesting level, no extra whitespace)
/// as input to the settings MAC.
fn signed(contents: &SettingsContents) -> Vec<u8> {
    fn write(value: &serde_json::Value, out: &mut Vec<u8>) {
        match value {
            serde_json::Value::Object(named) => {
                let mut names: Vec<&String> = named.keys().collect();
                names.sort();
                out.push(b'{');
                for (index, name) in names.into_iter().enumerate() {
                    if index > 0 {
                        out.push(b',');
                    }
                    write(&serde_json::Value::String(name.clone()), out);
                    out.push(b':');
                    write(&named[name], out);
                }
                out.push(b'}');
            }
            serde_json::Value::Array(items) => {
                out.push(b'[');
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        out.push(b',');
                    }
                    write(item, out);
                }
                out.push(b']');
            }
            // Primitives (string, number, bool, null) serialize deterministically.
            plain => out.extend(serde_json::to_vec(plain).unwrap_or_default()),
        }
    }
    let mut out = Vec::new();
    write(&serde_json::Value::Object(contents.clone()), &mut out);
    out
}

/// Deletes all local files belonging to the logged-in account.
pub(crate) fn remove_account(paths: &Paths) -> Result<()> {
    // Remove device-unlock key material first so it is never left behind after logout.
    for file in [
        paths.device_unlock_file(),
        paths.account_file(),
        paths.vault_file(),
    ] {
        match fs::remove_file(&file) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(storage_error("remove", &file, error)),
        }
    }
    let icons = paths.icons_dir();
    crate::icons::remove_cache(&icons).map_err(|error| storage_error("remove", &icons, error))
}

/// Returns this installation's device UUID, generating and saving one on first use.
pub(crate) fn device_id(paths: &Paths) -> Result<String> {
    let file = paths.device_file();
    match fs::read_to_string(&file) {
        Ok(existing) if Uuid::parse_str(existing.trim()).is_ok() => {
            return Ok(existing.trim().to_owned());
        }
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(storage_error("read", &file, error)),
    }
    let id = Uuid::new_v4().to_string();
    write_private(paths, &file, id.as_bytes())?;
    Ok(id)
}

fn read_json<T: DeserializeOwned>(file: &Path) -> Result<Option<T>> {
    let bytes = match fs::read(file) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(storage_error("read", file, error)),
    };
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|error| Error::Storage(format!("{} is corrupted: {error}", file.display())))
}

fn write_json<T: Serialize>(paths: &Paths, file: &Path, value: &T) -> Result<()> {
    let bytes = serde_json::to_vec(value)
        .map_err(|error| Error::Storage(format!("could not encode {}: {error}", file.display())))?;
    write_private(paths, file, &bytes)
}

/// Atomically writes `bytes` to `file` with user-only permissions (mode `0600` on Unix).
///
/// Writes and fsyncs a temporary file in the same directory before renaming it into place so
/// readers never observe a partial write.
fn write_private(paths: &Paths, file: &Path, bytes: &[u8]) -> Result<()> {
    create_private_dir(&paths.data_dir)?;
    let temporary = file.with_extension(format!("tmp-{}", std::process::id()));

    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| {
        let mut handle = options.open(&temporary)?;
        handle.write_all(bytes)?;
        handle.sync_all()?;
        fs::rename(&temporary, file)
    })();
    result.map_err(|error| {
        let _ = fs::remove_file(&temporary);
        storage_error("write", file, error)
    })
}

fn storage_error(action: &str, file: &Path, error: std::io::Error) -> Error {
    Error::Storage(format!("could not {action} {}: {error}", file.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_auto_type_shortcut_stays_as_it_was_in_settings_from_before_it_had_a_setting() {
        let read = |json: &str| serde_json::from_str::<Settings>(json).unwrap();
        // Written before the shortcut had its own setting: it was on exactly when Auto-Type was.
        let was_on = read(r#"{ "autotype": true, "lock_timeout_secs": 300 }"#);
        assert!(was_on.autotype && was_on.autotype_by_shortcut);
        assert_eq!(was_on.lock_timeout_secs, 300);
        let was_off = read(r#"{ "autotype": false }"#);
        assert!(!was_off.autotype && !was_off.autotype_by_shortcut);
        // Written since, each is as written.
        let apart = read(r#"{ "autotype": true, "autotype_by_shortcut": false }"#);
        assert!(apart.autotype && !apart.autotype_by_shortcut);
        // Saying neither leaves both at their defaults.
        let neither = read(r#"{ "lock_timeout_secs": 300 }"#);
        assert_eq!(neither.autotype, Settings::default().autotype);
        assert!(!neither.autotype_by_shortcut);
        // What is written reads back the same, and every field is written.
        let written = serde_json::to_value(&apart).unwrap();
        assert_eq!(written["autotype_by_shortcut"], false);
        assert_eq!(serde_json::from_value::<Settings>(written).unwrap(), apart);
        assert!(serde_json::from_str::<Settings>(r#"{ "autotype": 1 }"#).is_err());
        assert!(serde_json::from_str::<Settings>("[]").is_err());
    }

    #[test]
    fn auto_type_is_on_by_default_only_where_it_needs_no_permission_and_its_shortcut_is_not() {
        let settings = Settings::default();
        assert_eq!(settings.autotype, cfg!(windows));
        assert!(!settings.autotype_by_shortcut);
    }

    #[test]
    fn a_timestamp_is_read_back_as_the_moment_it_names() {
        for moment in [
            0,
            1,
            951_782_400,
            1_700_000_000,
            1_709_164_800,
            1_735_689_599,
            4_102_444_800,
        ] {
            assert_eq!(unix_seconds(&iso_timestamp(moment)), Some(moment));
        }
        // Common server timestamp formats: with/without fractional seconds and timezone offsets.
        assert_eq!(unix_seconds("2023-11-14T22:13:20Z"), Some(1_700_000_000));
        assert_eq!(
            unix_seconds("2023-11-14T22:13:20.1234567Z"),
            Some(1_700_000_000)
        );
        assert_eq!(
            unix_seconds("2023-11-14T22:13:20.123456"),
            Some(1_700_000_000)
        );
        assert_eq!(
            unix_seconds("2023-11-15T00:13:20+02:00"),
            Some(1_700_000_000)
        );
        assert_eq!(
            unix_seconds("2023-11-14T17:43:20.5-04:30"),
            Some(1_700_000_000)
        );
        assert_eq!(unix_seconds(" 2023-11-14 22:13:20Z "), Some(1_700_000_000));
        for nothing in [
            "",
            "yesterday",
            "2023-11-14",
            "2023-13-14T00:00:00Z",
            "2023-11-14T25:00:00Z",
            "1969-12-31T23:59:59Z",
            "2023-11-14T22:13:20+0200",
            // Out-of-range years and offsets that would overflow date arithmetic.
            "99999999999999999-01-01T00:00:00Z",
            "10000-01-01T00:00:00Z",
            "0000-01-01T00:00:00Z",
            "2023-11-14T22:13:20+99999999999999999:00",
            "2023-11-14T22:13:20+24:00",
            "2023-11-14T22:13:20-01:60",
        ] {
            assert_eq!(unix_seconds(nothing), None, "{nothing:?}");
        }
    }

    #[test]
    fn timestamps_are_iso_8601_in_utc() {
        assert_eq!(iso_timestamp(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(iso_timestamp(1_700_000_000), "2023-11-14T22:13:20.000Z");
        // A leap day, the day after it, and the last second of a year.
        assert_eq!(iso_timestamp(1_709_164_800), "2024-02-29T00:00:00.000Z");
        assert_eq!(iso_timestamp(1_709_251_200), "2024-03-01T00:00:00.000Z");
        assert_eq!(iso_timestamp(1_735_689_599), "2024-12-31T23:59:59.000Z");
        // 2000 was a leap year although it is divisible by 100.
        assert_eq!(iso_timestamp(951_782_400), "2000-02-29T00:00:00.000Z");
    }
}
