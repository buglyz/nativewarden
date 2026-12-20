//! Core session state machine: logged out, locked, and unlocked.
//!
//! [`Core`] is the main API used by clients. It owns the account, cached vault, and in-memory
//! decryption keys while unlocked. Clients never handle encryption keys or ciphertext directly.

mod attachments;
mod autofill;
mod changes;
mod items;
mod lock;
mod login;
mod passkeys;
mod sends;
mod ssh;
mod sync;
mod typed;
mod unlock;

pub(crate) use typed::SaveOffered;

pub use attachments::MAX_ATTACHMENT_BYTES;
pub use items::{SavedAttachment, save_name};
pub use login::LoginRequest;
pub use ssh::{SshAgentStatus, SshIdentity, SshPeer, SshRequest};

use std::sync::{
    Mutex, MutexGuard,
    atomic::{AtomicBool, Ordering},
};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use self::lock::LastUse;

/// A login whose TOTP code should be offered to the user, along with the on-screen bounding
/// box of the filled fields when known (see [`Core::offer_code`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CodeOffered {
    pub(crate) item: String,
    pub(crate) near: Option<ScreenBox>,
}

/// Domain separation label for deriving the local key that signs `settings.json`.
/// Changing this invalidates all existing signed settings files.
const SETTINGS_KEY: &str = "settings";
use crate::{
    api::{Api, Device, ServerUrls},
    autofill::{Equivalents, FillWanted},
    browser::ScreenBox,
    crypto::{KdfParams, KeyRing, LocalKey, MasterKey},
    error::{Error, Result},
    model::{Cipher, Directory, FillFacts, ItemSummary, SyncData},
    paths::Paths,
    store::{self, Account, DeviceUnlock, Settings, VaultCache},
};

/// Current session state of the core.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultState {
    /// No account is logged in on this machine.
    LoggedOut,
    /// An account is logged in, but decryption keys are not in memory.
    Locked,
    /// Decryption keys are loaded in memory and vault items can be read.
    Unlocked,
}

/// Snapshot of core session status for clients.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// Current session state.
    pub state: VaultState,
    /// Server base URL for the logged-in account.
    pub server: Option<String>,
    /// Account email address.
    pub email: Option<String>,
    /// Timestamp of the last vault sync, in seconds since the Unix epoch.
    pub last_sync: Option<u64>,
    /// Number of readable non-trashed items (only populated while unlocked).
    pub items: Option<usize>,
    /// Number of server items that failed to parse or decrypt.
    pub unreadable_items: usize,
    /// Seconds remaining until auto-lock, or `None` if locked or auto-lock is disabled.
    pub locks_in_secs: Option<u64>,
    /// Whether device unlock (e.g. Touch ID or Windows Hello) is configured for this account.
    #[serde(default)]
    pub device_unlock: bool,
    /// Whether settings were reset to defaults due to an invalid file signature and the user
    /// has not yet been notified (see [`Core::settings_were_reset`]).
    #[serde(default)]
    pub settings_reset: bool,
}

/// Shared session core (one instance per process).
pub struct Core {
    paths: Paths,
    settings: Mutex<Settings>,
    /// Whether this build of the app may type into other apps (see
    /// [`Core::set_types_into_apps`]).
    types_into_apps: AtomicBool,
    /// Whether this copy runs in the macOS App Sandbox (see [`Core::set_sandboxed`]).
    sandboxed: AtomicBool,
    /// Verified raw settings contents (excluding the signature) from the last load or save,
    /// preserved when re-writing `settings.json` (see [`store::save_settings`]).
    settings_kept: Mutex<store::SettingsContents>,
    device_id: String,
    state: Mutex<State>,
    /// Serializes server requests so concurrent callers do not race on token refreshes or cache
    /// writes.
    network: tokio::sync::Mutex<()>,
    /// Broadcasts a monotonic counter on state changes (see [`Core::subscribe`]).
    changes: tokio::sync::watch::Sender<u64>,
}

struct State {
    account: Option<Account>,
    vault: Option<Vault>,
    unlocked: Option<Unlocked>,
    last_used: LastUse,
    /// Persisted device-unlock material for the current account, if configured.
    device_unlock: Option<DeviceUnlock>,
    /// SSH agent key cache and pending signing requests.
    ssh: ssh::SshState,
    /// Whether the hosting client can prompt the device for biometric unlock
    /// (see [`Core::set_asks_device`]).
    asks_device: bool,
    /// Counter of external device-unlock requests (see [`Core::ask_device_unlock`]).
    device_unlock_asked: u64,
    /// Whether the hosting client can display floating offers (TOTP codes or browser save
    /// prompts; see [`Core::set_shows_offers`]).
    shows_offers: bool,
    /// Pending browser form submissions waiting for page navigation results, and the latest
    /// ready save offer (see [`Core::browser_typed`]).
    typed: Vec<typed::WaitingTyped>,
    save_offered: Option<typed::SaveOffered>,
    /// Pending TOTP code offer and last item whose code was auto-filled (see
    /// [`Core::offer_code`]).
    code_offered: Option<CodeOffered>,
    code_given: Option<String>,
    /// Whether settings were reset and the user has not been notified yet
    /// (see [`Core::settings_were_reset`]).
    settings_reset: bool,
}

impl State {
    /// Records vault activity, resetting the auto-lock idle timer.
    fn used(&mut self) {
        self.last_used = LastUse::now();
    }
}

/// Parsed, still-encrypted vault snapshot from the last sync.
struct Vault {
    synced_at: u64,
    data: SyncData,
    ciphers: Vec<Cipher>,
    /// Number of cipher entries from the server that failed to parse or had duplicate IDs.
    unparsed: usize,
}

impl Vault {
    fn parse(cache: &VaultCache) -> Result<Self> {
        let mut data: SyncData = serde_json::from_value(cache.data.clone()).map_err(|error| {
            Error::Server(format!("could not parse vault from server: {error}"))
        })?;
        let raw = std::mem::take(&mut data.ciphers);
        let total = raw.len();
        let mut ciphers: Vec<Cipher> = raw
            .into_iter()
            .filter_map(|cipher| serde_json::from_value(cipher).ok())
            .collect();
        // Drop all entries sharing a duplicate item ID (case-insensitively). Edit operations
        // verify freshly fetched items against the synced copy found by ID, so duplicate IDs
        // would let a malicious server shadow a legitimate item with an undecryptable decoy.
        let twice = claimed_twice(ciphers.iter().map(|cipher| cipher.id.as_str()));
        ciphers.retain(|cipher| !twice.contains(&cipher.id.to_ascii_lowercase()));
        // Apply the same duplicate-ID check to Sends.
        fn id_of(send: &serde_json::Value) -> Option<&str> {
            send.get("id").and_then(|id| id.as_str())
        }
        let twice = claimed_twice(data.sends.iter().filter_map(id_of));
        data.sends
            .retain(|send| id_of(send).is_some_and(|id| !twice.contains(&id.to_ascii_lowercase())));
        Ok(Self {
            synced_at: cache.synced_at,
            unparsed: total - ciphers.len(),
            data,
            ciphers,
        })
    }
}

/// Returns the set of lowercased IDs that appear more than once in `ids`.
fn claimed_twice<'a>(ids: impl Iterator<Item = &'a str>) -> std::collections::HashSet<String> {
    let mut seen = std::collections::HashSet::new();
    let mut twice = std::collections::HashSet::new();
    for id in ids {
        let id = id.to_ascii_lowercase();
        if !seen.insert(id.clone()) {
            twice.insert(id);
        }
    }
    twice
}

/// In-memory decrypted state retained only while the vault is unlocked.
struct Unlocked {
    keys: KeyRing,
    directory: Directory,
    /// Summaries of all decryptable items, sorted by name.
    summaries: Vec<ItemSummary>,
    /// Index into `Vault::ciphers` corresponding to each entry in `summaries`.
    sources: Vec<usize>,
    /// Autofill metadata for each login in `summaries`.
    fills: Vec<Option<FillFacts>>,
    /// Equivalent domain groups used during autofill matching.
    equivalents: Equivalents,
    undecryptable: usize,
}

impl Unlocked {
    /// Loads vault keys into `keys` and decrypts summaries for all readable items.
    ///
    /// Undecryptable keys or items are counted rather than treated as fatal so one damaged
    /// item or organization key does not block access to the rest of the vault.
    fn build(keys: KeyRing, vault: Option<&Vault>, protected_private_key: Option<&str>) -> Self {
        let mut unlocked = Unlocked {
            keys,
            directory: Directory::default(),
            summaries: Vec::new(),
            sources: Vec::new(),
            fills: Vec::new(),
            equivalents: Equivalents::default(),
            undecryptable: 0,
        };
        let Some(vault) = vault else {
            return unlocked;
        };
        unlocked.equivalents = Equivalents::from_sync(vault.data.domains.as_ref());

        if let Some(private_key) = protected_private_key {
            let _ = unlocked.keys.add_private_key(private_key);
        }
        for organization in &vault.data.profile.organizations {
            let (Ok(id), Some(key)) = (Uuid::parse_str(&organization.id), &organization.key) else {
                continue;
            };
            if !unlocked.keys.has_organization_key(id) {
                let _ = unlocked.keys.add_organization_key(id, key);
            }
        }
        unlocked.directory = Directory::build(&vault.data, &unlocked.keys);

        let mut entries: Vec<(ItemSummary, usize, Option<FillFacts>)> =
            Vec::with_capacity(vault.ciphers.len());
        for (index, cipher) in vault.ciphers.iter().enumerate() {
            match cipher.outline(&unlocked.keys, &unlocked.directory) {
                Ok((summary, facts)) => entries.push((summary, index, facts)),
                Err(_) => unlocked.undecryptable += 1,
            }
        }
        entries.sort_by_cached_key(|(summary, _, _)| {
            (summary.name.to_lowercase(), summary.id.clone())
        });
        for (summary, source, facts) in entries {
            unlocked.summaries.push(summary);
            unlocked.sources.push(source);
            unlocked.fills.push(facts);
        }
        unlocked
    }
}

impl Core {
    /// Opens the core on the state stored under `paths`. Nothing is unlocked by this.
    pub fn open(paths: Paths) -> Result<Self> {
        let settings = store::load_settings(&paths);
        let device_id = store::device_id(&paths)?;
        let account = store::load_account(&paths)?;
        // The vault file is a cache. If it cannot be read, the next sync replaces it.
        let vault = match &account {
            Some(_) => store::load_vault(&paths)
                .ok()
                .flatten()
                .and_then(|cache| Vault::parse(&cache).ok()),
            None => None,
        };
        // Load device-unlock data only if an account is currently logged in.
        let device_unlock = account
            .as_ref()
            .and_then(|_| store::load_device_unlock(&paths));
        Ok(Self {
            paths,
            settings: Mutex::new(settings),
            types_into_apps: AtomicBool::new(true),
            sandboxed: AtomicBool::new(false),
            settings_kept: Mutex::default(),
            device_id,
            state: Mutex::new(State {
                device_unlock,
                account,
                vault,
                unlocked: None,
                last_used: LastUse::now(),
                ssh: ssh::SshState::default(),
                asks_device: false,
                device_unlock_asked: 0,
                shows_offers: false,
                typed: Vec::new(),
                save_offered: None,
                code_offered: None,
                code_given: None,
                settings_reset: false,
            }),
            network: tokio::sync::Mutex::new(()),
            changes: tokio::sync::watch::Sender::new(0),
        })
    }

    /// Returns a watch receiver notified whenever core state changes (login, unlock, lock,
    /// logout, sync, or settings updates).
    ///
    /// Multiple components can share one core (a desktop UI, the IPC agent, background timers);
    /// this channel keeps them synchronized. The value is a monotonic change counter.
    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<u64> {
        self.changes.subscribe()
    }

    fn announce_change(&self) {
        self.changes.send_modify(|count| *count += 1);
    }

    /// Returns the storage paths this core was opened with.
    pub fn paths(&self) -> &Paths {
        &self.paths
    }

    /// Returns the current settings (loaded from `settings.json` on open, verified against
    /// its signature on unlock, and updated via [`Core::set_settings`]).
    ///
    /// Auto-Type reads as off in a build that cannot type into other apps (see
    /// [`Core::set_types_into_apps`]), whatever the file says.
    pub fn settings(&self) -> Settings {
        let mut settings = self.settings_unmasked();
        settings.autotype &= self.types_into_apps();
        settings
    }

    /// Returns the settings as loaded or last saved, without [`Core::settings`]'s adjustments.
    fn settings_unmasked(&self) -> Settings {
        self.settings
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Declares whether this build of the app may type into other apps: Auto-Type, and typing
    /// a verification code from the code panel. It may by default; a build distributed where
    /// that is not allowed, such as the Mac App Store, declares it may not. Then Auto-Type reads
    /// as off, turning it on is refused (by the app and by `nw settings` alike), and since every
    /// way of typing requires it to be on, nothing is ever typed.
    pub fn set_types_into_apps(&self, types: bool) {
        self.types_into_apps.store(types, Ordering::Relaxed);
        self.announce_change();
    }

    /// Whether this build of the app may type into other apps (see
    /// [`Core::set_types_into_apps`]).
    pub fn types_into_apps(&self) -> bool {
        self.types_into_apps.load(Ordering::Relaxed)
    }

    /// Declares whether this copy runs in the macOS App Sandbox, as the Mac App Store version
    /// does, the app and the `nw` inside it alike. A sandboxed copy can only open files the user
    /// picked in the app, so a file it may not read or write is reported as that, not with the
    /// system's bare "Operation not permitted" (see [`file_refused`]).
    pub fn set_sandboxed(&self, sandboxed: bool) {
        self.sandboxed.store(sandboxed, Ordering::Relaxed);
    }

    /// Whether this copy runs in the macOS App Sandbox (see [`Core::set_sandboxed`]).
    pub fn sandboxed(&self) -> bool {
        self.sandboxed.load(Ordering::Relaxed)
    }

    /// Updates settings in memory and persists them to `settings.json` with an authenticated
    /// signature. Other processes sharing the same data directory continue using the settings
    /// they loaded at startup.
    ///
    /// Requires the vault to be unlocked (`Err(Error::Locked)` if locked,
    /// `Err(Error::NotLoggedIn)` if logged out) so security-sensitive settings such as lock
    /// timeout, clipboard clearing, and SSH agent confirmation can only be changed by the
    /// authenticated vault owner.
    ///
    /// Signing the file with a key derived from the unlocked vault detects tampering on the
    /// next unlock (see [`Core::settings_were_reset`]).
    ///
    /// Turning `autotype` on also turns `autotype_by_shortcut` on, unless `settings` changes
    /// that too, so whoever turns Auto-Type on, in the app or with `nw settings`, gets its
    /// shortcut; it can be turned off afterwards on its own.
    pub fn set_settings(&self, settings: Settings) -> Result<()> {
        let key = self.state().unlocked()?.keys.local_key(SETTINGS_KEY)?;
        if settings.autotype && !self.types_into_apps() {
            return Err(Error::Unsupported(
                "this version of NativeWarden cannot type into other apps, so Auto-Type cannot be turned on".into(),
            ));
        }
        // Validate generator options and canonicalize the auto-type shortcut before saving.
        settings.generator.check()?;
        let mut settings = settings;
        settings.autotype_shortcut = crate::Shortcut::parse(&settings.autotype_shortcut)?.to_text();
        // Turning Auto-Type on turns its shortcut on too, unless the same change sets the
        // shortcut itself; it can be turned off again on its own.
        let was = self.settings_unmasked();
        if settings.autotype
            && !was.autotype
            && settings.autotype_by_shortcut == was.autotype_by_shortcut
        {
            settings.autotype_by_shortcut = true;
        }
        {
            let mut kept = self
                .settings_kept
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *kept = store::save_settings(&self.paths, &settings, &kept, &key)?;
        }
        *self
            .settings
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = settings;
        // Lock timeout or sync interval may have changed.
        self.announce_change();
        Ok(())
    }

    /// Verifies `settings.json` against its signature during unlock, while holding the state
    /// lock before anything reads unlocked settings.
    ///
    /// If the file is missing, defaults are used. If its signature is missing or invalid, the
    /// file is deleted, all settings are reset to defaults, and `settings_reset` is flagged so
    /// the UI can notify the user.
    fn check_settings(&self, state: &mut State, key: &LocalKey) {
        let (settings, kept) = match store::check_settings(&self.paths, key) {
            store::KeptSettings::Nothing => Default::default(),
            store::KeptSettings::Genuine(settings, kept) => (*settings, kept),
            store::KeptSettings::Altered => {
                // If deletion fails, the next unlock will detect the invalid file again;
                // meanwhile, defaults are enforced in memory.
                let _ = store::remove_settings(&self.paths);
                state.settings_reset = true;
                Default::default()
            }
        };
        *self
            .settings_kept
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = kept;
        *self
            .settings
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = settings;
    }

    /// Returns whether settings were reset to defaults due to a tampered settings file and the
    /// user has not yet been notified. Call [`Core::settings_reset_was_told`] once acknowledged.
    pub fn settings_were_reset(&self) -> bool {
        self.state().settings_reset
    }

    /// Clears the pending settings-reset notice after the user has been informed.
    pub fn settings_reset_was_told(&self) {
        let was = std::mem::take(&mut self.state().settings_reset);
        if was {
            self.announce_change();
        }
    }

    /// Returns whether an account is logged in and currently locked.
    pub(crate) fn is_locked(&self) -> bool {
        let state = self.state();
        state.account.is_some() && state.unlocked.is_none()
    }

    /// Returns a snapshot of the current session status.
    pub fn status(&self) -> Status {
        let state = self.state();
        let unparsed = state.vault.as_ref().map_or(0, |vault| vault.unparsed);
        Status {
            state: match (&state.account, &state.unlocked) {
                (None, _) => VaultState::LoggedOut,
                (Some(_), None) => VaultState::Locked,
                (Some(_), Some(_)) => VaultState::Unlocked,
            },
            server: state
                .account
                .as_ref()
                .map(|account| account.server.base.clone()),
            email: state.account.as_ref().map(|account| account.email.clone()),
            last_sync: state.vault.as_ref().map(|vault| vault.synced_at),
            items: state.unlocked.as_ref().map(|unlocked| {
                unlocked
                    .summaries
                    .iter()
                    .filter(|item| !item.trashed)
                    .count()
            }),
            unreadable_items: unparsed
                + state
                    .unlocked
                    .as_ref()
                    .map_or(0, |unlocked| unlocked.undecryptable),
            locks_in_secs: self.locks_in_with(&state).map(|left| left.as_secs()),
            device_unlock: state.account.is_some() && state.device_unlock.is_some(),
            settings_reset: state.settings_reset,
        }
    }

    /// Sets whether the hosting process has a UI capable of showing floating offers
    /// (authenticator codes via [`Core::offer_code`] and browser login save prompts via
    /// [`Core::browser_typed`]). Desktop apps enable this; the headless CLI agent leaves it off.
    pub fn set_shows_offers(&self, shows: bool) {
        self.state().shows_offers = shows;
    }

    /// Offers a login's TOTP code to the desktop UI after auto-filling a page that had no code
    /// field (many sites ask for the TOTP code on the following page).
    ///
    /// `near` is the on-screen bounding box of the filled inputs so the UI can position the
    /// floating offer nearby; `None` lets the UI pick a default position.
    ///
    /// Returns `true` if a UI is available to show the offer and the vault is unlocked.
    pub fn offer_code(&self, item: &str, near: Option<ScreenBox>) -> bool {
        {
            let mut state = self.state();
            if !state.shows_offers || state.unlocked.is_none() {
                return false;
            }
            state.code_offered = Some(CodeOffered {
                item: item.to_owned(),
                near,
            });
            state.code_given = None;
        }
        self.announce_change();
        true
    }

    /// Dismisses any floating TOTP code offer for `item` once its code has been filled directly.
    pub fn code_was_given(&self, item: &str) {
        {
            let mut state = self.state();
            if !state.shows_offers {
                return;
            }
            if state
                .code_offered
                .as_ref()
                .is_some_and(|offered| offered.item == item)
            {
                state.code_offered = None;
            }
            state.code_given = Some(item.to_owned());
        }
        self.announce_change();
    }

    /// Records an external autofill event (e.g. from OS AutoFill). Filling a password triggers
    /// a floating TOTP offer if the login has a TOTP key (see [`Core::offer_code`]); filling a
    /// code dismisses any active offer for that item.
    pub fn note_filled(&self, item: &str, wanted: FillWanted) {
        match wanted {
            FillWanted::Password => {
                let has_code = self.peek_item(item).is_ok_and(|item| {
                    item.login
                        .as_ref()
                        .and_then(|login| login.totp.as_deref())
                        .is_some_and(|key| !key.is_empty())
                });
                if has_code {
                    // OS AutoFill extensions do not report field coordinates.
                    self.offer_code(item, None);
                }
            }
            FillWanted::Code => self.code_was_given(item),
        }
    }

    /// Takes and clears the pending TOTP code offer for the UI layer.
    pub(crate) fn take_code_offered(&self) -> Option<CodeOffered> {
        self.state().code_offered.take()
    }

    pub(crate) fn take_code_given(&self) -> Option<String> {
        self.state().code_given.take()
    }

    /// Derives a purpose-bound local key for the currently unlocked account.
    /// See [`KeyRing::local_key`].
    pub(crate) fn local_key(&self, purpose: &str) -> Result<LocalKey> {
        self.state().unlocked()?.keys.local_key(purpose)
    }

    /// Locks the internal state mutex, automatically locking the vault first if its idle
    /// timeout has elapsed.
    ///
    /// Enforcing expiration on every access ensures that even if a sleep-paused timer fires
    /// late after wake, the first caller still sees a locked vault instead of accessing secrets
    /// and resetting the idle clock.
    fn state(&self) -> MutexGuard<'_, State> {
        let mut state = self.state_as_it_is();
        if self.locks_in_with(&state) == Some(std::time::Duration::ZERO) {
            self.forget_keys(&mut state);
            self.announce_change();
        }
        state
    }

    /// Locks the internal state mutex without enforcing idle expiration. Used by lock-timer
    /// queries that must not mutate state while checking whether a lock is due.
    fn state_as_it_is(&self) -> MutexGuard<'_, State> {
        // State holds no invariants that a panic elsewhere could leave partially broken.
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn account(&self) -> Result<Account> {
        self.state().account.clone().ok_or(Error::NotLoggedIn)
    }

    fn api(&self, urls: ServerUrls) -> Result<Api> {
        Api::new(urls, Device::new(self.device_id.clone()))
    }
}

impl State {
    /// Returns the unlocked state and user ID required for vault mutations, verifying that the
    /// account uses a writable encryption format and has completed an initial sync.
    fn writable(&self) -> Result<(&Unlocked, &str)> {
        let unlocked = self.unlocked()?;
        unlocked.keys.check_writable()?;
        let user_id = self
            .vault
            .as_ref()
            .and_then(|vault| vault.data.profile.id.as_deref())
            .ok_or_else(|| Error::InvalidInput("vault must be synced first".into()))?;
        Ok((unlocked, user_id))
    }

    fn unlocked(&self) -> Result<&Unlocked> {
        match (&self.account, &self.unlocked) {
            (None, _) => Err(Error::NotLoggedIn),
            (Some(_), None) => Err(Error::Locked),
            (Some(_), Some(unlocked)) => Ok(unlocked),
        }
    }
}

/// Binds a device-unlock secret to a specific `(server, email)` account so material stored for
/// one account cannot decrypt another account's user key.
fn device_binding(account: &Account) -> String {
    format!("{}\n{}", account.server.base, account.email)
}

/// Runs key derivation on Tokio's blocking thread pool and zeroizes the copied password on drop.
async fn derive(password: &str, email: String, kdf: KdfParams) -> Result<MasterKey> {
    let password = Zeroizing::new(password.to_owned());
    tokio::task::spawn_blocking(move || MasterKey::derive(&password, &email, &kdf))
        .await
        .map_err(|error| Error::Crypto(format!("key derivation failed: {error}")))?
}

/// What a file the macOS App Sandbox kept this copy from using is reported as: the Mac App Store
/// version can only use files picked in the app itself, which is what `instead` (such as "create
/// the Send in the app instead") tells the user to do. `None` when `error` is not such a refusal
/// or this copy is not sandboxed, for the caller's usual error.
pub(crate) fn file_refused(
    path: &std::path::Path,
    error: &std::io::Error,
    sandboxed: bool,
    saving: bool,
    instead: &str,
) -> Option<Error> {
    if !sandboxed || error.kind() != std::io::ErrorKind::PermissionDenied {
        return None;
    }
    let (can, cannot) = if saving {
        ("save files to places you pick", "write")
    } else {
        ("use files you pick", "read")
    };
    Some(Error::InvalidInput(format!(
        "the Mac App Store version of NativeWarden can only {can} in its app, so it cannot {cannot} {}; {instead}",
        path.display()
    )))
}

#[cfg(test)]
mod tests {
    //! Checks against Bitwarden's own test vectors. See `tests/vectors/bitwarden/README.md`.

    #[test]
    fn a_file_the_sandbox_refuses_is_reported_as_that_only_in_a_sandboxed_copy() {
        let path = std::path::Path::new("/Users/someone/Downloads/hi.txt");
        let refused = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let Some(Error::InvalidInput(said)) = super::file_refused(
            path,
            &refused,
            true,
            false,
            "create the Send in the app instead",
        ) else {
            panic!("a refused read in a sandboxed copy is explained");
        };
        assert_eq!(
            said,
            "the Mac App Store version of NativeWarden can only use files you pick in its app, \
             so it cannot read /Users/someone/Downloads/hi.txt; create the Send in the app instead"
        );
        let Some(Error::InvalidInput(said)) = super::file_refused(
            path,
            &refused,
            true,
            true,
            "save the attachment from the app instead",
        ) else {
            panic!("a refused write in a sandboxed copy is explained");
        };
        assert!(
            said.contains("can only save files to places you pick in its app, so it cannot write")
        );
        // Outside the sandbox, or for another error, the caller keeps its usual message.
        assert!(super::file_refused(path, &refused, false, false, "").is_none());
        let missing = std::io::Error::from(std::io::ErrorKind::NotFound);
        assert!(super::file_refused(path, &missing, true, false, "").is_none());
    }

    use serde_json::{Value, json};

    use super::*;
    pub(super) use crate::testing::{account_on_disk, kdf};

    const ORGANIZATION: &str =
        include_str!("../tests/vectors/bitwarden/organizations/example-org.json");

    /// Unlocks the account described by a vector and verifies that every personal and
    /// organization item decrypts to the recorded plaintext.
    fn check(vector: &str) {
        let vector: Value = serde_json::from_str(vector).unwrap();
        let organization: Value = serde_json::from_str(ORGANIZATION).unwrap();
        let name = vector["name"].as_str().unwrap();
        let account = &vector["account"];
        let email = account["email"].as_str().unwrap();
        let password = account["password"].as_str().unwrap();
        let unlock = vector["unlockMethods"]
            .as_array()
            .unwrap()
            .iter()
            .find_map(|method| method.get("masterPasswordUnlock"))
            .map(|method| &method["master_password_unlock"])
            .expect("a master password unlock method");
        let wrapped_user_key = unlock["masterKeyWrappedUserKey"].as_str().unwrap();
        let state = &account["accountCryptographicState"];
        let private_key = state["V1"]["private_key"]
            .as_str()
            .or_else(|| state["V2"]["private_key"].as_str())
            .expect("a private key");

        // The value sent to the server as the password must be the one Bitwarden computes.
        let master_key = MasterKey::derive(password, email, &kdf(&account["kdf"])).unwrap();
        assert_eq!(
            master_key.server_hash(password),
            vector["masterPasswordAuthenticationHash"].as_str().unwrap(),
            "{name}: master password hash"
        );
        assert!(
            matches!(
                KeyRing::unlock(
                    &MasterKey::derive("not the password", email, &kdf(&account["kdf"])).unwrap(),
                    wrapped_user_key
                ),
                Err(Error::WrongPassword)
            ),
            "{name}: a wrong password must not unlock"
        );
        let keys = KeyRing::unlock(&master_key, wrapped_user_key).unwrap();

        // Assemble what a sync would have returned for this account.
        let mut vectors: Vec<&Value> = vector["vault"]["ciphers"]
            .as_array()
            .unwrap()
            .iter()
            .collect();
        let mut organizations = Vec::new();
        if let Some(keys) = account["organizationKeys"].as_object() {
            for (id, key) in keys {
                organizations.push(json!({ "id": id, "name": "Example", "key": key }));
                assert_eq!(id, organization["organizationId"].as_str().unwrap());
                vectors.extend(organization["vault"]["ciphers"].as_array().unwrap());
            }
        }
        let cache = VaultCache {
            synced_at: 0,
            data: json!({
                "profile": { "key": wrapped_user_key, "privateKey": private_key, "organizations": organizations },
                "folders": [],
                "ciphers": vectors.iter().map(|cipher| cipher["encrypted"].clone()).collect::<Vec<_>>(),
            }),
        };
        let vault = Vault::parse(&cache).unwrap();
        assert_eq!(vault.unparsed, 0, "{name}: every item parses");
        let unlocked = Unlocked::build(keys, Some(&vault), Some(private_key));
        assert_eq!(unlocked.undecryptable, 0, "{name}: every item decrypts");
        assert_eq!(unlocked.summaries.len(), vectors.len());

        for (cipher, expected) in vault.ciphers.iter().zip(&vectors) {
            let expected = &expected["decrypted"];
            let item = cipher.item(&unlocked.keys, &unlocked.directory).unwrap();
            let what = format!("{name} / {}", expected["name"]);
            assert_eq!(
                item.name,
                expected["name"].as_str().unwrap(),
                "{what}: name"
            );
            assert_eq!(
                item.notes.as_deref(),
                expected["notes"].as_str(),
                "{what}: notes"
            );
            assert_eq!(item.id, expected["id"].as_str().unwrap(), "{what}: id");
            assert_eq!(
                item.organization.is_some(),
                expected["organizationId"].is_string(),
                "{what}: organization"
            );
            let login = item.login.as_ref().expect("the vectors only hold logins");
            assert_eq!(
                login.username.as_deref(),
                expected["login"]["username"].as_str(),
                "{what}: username"
            );
            assert_eq!(
                login.password.as_deref(),
                expected["login"]["password"].as_str(),
                "{what}: password"
            );
            assert_eq!(
                login.totp.as_deref(),
                expected["login"]["totp"].as_str(),
                "{what}: totp"
            );
            // Attachment names are encrypted with the item's key, whatever kind of key the
            // attachment itself has.
            let expected_files: Vec<&str> = expected["attachments"]
                .as_array()
                .map(|files| {
                    files
                        .iter()
                        .filter_map(|file| file["fileName"].as_str())
                        .collect()
                })
                .unwrap_or_default();
            let files: Vec<&str> = item
                .attachments
                .iter()
                .map(|file| file.file_name.as_str())
                .collect();
            assert_eq!(files, expected_files, "{what}: attachments");
            // The summary, which is what listings and lookups use, agrees with the full item.
            let summary = cipher.summary(&unlocked.keys, &unlocked.directory).unwrap();
            assert_eq!(summary.name, item.name);
            assert_eq!(summary.username, login.username);
        }
    }

    #[test]
    fn an_id_that_two_entries_claim_is_nobodys() {
        const CLASSIC: &str =
            include_str!("../tests/vectors/bitwarden/users/v1-pbkdf2-password.json");
        let vector: Value = serde_json::from_str(CLASSIC).unwrap();
        let genuine: Vec<Value> = vector["vault"]["ciphers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|cipher| cipher["encrypted"].clone())
            .collect();
        assert!(genuine.len() >= 2);
        let victim = genuine[0]["id"].as_str().unwrap().to_owned();

        // Simulate a malicious server prepending an undecryptable decoy entry with the same
        // item ID (differing only in case) and an attacker-controlled organization ID.
        let mut decoy = genuine[0].clone();
        decoy["id"] = json!(victim.to_uppercase());
        decoy["organizationId"] = json!("11111111-1111-4111-8111-111111111111");
        let mut listed = vec![decoy];
        listed.extend(genuine.iter().cloned());
        let send = |id: &str| json!({ "id": id, "name": "a Send" });
        let cache = VaultCache {
            synced_at: 0,
            data: json!({
                "profile": {},
                "folders": [],
                "ciphers": listed,
                "sends": [send("one"), send("ONE"), send("two"), json!({ "name": "has no id" })],
            }),
        };
        let vault = Vault::parse(&cache).unwrap();

        // Both duplicate entries are discarded so neither can be displayed or edited.
        assert!(
            vault
                .ciphers
                .iter()
                .all(|cipher| !cipher.id.eq_ignore_ascii_case(&victim))
        );
        assert_eq!(vault.ciphers.len(), genuine.len() - 1);
        // Both dropped entries are counted as unreadable so the user sees a warning.
        assert_eq!(vault.unparsed, 2);
        // Duplicate Sends and Sends without an ID are dropped too.
        let kept: Vec<&str> = vault
            .data
            .sends
            .iter()
            .filter_map(|send| send["id"].as_str())
            .collect();
        assert_eq!(kept, ["two"]);
        assert_eq!(vault.data.sends.len(), 1);
    }

    #[test]
    fn a_pbkdf2_account_with_keyed_keyless_and_organisation_items() {
        check(include_str!(
            "../tests/vectors/bitwarden/users/v1-pbkdf2-password.json"
        ));
    }

    #[test]
    fn an_argon2id_account() {
        check(include_str!(
            "../tests/vectors/bitwarden/users/v1-argon2id-password.json"
        ));
    }

    #[test]
    fn a_pbkdf2_account_with_an_old_low_iteration_count() {
        check(include_str!(
            "../tests/vectors/bitwarden/users/v1-pbkdf2-min-iterations.json"
        ));
    }

    #[test]
    fn a_newer_format_account_whose_items_are_sealed_blobs() {
        check(include_str!(
            "../tests/vectors/bitwarden/users/v2-pbkdf2-blob.json"
        ));
    }

    #[test]
    fn a_newer_format_argon2id_account_in_an_organisation() {
        check(include_str!(
            "../tests/vectors/bitwarden/users/v2-argon2id-blob.json"
        ));
    }

    /// Settings files are human-readable JSON authenticated with a vault-derived signature.
    /// Any external modification is detected on the next unlock, resetting all settings to
    /// defaults and flagging a user notice.
    #[tokio::test]
    async fn the_settings_file_is_believed_only_as_it_was_written_with_the_vault_open() {
        use crate::{Settings, SshAsk, testing::CLASSIC};

        let directory = tempfile::tempdir().unwrap();
        let paths = Paths::in_dir(directory.path());
        let password = account_on_disk(CLASSIC, &paths);
        let file = paths.settings_file();
        let read = |file: &std::path::Path| -> Value {
            serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap()
        };
        let core = Core::open(paths.clone()).unwrap();
        core.unlock(&password).await.unwrap();
        assert!(!core.settings_were_reset());
        assert!(
            !file.exists(),
            "settings file is not created until modified"
        );

        // Saving while unlocked writes readable JSON along with a signature.
        let chosen = Settings {
            lock_timeout_secs: 300,
            ssh_agent: true,
            ssh_agent_ask: SshAsk::Never,
            ..Settings::default()
        };
        core.set_settings(chosen.clone()).unwrap();
        let written = read(&file);
        assert_eq!(written["lock_timeout_secs"], 300);
        assert_eq!(written["ssh_agent_ask"], "never");
        assert!(written["signature"].as_str().unwrap().starts_with("v1."));

        // On restart, only pre-unlock settings (like `ssh_agent`) are trusted before unlock;
        // security settings (lock timeout, SSH confirmation policy) wait for verification.
        drop(core);
        let core = Core::open(paths.clone()).unwrap();
        let on_trust = Settings {
            ssh_agent: true,
            ..Settings::default()
        };
        assert_eq!(core.settings(), on_trust);
        core.unlock(&password).await.unwrap();
        assert_eq!(core.settings(), chosen);
        assert!(!core.status().settings_reset);

        // The signature covers semantic content rather than JSON whitespace/formatting.
        std::fs::write(&file, serde_json::to_string(&written).unwrap()).unwrap();
        core.lock();
        core.unlock(&password).await.unwrap();
        assert_eq!(core.settings(), chosen);
        assert!(!core.settings_were_reset());
        // Subsequent edits re-sign the file.
        let changed = Settings {
            sync_interval_secs: 0,
            ..chosen.clone()
        };
        core.set_settings(changed.clone()).unwrap();
        core.lock();
        core.unlock(&password).await.unwrap();
        assert_eq!(core.settings(), changed);
        assert!(!core.settings_were_reset());

        // Unknown fields from a newer app version stay intact across saves when signed.
        let key = core.local_key(SETTINGS_KEY).unwrap();
        let mut newer = store::SettingsContents::new();
        newer.insert("something_newer".into(), json!({ "kept": true }));
        store::save_settings(&paths, &changed, &newer, &key).unwrap();
        core.lock();
        core.unlock(&password).await.unwrap();
        assert_eq!(core.settings(), changed);
        assert!(!core.settings_were_reset());
        core.set_settings(chosen.clone()).unwrap();
        assert_eq!(read(&file)["something_newer"]["kept"], true);
        core.set_settings(changed.clone()).unwrap();
        // Unverified fields injected onto disk while unlocked are not adopted on save.
        let mut slipped = read(&file);
        slipped["something_else"] = json!("slipped in");
        std::fs::write(&file, serde_json::to_vec(&slipped).unwrap()).unwrap();
        core.set_settings(changed.clone()).unwrap();
        assert!(read(&file).get("something_else").is_none());
        assert_eq!(read(&file)["something_newer"]["kept"], true);

        // External tampering while locked (e.g. disabling auto-lock) is caught on unlock:
        // the file is deleted, defaults are restored, and the reset notice is raised.
        core.lock();
        let mut altered = read(&file);
        altered["lock_timeout_secs"] = json!(0);
        std::fs::write(&file, serde_json::to_vec_pretty(&altered).unwrap()).unwrap();
        assert_eq!(core.settings(), changed);
        let status = core.unlock(&password).await.unwrap();
        assert!(status.settings_reset);
        assert!(core.settings_were_reset());
        assert_eq!(core.settings(), Settings::default());
        assert!(!file.exists());
        // The notice is only shown once.
        core.settings_reset_was_told();
        assert!(!core.settings_were_reset());
        core.lock();
        assert!(!core.unlock(&password).await.unwrap().settings_reset);
        // Settings can be configured again normally.
        core.set_settings(chosen.clone()).unwrap();
        let genuine = std::fs::read(&file).unwrap();

        // An unsigned file (e.g. hand-edited) is rejected on unlock.
        drop(core);
        std::fs::write(&file, r#"{ "lock_timeout_secs": 0, "ssh_agent": true }"#).unwrap();
        let core = Core::open(paths.clone()).unwrap();
        assert_eq!(core.settings(), on_trust);
        assert!(!core.settings_were_reset());
        core.unlock(&password).await.unwrap();
        assert!(core.settings_were_reset());
        assert_eq!(core.settings(), Settings::default());
        core.settings_reset_was_told();

        // Corrupt files and files stripped of settings are rejected on unlock without blocking startup.
        for altered in [
            b"not settings".to_vec(),
            serde_json::to_vec(&json!({ "signature": written["signature"] })).unwrap(),
        ] {
            core.lock();
            std::fs::write(&file, altered).unwrap();
            drop(Core::open(paths.clone()).unwrap());
            core.unlock(&password).await.unwrap();
            assert!(core.settings_were_reset());
            assert_eq!(core.settings(), Settings::default());
            assert!(!file.exists());
            core.settings_reset_was_told();
        }

        // Settings signed by another account fail verification because the signing key is per-vault.
        let elsewhere = tempfile::tempdir().unwrap();
        let other_paths = Paths::in_dir(elsewhere.path());
        let other_password = account_on_disk(
            include_str!("../tests/vectors/bitwarden/users/v1-argon2id-password.json"),
            &other_paths,
        );
        std::fs::write(other_paths.settings_file(), &genuine).unwrap();
        let other = Core::open(other_paths.clone()).unwrap();
        other.unlock(&other_password).await.unwrap();
        assert!(other.settings_were_reset());
        assert_eq!(other.settings(), Settings::default());

        // Logging out deletes the settings file and resets in-memory settings cleanly.
        core.set_settings(chosen).unwrap();
        assert!(file.exists());
        core.logout().unwrap();
        assert!(!file.exists());
        assert_eq!(core.settings(), Settings::default());
        assert!(!core.settings_were_reset());
    }

    pub(super) fn keys_of(vector: &str) -> KeyRing {
        let vector: Value = serde_json::from_str(vector).unwrap();
        let account = &vector["account"];
        let wrapped_user_key = vector["unlockMethods"]
            .as_array()
            .unwrap()
            .iter()
            .find_map(|method| method.get("masterPasswordUnlock"))
            .map(|method| &method["master_password_unlock"]["masterKeyWrappedUserKey"])
            .and_then(Value::as_str)
            .expect("a master password unlock method");
        let master_key = MasterKey::derive(
            account["password"].as_str().unwrap(),
            account["email"].as_str().unwrap(),
            &kdf(&account["kdf"]),
        )
        .unwrap();
        KeyRing::unlock(&master_key, wrapped_user_key).unwrap()
    }
}
