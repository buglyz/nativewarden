//! User-configurable application settings.

use super::{App, Problem};
use crate::Shortcut;
use crate::store::{Settings, SshAsk};

/// A user-configurable application setting. Each value is represented as a `u64`:
/// a duration in seconds (where `0` means never), a count, an enum discriminant,
/// or a boolean (`0` for off, `1` for on).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Setting {
    /// Idle timeout in seconds before the vault locks automatically (`0` means never).
    LockTimeout,
    /// Lock the vault on sleep, screen lock, or user switch (`0` or `1`).
    LockWhenAway,
    /// Background sync interval in seconds (`0` disables automatic sync).
    SyncInterval,
    /// Delay in seconds before clearing copied secrets from the clipboard (`0` means never).
    ClearClipboard,
    /// Fetch and display website icons for logins (`0` or `1`).
    WebsiteIcons,
    /// Enable the built-in SSH agent so `ssh` and `git` can use vault SSH keys (`0` or `1`).
    SshAgent,
    /// When the SSH agent prompts for approval before signing: `0` always, `1` once per key
    /// until locked, `2` never.
    SshAgentAsk,
    /// Number of characters in a generated password.
    GeneratorLength,
    /// Include lowercase letters in generated passwords (`0` or `1`). Applies similarly to
    /// uppercase, digits, and symbols; at least one character set must stay enabled.
    GeneratorLowercase,
    /// See [`Setting::GeneratorLowercase`].
    GeneratorUppercase,
    /// See [`Setting::GeneratorLowercase`].
    GeneratorDigits,
    /// See [`Setting::GeneratorLowercase`].
    GeneratorSymbols,
    /// Exclude ambiguous characters (`l`, `I`, `O`, `1`, `0`) from generated passwords (`0` or `1`).
    GeneratorAvoidAmbiguous,
    /// Show a status icon in the menu bar or system tray so the app remains accessible with no
    /// windows open (`0` or `1`).
    StatusIcon,
    /// Enable Auto-Type: typing logins into other apps' windows (`0` or `1`).
    Autotype,
    /// Start Auto-Type with its global keyboard shortcut while [`Setting::Autotype`] is on
    /// (`0` or `1`). Turning Auto-Type on turns this on too.
    AutotypeByShortcut,
    /// Enable browser extension integration and native messaging (`0` or `1`).
    Browser,
    /// Auto-fill immediately when exactly one login matches the page (`0` or `1`).
    BrowserFillsAtOnce,
    /// Check for new versions in the background, in builds that update themselves (`0` or `1`).
    UpdateChecks,
}

/// Value type of a [`Setting`], used by clients to format labels and choose the right control.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingKind {
    /// Boolean toggle (`0` or `1`).
    YesOrNo,
    /// Duration in seconds (`0` means never).
    Duration,
    /// Character count.
    Count,
    /// SSH agent confirmation policy ([`SshAsk`]), converted via [`SshAsk::as_number`] and
    /// [`SshAsk::from_number`].
    SshAsk,
}

impl Setting {
    /// Returns the value kind for this setting.
    pub fn kind(self) -> SettingKind {
        match self {
            Setting::LockTimeout | Setting::SyncInterval | Setting::ClearClipboard => {
                SettingKind::Duration
            }
            Setting::LockWhenAway
            | Setting::WebsiteIcons
            | Setting::SshAgent
            | Setting::GeneratorLowercase
            | Setting::GeneratorUppercase
            | Setting::GeneratorDigits
            | Setting::GeneratorSymbols
            | Setting::GeneratorAvoidAmbiguous
            | Setting::StatusIcon
            | Setting::Autotype
            | Setting::AutotypeByShortcut
            | Setting::Browser
            | Setting::BrowserFillsAtOnce
            | Setting::UpdateChecks => SettingKind::YesOrNo,
            Setting::SshAgentAsk => SettingKind::SshAsk,
            Setting::GeneratorLength => SettingKind::Count,
        }
    }

    /// Returns the preset choices for this setting, in display order.
    fn offered(self) -> &'static [u64] {
        match self {
            Setting::LockTimeout => &[60, 300, 900, 1_800, 3_600, 14_400, 0],
            Setting::SyncInterval => &[900, 1_800, 3_600, 21_600, 86_400, 0],
            Setting::ClearClipboard => &[10, 30, 60, 90, 120, 300, 0],
            Setting::LockWhenAway
            | Setting::WebsiteIcons
            | Setting::SshAgent
            | Setting::GeneratorLowercase
            | Setting::GeneratorUppercase
            | Setting::GeneratorDigits
            | Setting::GeneratorSymbols
            | Setting::GeneratorAvoidAmbiguous
            | Setting::StatusIcon
            | Setting::Autotype
            | Setting::AutotypeByShortcut
            | Setting::Browser
            | Setting::BrowserFillsAtOnce
            | Setting::UpdateChecks => &[0, 1],
            Setting::SshAgentAsk => &[0, 1, 2],
            Setting::GeneratorLength => &[8, 12, 14, 16, 18, 20, 24, 28, 32, 40, 48, 64, 96, 128],
        }
    }

    fn read(self, settings: &Settings) -> u64 {
        match self {
            Setting::LockTimeout => settings.lock_timeout_secs,
            Setting::LockWhenAway => u64::from(settings.lock_when_away),
            Setting::SyncInterval => settings.sync_interval_secs,
            Setting::ClearClipboard => settings.clear_clipboard_secs,
            Setting::WebsiteIcons => u64::from(settings.website_icons),
            Setting::SshAgent => u64::from(settings.ssh_agent),
            Setting::SshAgentAsk => settings.ssh_agent_ask.as_number(),
            Setting::GeneratorLength => settings.generator.length as u64,
            Setting::GeneratorLowercase => u64::from(settings.generator.lowercase),
            Setting::GeneratorUppercase => u64::from(settings.generator.uppercase),
            Setting::GeneratorDigits => u64::from(settings.generator.digits),
            Setting::GeneratorSymbols => u64::from(settings.generator.symbols),
            Setting::GeneratorAvoidAmbiguous => u64::from(settings.generator.avoid_ambiguous),
            Setting::StatusIcon => u64::from(settings.status_icon),
            Setting::Autotype => u64::from(settings.autotype),
            Setting::AutotypeByShortcut => u64::from(settings.autotype_by_shortcut),
            Setting::Browser => u64::from(settings.browser),
            Setting::BrowserFillsAtOnce => u64::from(settings.browser_fills_at_once),
            Setting::UpdateChecks => u64::from(settings.update_checks),
        }
    }

    fn write(self, settings: &mut Settings, value: u64) {
        match self {
            Setting::LockTimeout => settings.lock_timeout_secs = value,
            Setting::LockWhenAway => settings.lock_when_away = value != 0,
            Setting::SyncInterval => settings.sync_interval_secs = value,
            Setting::ClearClipboard => settings.clear_clipboard_secs = value,
            Setting::WebsiteIcons => settings.website_icons = value != 0,
            Setting::SshAgent => settings.ssh_agent = value != 0,
            Setting::SshAgentAsk => {
                // Fall back to the safest policy for unrecognized values.
                settings.ssh_agent_ask = SshAsk::from_number(value).unwrap_or(SshAsk::Always);
            }
            Setting::GeneratorLength => {
                settings.generator.length = usize::try_from(value).unwrap_or(usize::MAX)
            }
            Setting::GeneratorLowercase => settings.generator.lowercase = value != 0,
            Setting::GeneratorUppercase => settings.generator.uppercase = value != 0,
            Setting::GeneratorDigits => settings.generator.digits = value != 0,
            Setting::GeneratorSymbols => settings.generator.symbols = value != 0,
            Setting::GeneratorAvoidAmbiguous => settings.generator.avoid_ambiguous = value != 0,
            Setting::StatusIcon => settings.status_icon = value != 0,
            Setting::Autotype => settings.autotype = value != 0,
            Setting::AutotypeByShortcut => settings.autotype_by_shortcut = value != 0,
            Setting::Browser => settings.browser = value != 0,
            Setting::BrowserFillsAtOnce => settings.browser_fills_at_once = value != 0,
            Setting::UpdateChecks => settings.update_checks = value != 0,
        }
    }
}

impl App {
    /// Returns the current value and preset choices for `setting`, appending the current value
    /// if it is custom.
    pub fn setting(&self, setting: Setting) -> (u64, Vec<u64>) {
        let value = setting.read(&self.core.settings());
        let mut offered = setting.offered().to_vec();
        if !offered.contains(&value) {
            offered.push(value);
        }
        (value, offered)
    }

    /// Updates and persists a setting immediately.
    ///
    /// Requires the vault to be unlocked (reflected beforehand by
    /// [`Command::ChangeSettings`](super::Command)); if locked, logged out, or persistence fails,
    /// the error is recorded in [`Problem`]. Always increments the settings revision so clients
    /// reset any rejected UI selection.
    pub fn set_setting(&self, setting: Setting, value: u64) {
        {
            // Hold the UI lock across the update so the background change listener does not
            // recompute the view mid-change and bump the settings revision a second time.
            let mut ui = self.ui();
            let mut settings = self.core.settings();
            setting.write(&mut settings, value);
            // Reject password generator configurations that leave no character sets enabled.
            let result = settings
                .generator
                .check()
                .and_then(|()| self.core.set_settings(settings));
            // Always bump the revision so clients revert any rejected control state.
            ui.settings_revision += 1;
            ui.settings_shown = self.core.settings();
            ui.problem = result.as_ref().err().map(Problem::from);
        }
        self.refresh();
    }

    /// Returns the global keyboard shortcut for auto-typing, listened for while
    /// [`App::uses_typing_shortcut`].
    pub fn typing_shortcut(&self) -> Shortcut {
        Shortcut::parse(&self.core.settings().autotype_shortcut).unwrap_or(Shortcut::USUAL)
    }

    /// Returns whether the app should listen for [`App::typing_shortcut`] in every app, and for
    /// the field shortcuts while the typing panel is open: whether both [`Setting::Autotype`]
    /// and [`Setting::AutotypeByShortcut`] are on.
    pub fn uses_typing_shortcut(&self) -> bool {
        let settings = self.core.settings();
        settings.autotype && settings.autotype_by_shortcut
    }

    /// Updates and persists the auto-type keyboard shortcut.
    ///
    /// Requires the vault to be unlocked and a valid key combination. On failure, records the
    /// error in [`Problem`] and bumps the settings revision so clients revert the UI.
    pub fn set_typing_shortcut(&self, shortcut: Shortcut) {
        {
            // Hold the UI lock across the update; see `set_setting`.
            let mut ui = self.ui();
            let mut settings = self.core.settings();
            let result = if shortcut.is_one() {
                settings.autotype_shortcut = shortcut.to_text();
                self.core.set_settings(settings)
            } else {
                Err(crate::Error::InvalidInput(
                    "invalid keyboard shortcut".into(),
                ))
            };
            ui.settings_revision += 1;
            ui.settings_shown = self.core.settings();
            ui.problem = result.as_ref().err().map(Problem::from);
        }
        self.refresh();
    }

    /// Returns whether the app should start hidden in the background without opening a window.
    ///
    /// Starts quietly when launched automatically (not by the user) and the status icon is
    /// enabled. Without a status icon, a window must be shown so the user can reach the app.
    /// Only the client knows how it was launched and passes that as `by_the_user`.
    ///
    /// Reads `status_icon` before unlock, one of the few settings trusted from disk pre-unlock.
    pub fn starts_quietly(&self, by_the_user: bool) -> bool {
        !by_the_user && self.core.settings().status_icon
    }

    /// Marks the active [`View::notice`](super::View::notice) as read and clears it.
    pub fn dismiss_notice(&self) {
        self.core.settings_reset_was_told();
        self.refresh();
    }
}
