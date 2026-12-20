//! Immutable view snapshot and navigation scopes rendered by clients.

use std::sync::Arc;

use super::{
    Commands, Confirmation, Detail, Editing, OfferedCode, PasswordAsk, SaveOffer, SshQuestion,
    Typing,
};
use crate::{
    error::{Error, ErrorCode},
    model::{CollectionView, ItemKind, ItemSummary, TwoFactorProvider},
    send::SendKind,
    session::SshRequest,
};

#[cfg(doc)]
use super::{App, Command};
#[cfg(doc)]
use crate::session::Core;

/// Which top-level screen the client should display.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Screen {
    /// No account is logged in: show the login screen.
    LoggedOut,
    /// An account is logged in but locked: prompt for the master password.
    Locked,
    /// The vault is unlocked: show the vault interface.
    Unlocked,
}

/// Current background operation, used by clients to show progress and disable controls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Activity {
    /// No background operation is running.
    Idle,
    /// Logging in to the server.
    LoggingIn,
    /// Deriving the master key to unlock the vault.
    Unlocking,
    /// Downloading the vault from the server.
    Syncing,
    /// Sending a change to the server.
    Saving,
    /// Downloading an attachment from the server.
    Downloading,
    /// Verifying the master password for a protected item.
    Verifying,
}

/// Filter selecting which items appear in the main list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Scope {
    /// All non-trashed items.
    #[default]
    All,
    /// Favorite items.
    Favorites,
    /// Trashed items.
    Trash,
    /// Items of a specific kind.
    Kind(ItemKind),
    /// Items in the named folder.
    Folder(String),
    /// Items not assigned to any folder.
    NoFolder,
    /// The account's Sends, displayed and edited alongside vault items.
    Sends,
    /// Items in an organization collection, identified by collection ID.
    Collection(String),
}

/// Sidebar section grouping for navigation places.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlaceSection {
    /// Top section (All Items and Favorites), displayed without a heading.
    Everything,
    /// Item type filters.
    Kinds,
    /// User folders and unfiled items.
    Folders,
    /// Organization collections.
    Collections,
    /// Standalone sections (Sends and Trash).
    Apart,
}

impl Scope {
    /// Returns the sidebar section this scope belongs to.
    pub fn section(&self) -> PlaceSection {
        match self {
            Scope::All | Scope::Favorites => PlaceSection::Everything,
            Scope::Kind(_) => PlaceSection::Kinds,
            Scope::Folder(_) | Scope::NoFolder => PlaceSection::Folders,
            Scope::Collection(_) => PlaceSection::Collections,
            Scope::Sends | Scope::Trash => PlaceSection::Apart,
        }
    }
}

/// A navigation entry displayed in the sidebar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    /// Scope passed to [`App::set_scope`] when selected.
    pub scope: Scope,
    /// Total number of items in this scope, ignoring the current search filter.
    pub count: usize,
    /// Display name for a collection (collections use IDs in `scope` because names are not
    /// unique across organizations).
    pub name: String,
}

/// Error from the last failed command, shown to the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    /// Stable error category for client branching.
    pub code: ErrorCode,
    /// Human-readable error message.
    pub message: String,
}

impl From<&Error> for Problem {
    fn from(error: &Error) -> Self {
        Self {
            code: error.code(),
            message: error.to_string(),
        }
    }
}

impl Problem {
    /// Returns additional error detail when the message adds context beyond `code` (such as a
    /// server response or invalid address). Clients display this beneath their localized message
    /// for `code`; self-explanatory codes like wrong password return `None`.
    pub fn detail(&self) -> Option<&str> {
        match self.code {
            // Server responses for rejected codes can include diagnostic hints such as clock skew.
            ErrorCode::InvalidCode
            | ErrorCode::Network
            | ErrorCode::Server
            | ErrorCode::Unsupported
            | ErrorCode::InvalidInput
            | ErrorCode::Internal => Some(&self.message),
            _ => None,
        }
    }
}

/// Determines which single status message to display in the status bar.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StatusLine {
    /// Nothing to display.
    #[default]
    Nothing,
    /// Current background activity ([`View::activity`]).
    Busy,
    /// Last command error ([`View::problem`]); suppressed while an editor is open, since the
    /// editor displays its own errors.
    Problem,
    /// Last sync timestamp ([`View::last_sync`]).
    Synced,
}

/// Additional verification required by the server to complete login.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Challenge {
    /// Two-step login code from one of the available providers.
    TwoFactor(Vec<TwoFactorProvider>),
    /// One-time verification code emailed for a new device.
    DeviceVerification,
}

/// Core-owned state of the login form: server URL, unencrypted-HTTP opt-in, and two-step
/// verification controls. Clients render this snapshot and forward edits without keeping their
/// own copies or validation rules.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LoginForm {
    /// Current server URL text (see [`App::set_login_server`]); defaults to Bitwarden's hosted
    /// service.
    pub server: String,
    /// Whether to warn that the server URL uses plain HTTP and offer an opt-in. Cleared once
    /// waiting for a verification code.
    pub warns_unencrypted: bool,
    /// Whether the user opted in to plain HTTP for the current server URL (see
    /// [`App::set_login_allows_unencrypted`]). Resets when the URL changes or a verification
    /// challenge begins.
    pub allows_unencrypted: bool,
    /// Index of the selected provider in [`Challenge::TwoFactor`] (see [`App::choose_two_factor`]),
    /// or `None` when not in a two-step challenge.
    pub chosen_method: Option<usize>,
    /// Whether multiple two-step providers are available to choose from.
    pub offers_methods: bool,
    /// Whether to show a button to send an email verification code (see [`App::request_email_code`]).
    pub offers_email_code: bool,
    /// Whether the user can enter a verification code (true when waiting on a supported challenge).
    pub takes_code: bool,
}

/// Reason the item list is empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Emptiness {
    /// The selected scope contains no items.
    NothingThere,
    /// Items exist in the scope, but none match the search query.
    NothingFound,
}

/// A single row in the item list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    /// Item or Send ID, passed to [`App::select`].
    pub id: String,
    /// Display name.
    pub name: String,
    /// Secondary text (username for logins, filename for file Sends).
    pub subtitle: String,
    /// Item type, used to pick a fallback icon.
    pub kind: ItemKind,
    /// Whether the item is marked as a favorite.
    pub favorite: bool,
    /// Website hostname for fetching a favicon via [`App::icon`], or `None` to use the
    /// item-type icon.
    pub icon: Option<String>,
    /// Send type for Sends, or `None` for vault items.
    pub send: Option<SendKind>,
}

/// Summary of the logged-in account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountView {
    /// Account email address.
    pub email: String,
    /// Server base URL.
    pub server: String,
}

/// Immutable UI state snapshot rendered by clients. Every state change produces a new snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct View {
    /// Incremented whenever anything in the view changes.
    pub revision: u64,
    /// Active top-level screen.
    pub screen: Screen,
    /// Current background activity.
    pub activity: Activity,
    /// Error from the last failed command, cleared by the next command.
    pub problem: Option<Problem>,
    /// Which status indicator to display in the status bar.
    pub status: StatusLine,
    /// Active login verification challenge, if any.
    pub challenge: Option<Challenge>,
    /// Login form state.
    pub login: LoginForm,
    /// Logged-in account summary, if any.
    pub account: Option<AccountView>,
    /// Last sync timestamp in seconds since the Unix epoch.
    pub last_sync: Option<u64>,
    /// Active search query filtering the item list.
    pub search: String,
    /// Active navigation scope.
    pub scope: Scope,
    /// Sidebar navigation entries in display order.
    pub places: Arc<Vec<Place>>,
    /// Incremented whenever `places` changes.
    pub places_revision: u64,
    /// Index of the active scope in `places`, if present.
    pub place: Option<usize>,
    /// Incremented whenever a requested website icon finishes loading; clients should re-query
    /// visible icons via [`App::icon`].
    pub icons_revision: u64,
    /// Incremented whenever a setting changes via [`App::set_setting`].
    pub settings_revision: u64,
    /// Whether device unlock (e.g. Touch ID or Windows Hello) is configured for this account.
    pub device_unlock: bool,
    /// Whether the client should automatically trigger device unlock now (set when the user
    /// activates the app while locked and device unlock hasn't been attempted yet). Report the
    /// outcome via [`App::device_answered`], including when unavailable.
    pub asks_device: bool,
    /// Counter incremented when an external client (such as an AutoFill extension) requests
    /// device unlock while the vault is locked. See [`Core::ask_device_unlock`].
    pub device_unlock_asked: u64,
    /// Items in the active scope matching the search query, sorted by name.
    pub items: Arc<Vec<Row>>,
    /// Incremented whenever `items` changes, so clients can skip unnecessary list reloads.
    pub items_revision: u64,
    /// Why `items` is empty, if it is.
    pub empty: Option<Emptiness>,
    /// Detail view for the currently selected item or Send.
    pub detail: Option<Arc<Detail>>,
    /// Incremented whenever `detail` changes.
    pub detail_revision: u64,
    /// Whether the vault supports editing. False for accounts on Bitwarden's newer encryption
    /// format, which only allow reading, trashing, restoring, and deleting.
    pub can_change: bool,
    /// Commands currently enabled (see [`Command`]).
    pub can: Commands,
    /// Commands applicable to the current selection regardless of whether they are currently
    /// enabled; clients build item action buttons from this set.
    pub offers: Commands,
    /// Active editor target, if an editor is open. Selection and scope remain unchanged while
    /// editing.
    pub editing: Option<Editing>,
    /// Incremented whenever clients must reload the draft via [`App::draft`] (opening an editor,
    /// adding/removing fields, or core-driven updates such as password generation). User typing
    /// does not increment this.
    pub draft_revision: u64,
    /// Whether the active draft has unsaved changes.
    pub draft_changed: bool,
    /// Whether the active draft is valid and has changes ready to save.
    pub draft_can_save: bool,
    /// Oldest pending SSH signing request, if any. While locked, it waits for unlock; once
    /// unlocked, clients prompt for approval when `needs_approval` is true and respond via
    /// [`App::answer_ssh_request`]. Requests can also clear on timeout or client disconnect.
    pub ssh_request: Option<Arc<SshRequest>>,
    /// How the client should prompt for `ssh_request`, if at all.
    pub ssh_question: SshQuestion,
    /// Active master password reprompt for the selected item (see [`App::ready_for`]). Clients
    /// prompt for the password and call [`App::confirm_password`] or [`App::decline_password`].
    pub password_ask: Option<PasswordAsk>,
    /// Pending confirmation for a destructive or irreversible action (logging out, deleting,
    /// discarding edits). Clients display a localized prompt and call [`App::answer_confirm`].
    pub confirm: Option<Confirmation>,
    /// One-time notice to display to the user. Clients show a localized message and clear it
    /// with [`App::dismiss_notice`].
    pub notice: Option<Notice>,
    /// Active auto-type session, started by the global shortcut ([`App::type_into`]) or from the
    /// app ([`App::type_selected`]).
    pub typing: Option<Arc<Typing>>,
    /// Floating authenticator code offer after auto-filling a login whose page had no TOTP
    /// field (see [`OfferedCode`]).
    pub code: Option<OfferedCode>,
    /// Floating prompt offering to save or update a login submitted in a browser (see
    /// [`SaveOffer`]).
    pub save: Option<SaveOffer>,
}

/// A one-time notification shown to the user (see [`View::notice`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notice {
    /// The settings file failed signature verification on unlock, indicating external
    /// modification. All settings were discarded and reset to defaults.
    SettingsReset,
}

/// Returns whether an item belongs in the given scope.
pub(super) fn in_scope(scope: &Scope, item: &ItemSummary) -> bool {
    match scope {
        Scope::Trash => item.trashed,
        _ if item.trashed => false,
        Scope::All => true,
        Scope::Favorites => item.favorite,
        Scope::Kind(kind) => item.kind == *kind,
        Scope::Folder(name) => item.folder.as_ref() == Some(name),
        Scope::NoFolder => item.folder.is_none(),
        // Sends are not items.
        Scope::Sends => false,
        Scope::Collection(id) => item.collection_ids.contains(id),
    }
}

/// Item types shown as dedicated sidebar entries, in display order.
const KINDS: [ItemKind; 5] = [
    ItemKind::Login,
    ItemKind::Card,
    ItemKind::Identity,
    ItemKind::SecureNote,
    ItemKind::SshKey,
];

/// Returns the supported item types in display order for menus and navigation.
pub fn item_kinds() -> &'static [ItemKind] {
    &KINDS
}

/// Builds the sidebar navigation list with item counts. Returns an empty list when the vault is
/// closed.
pub(super) fn places_of(
    items: &[ItemSummary],
    folders: &[String],
    collections: &[CollectionView],
    sends: usize,
    is_open: bool,
) -> Vec<Place> {
    if !is_open {
        return Vec::new();
    }
    let mut scopes = vec![Scope::All, Scope::Favorites];
    scopes.extend(KINDS.map(Scope::Kind));
    scopes.extend(folders.iter().cloned().map(Scope::Folder));
    if !folders.is_empty() {
        // Omit "No Folder" when there are no folders at all.
        scopes.push(Scope::NoFolder);
    }
    scopes.extend(
        collections
            .iter()
            .map(|collection| Scope::Collection(collection.id.clone())),
    );
    scopes.push(Scope::Sends);
    scopes.push(Scope::Trash);
    scopes
        .into_iter()
        .map(|scope| Place {
            count: match scope {
                Scope::Sends => sends,
                _ => items.iter().filter(|item| in_scope(&scope, item)).count(),
            },
            name: match &scope {
                Scope::Collection(id) => collections
                    .iter()
                    .find(|collection| collection.id == *id)
                    .map(|collection| collection.name.clone())
                    .unwrap_or_default(),
                _ => String::new(),
            },
            scope,
        })
        .collect()
}

/// Returns whether an item matches the lowercased search query.
pub(super) fn matches(item: &ItemSummary, needle: &str) -> bool {
    item.mentions(needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(name: &str, username: Option<&str>, uris: &[&str]) -> ItemSummary {
        ItemSummary {
            id: name.to_lowercase(),
            name: name.into(),
            kind: ItemKind::Login,
            username: username.map(str::to_owned),
            folder: None,
            organization: None,
            uris: uris.iter().map(|uri| (*uri).to_owned()).collect(),
            favorite: false,
            trashed: false,
            collection_ids: Vec::new(),
        }
    }

    #[test]
    fn a_search_looks_in_the_name_the_username_and_the_addresses() {
        let item = summary("GitHub", Some("Octocat"), &["https://github.com/login"]);
        for needle in ["", "git", "hub", "octo", "github.com", "/login"] {
            assert!(matches(&item, needle), "{needle:?} should match");
        }
        for needle in ["gitlab", "password"] {
            assert!(!matches(&item, needle), "{needle:?} should not match");
        }
    }

    /// Builds a minimal item summary for testing scope filtering.
    fn outline(kind: ItemKind, folder: Option<&str>, favorite: bool, trashed: bool) -> ItemSummary {
        ItemSummary {
            kind,
            folder: folder.map(str::to_owned),
            favorite,
            trashed,
            ..summary("Item", None, &[])
        }
    }

    #[test]
    fn a_scope_shows_what_is_in_it() {
        let items = [
            outline(ItemKind::Login, None, false, false),
            outline(ItemKind::Login, Some("Work"), true, false),
            outline(ItemKind::Card, Some("Home"), false, false),
            outline(ItemKind::Login, Some("Work"), false, true),
            outline(ItemKind::Card, None, true, true),
        ];
        let shown = |scope: Scope| items.each_ref().map(|item| in_scope(&scope, item));
        assert_eq!(shown(Scope::All), [true, true, true, false, false]);
        assert_eq!(shown(Scope::Favorites), [false, true, false, false, false]);
        assert_eq!(shown(Scope::Trash), [false, false, false, true, true]);
        assert_eq!(
            shown(Scope::Kind(ItemKind::Login)),
            [true, true, false, false, false]
        );
        assert_eq!(
            shown(Scope::Kind(ItemKind::Card)),
            [false, false, true, false, false]
        );
        assert_eq!(shown(Scope::Kind(ItemKind::SshKey)), [false; 5]);
        assert_eq!(
            shown(Scope::Folder("Work".into())),
            [false, true, false, false, false]
        );
        assert_eq!(shown(Scope::Folder("work".into())), [false; 5]);
        assert_eq!(shown(Scope::NoFolder), [true, false, false, false, false]);

        // Places cover every available scope along with its item count.
        let folders = ["Empty".to_owned(), "Home".to_owned(), "Work".to_owned()];
        let places: Vec<(Scope, usize)> = places_of(&items, &folders, &[], 4, true)
            .into_iter()
            .map(|place| (place.scope, place.count))
            .collect();
        assert_eq!(
            places,
            [
                (Scope::All, 3),
                (Scope::Favorites, 1),
                (Scope::Kind(ItemKind::Login), 2),
                (Scope::Kind(ItemKind::Card), 1),
                (Scope::Kind(ItemKind::Identity), 0),
                (Scope::Kind(ItemKind::SecureNote), 0),
                (Scope::Kind(ItemKind::SshKey), 0),
                (Scope::Folder("Empty".into()), 0),
                (Scope::Folder("Home".into()), 1),
                (Scope::Folder("Work".into()), 1),
                (Scope::NoFolder, 1),
                (Scope::Sends, 4),
                (Scope::Trash, 2),
            ]
        );
        assert_eq!(shown(Scope::Sends), [false; 5], "Sends are not items");
        // Without folders, NoFolder is omitted; a closed vault has no places.
        let places = places_of(&items, &[], &[], 0, true);
        assert!(!places.iter().any(|place| place.scope == Scope::NoFolder));
        assert_eq!(places.len(), 9);
        assert!(places_of(&items, &folders, &[], 4, false).is_empty());
    }
}
