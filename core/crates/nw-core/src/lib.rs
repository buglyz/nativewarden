//! The NativeWarden core: all shared application logic independent of platform UI.
//!
//! Protocol, vault model, sync, storage, and session state all live here behind a standard Rust
//! API whose entry point is [`Core`]. This crate knows nothing about the C ABI (`nw-ffi`) or the
//! local agent protocol (`nw-agent`); both are thin layers on top of it.
//!
//! The module layout mirrors the architecture:
//!
//! - `api`: HTTP requests, and `push`: real-time sync notifications from the server.
//! - `crypto`: per-item key selection and error mapping on top of `nw-crypto`.
//! - `model`: vault wire format, decrypted views, and item lookup.
//! - `store`: on-disk persistence, and `paths`: platform file locations.
//! - `write`: building vault mutation requests.
//! - `send`: Bitwarden Sends (link-shared text and files outside the vault).
//! - `totp`: TOTP verification codes, and `generator`: password generation.
//! - `qr`: reading the QR codes in a picture of the screen, to scan an authenticator key.
//! - `update`: reading the signed update list a release publishes.
//! - `autofill`: matching logins to web pages and apps.
//! - `passkey`: the passkeys kept in logins, and the formats and rules for signing in with one
//!   or creating one.
//! - `icons`: fetching and caching website icons for logins.
//! - `session`: state machine coordinating login, unlock, lock, sync, item CRUD, attachments,
//!   Sends, auto-fill, passkeys, and the SSH agent.
//! - `housekeeping`: periodic background tasks such as idle auto-lock and scheduled sync.
//! - `ssh_agent`: SSH agent protocol framing for `ssh` and `git`, backed by vault SSH keys.
//! - `app`: presentation layer for graphical clients (views, item details, editor drafts,
//!   commands, and settings).
//! - `error`: unified error type and stable error codes for clients.

#![warn(missing_docs)]
// Keep this crate strictly safe Rust.
#![forbid(unsafe_code)]

mod api;
mod app;
mod autofill;
mod autotype;
mod browser;
mod crypto;
mod error;
mod generator;
mod housekeeping;
mod icons;
mod model;
mod passkey;
mod paths;
mod push;
mod qr;
mod send;
mod session;
pub mod ssh_agent;
mod store;
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub mod testing;
mod totp;
pub mod update;
mod write;

pub use api::ServerUrls;
pub use app::{
    AccountView, Activity, App, Challenge, CodeUse, Command, Commands, Confirm, Confirmation,
    Control, Detail, DetailField, DeviceAnswer, Draft, DraftField, DraftGroup, DraftPart, Editing,
    Emptiness, FieldGroup, FieldRole, LoginForm, Makes, Notice, OfferedCode, PasswordAsk, Place,
    PlaceSection, Problem, Row, SaveKind, SaveOffer, Scope, Screen, Setting, SettingKind,
    SshHostSetup, SshQuestion, SshSetup, StatusLine, TotpCode, Typing, TypingStage, ValueKind,
    View, Wanted, item_kinds, linked_role,
};
pub use autofill::{FillCandidate, FillCredential, FillIdentity, FillTarget, FillWanted};
pub use autotype::{Shortcut, TypeCaution, TypeTarget, TypedField, TypedFieldKind, is_browser};
pub use browser::{
    BROWSER_HOST, BrowserKind, CHROMIUM_EXTENSIONS, CalledBy, FIREFOX_EXTENSIONS, HeldField,
    PageField, PageFill, PageLogin, PageLogins, ScreenBox, browser_caller, browser_manifest,
    looks_like_a_browser,
};
pub use crypto::{generate_ssh_key, read_ssh_key};
pub use error::{Error, ErrorCode, Result};
pub use generator::{
    CharacterKind, PasswordOptions, PasswordWishes, character_kind, generate_password,
    symbols as generator_symbols,
};
pub use housekeeping::keep_house;
pub use icons::Icon;
pub use model::{
    AttachmentView, CardView, CollectionView, FieldKind, FieldSelector, FieldView, IdentityView,
    Item, ItemKind, ItemQuery, ItemSummary, LoginView, PastPasswordView, SshKeyView,
    TwoFactorAnswer, TwoFactorProvider, UriMatch,
};
pub use passkey::{
    NewPasskey, PageAssertion, PagePasskeyCreate, PagePasskeyGet, PageRegistration, PasskeyAsked,
    PasskeyAssertion, PasskeyCandidate, PasskeyCreated, PasskeyIdentity, PasskeyView,
    decode as from_base64url, encode as to_base64url,
};
pub use paths::{DATA_DIR_VARIABLE, OPENSSH_PIPE, Paths, create_private_dir, home_dir};
pub use qr::Picture;
pub use send::{
    DEFAULT_SEND_LIFETIME_SECS, MAX_SEND_FILE_BYTES, MAX_SEND_LIFETIME_SECS, NewSend, SendChange,
    SendContent, SendKind, SendView, check_send_times,
};
pub use session::{
    Core, LoginRequest, MAX_ATTACHMENT_BYTES, SavedAttachment, SshAgentStatus, SshIdentity,
    SshPeer, SshRequest, Status, VaultState, save_name,
};
pub use ssh_agent::SshUse;
pub use store::{Settings, SshAsk};
pub use totp::grouped as grouped_code;
pub use write::{Change, FieldInput, NewItem, NewLogin, Property, SshKeyInput, UriInput};

/// Version of the core crate, shared across all clients.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
