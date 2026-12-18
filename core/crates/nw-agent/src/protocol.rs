//! Wire protocol between clients and the local agent.
//!
//! Messages are newline-delimited JSON over a local socket or named pipe. On connect, the
//! agent sends a single [`Greeting`] line. The client then sends [`Envelope`] lines and
//! receives one [`Reply`] line per request in order. Connections may carry multiple requests.
//!
//! The [`Greeting`] format is stable across protocol versions so clients can always identify
//! an incompatible agent.

use nw_core::{
    CalledBy, Change, Error, ErrorCode, FieldSelector, FillCandidate, FillCredential, FillTarget,
    FillWanted, HeldField, Item, ItemQuery, ItemSummary, LoginRequest, NewItem, NewPasskey,
    NewSend, PageAssertion, PageField, PageFill, PageLogins, PagePasskeyCreate, PagePasskeyGet,
    PageRegistration, PasskeyAsked, PasskeyAssertion, PasskeyCandidate, PasskeyCreated,
    SavedAttachment, SendChange, SendView, Settings, SshAgentStatus, SshAsk, Status,
    TwoFactorProvider,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Wire protocol version. Agents reject envelopes with a mismatched version.
///
/// Stays at 1 until the first public release; after that, increment on any breaking wire
/// change.
pub const PROTOCOL: u32 = 1;

/// Initial handshake line sent by the agent on every connection.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Greeting {
    /// NativeWarden version string of the agent.
    pub version: String,
    /// Protocol version ([`PROTOCOL`]) supported by the agent.
    pub protocol: u32,
    /// Agent process ID, allowing clients to terminate an incompatible standalone agent.
    pub pid: u32,
    /// Whether the agent is embedded in a GUI app. Embedded agents must not be forcibly
    /// killed to stop the agent, as that would close the user's app. Defaults to `false`
    /// for older agents that omit this field.
    #[serde(default)]
    pub in_app: bool,
}

/// Request message tagged with the client's protocol version.
#[derive(Serialize, Deserialize)]
pub struct Envelope {
    /// Client's [`PROTOCOL`] version.
    pub protocol: u32,
    /// Request payload.
    pub request: Request,
}

/// Operations a client can request from the agent. Each maps to a `Core` method.
#[derive(Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum Request {
    /// Return the current vault status.
    Status,
    /// Log in. Returns [`Reply::Status`], or an error listing required 2FA providers.
    Login(LoginRequest),
    /// Request a two-step login verification code by email.
    RequestEmailCode {
        /// Server URL.
        server: String,
        /// Account email address.
        email: String,
        /// Master password.
        password: Zeroizing<String>,
    },
    /// Unlock the vault with the master password.
    Unlock {
        /// Master password.
        password: Zeroizing<String>,
    },
    /// Lock the vault and wipe decrypted keys from memory.
    Lock,
    /// Sync the vault with the server.
    Sync,
    /// List item summaries (see `Core::list_matching`).
    List {
        /// Include items in the trash.
        #[serde(default)]
        trash: bool,
        /// Filter to logins matching this URL or domain.
        #[serde(default)]
        address: Option<String>,
    },
    /// Fetch a full decrypted item.
    Get(ItemQuery),
    /// Fetch a single field from an item.
    GetField {
        /// Target item query.
        query: ItemQuery,
        /// Field to extract.
        field: FieldSelector,
    },
    /// Create a new item in the user's personal vault.
    CreateItem(NewItem),
    /// Apply edits to an item.
    Edit {
        /// Target item query.
        query: ItemQuery,
        /// Ordered list of changes.
        changes: Vec<Change>,
    },
    /// Move an item to the trash.
    Trash(ItemQuery),
    /// Restore an item from the trash.
    Restore(ItemQuery),
    /// Permanently delete an item.
    Delete(ItemQuery),
    /// Download and decrypt an attachment directly to disk so file contents never cross IPC.
    SaveAttachment {
        /// Target item query.
        query: ItemQuery,
        /// Attachment filename or ID.
        attachment: String,
        /// Absolute destination file or directory path.
        destination: String,
        /// Overwrite an existing file at the destination.
        overwrite: bool,
    },
    /// Encrypt and upload a local file as an attachment so file contents never cross IPC.
    /// Returns [`Reply::Summary`].
    Attach {
        /// Target item query.
        query: ItemQuery,
        /// Full path to the local file.
        path: String,
    },
    /// Permanently delete an attachment from an item. Returns [`Reply::Summary`].
    RemoveAttachment {
        /// Target item query.
        query: ItemQuery,
        /// Attachment filename or ID.
        attachment: String,
    },
    /// List all Sends for the account.
    Sends,
    /// Fetch a single Send by ID or name.
    GetSend(String),
    /// Get the shareable URL for a Send.
    SendLink(String),
    /// Create a Send. File Sends are read directly from disk by the agent.
    CreateSend(NewSend),
    /// Edit a Send.
    EditSend {
        /// Target Send ID or name.
        send: String,
        /// Ordered list of changes.
        changes: Vec<SendChange>,
    },
    /// Remove the access password from a Send.
    RemoveSendPassword(String),
    /// Delete a Send.
    DeleteSend(String),
    /// Query or update SSH agent settings (enable/disable and confirmation policy).
    SshAgent {
        /// Turn the SSH agent on or off.
        enabled: Option<bool>,
        /// Update when the agent prompts before signing.
        ask: Option<SshAsk>,
    },
    /// Fetch current settings (verified against the HMAC tag once unlocked). Returns
    /// [`Reply::Settings`].
    Settings,
    /// Replace settings (requires an unlocked vault). Returns [`Reply::Settings`].
    SetSettings(Box<Settings>),
    /// Acknowledge that the user was notified about a settings reset (see
    /// `Status::settings_reset`).
    SettingsResetTold,
    /// Query AutoFill candidates matching `targets`, or across the whole vault when `search`
    /// is non-empty. Returns [`Reply::Candidates`].
    FillCandidates {
        /// Requesting targets (URLs or app domains).
        targets: Vec<FillTarget>,
        /// Optional search query.
        #[serde(default)]
        search: String,
    },
    /// Retrieve a login credential for AutoFill. Returns [`Reply::Credential`].
    FillCredential {
        /// Item ID from a [`FillCandidate`].
        id: String,
        /// Master password for items with master password reprompt enabled.
        #[serde(default)]
        password: Option<Zeroizing<String>>,
        /// Whether the caller filled a password or a verification code, allowing the host to
        /// offer a pending TOTP code after password fill (see `Core::note_filled`).
        #[serde(default)]
        wanted: Option<FillWanted>,
    },
    /// Query the passkeys that can answer a sign-in request for a relying party. Returns
    /// [`Reply::Passkeys`]. See `Core::passkey_candidates`.
    Passkeys {
        /// Relying party ID.
        rp_id: String,
        /// Credential IDs (base64url) the request allows; empty asks for any that need no
        /// naming.
        #[serde(default)]
        allowed: Vec<String>,
    },
    /// Sign in with a passkey. Returns [`Reply::Assertion`]. See `Core::passkey_assert`.
    PasskeyAssert {
        /// The request, as the system's WebAuthn client made it.
        asked: PasskeyAsked,
        /// Master password for items with master password reprompt enabled.
        #[serde(default)]
        password: Option<Zeroizing<String>>,
    },
    /// Query the logins a new passkey could be kept in. Returns [`Reply::Candidates`]. See
    /// `Core::passkey_homes`.
    PasskeyHomes {
        /// Relying party ID the passkey is for.
        rp_id: String,
        /// Optional search query.
        #[serde(default)]
        search: String,
    },
    /// Create a passkey and save it. Returns [`Reply::PasskeyCreated`]. See
    /// `Core::passkey_create`.
    PasskeyCreate {
        /// The request, as the system's WebAuthn client made it, and where to keep the passkey.
        new: NewPasskey,
        /// Master password for a login with master password reprompt enabled.
        #[serde(default)]
        password: Option<Zeroizing<String>>,
    },
    /// Query the passkeys that can answer a page's sign-in request, for the browser extension
    /// (requires browser integration enabled). Returns [`Reply::Passkeys`]. See
    /// `Core::browser_passkeys`.
    BrowserPasskeys {
        /// Current page URL.
        page: String,
        /// What the page asked of `navigator.credentials.get`.
        asked: PagePasskeyGet,
    },
    /// Sign in to a page with the passkey the user chose. Returns [`Reply::PageAssertion`].
    /// See `Core::browser_passkey_get`.
    BrowserPasskeyGet {
        /// Current page URL.
        page: String,
        /// What the page asked of `navigator.credentials.get`.
        asked: PagePasskeyGet,
        /// Credential ID (base64url) of the chosen passkey.
        credential_id: String,
    },
    /// Query the logins a passkey that a page asks to create could be kept in. Returns
    /// [`Reply::PageLogins`]. See `Core::browser_passkey_homes`.
    BrowserPasskeyHomes {
        /// Current page URL.
        page: String,
        /// What the page asked of `navigator.credentials.create`.
        asked: PagePasskeyCreate,
        /// Optional search query.
        #[serde(default)]
        search: String,
    },
    /// Create the passkey a page asked for and save it. Returns [`Reply::PageRegistration`].
    /// See `Core::browser_passkey_create`.
    BrowserPasskeyCreate {
        /// Current page URL.
        page: String,
        /// What the page asked of `navigator.credentials.create`.
        asked: PagePasskeyCreate,
        /// Item ID of the login to keep the passkey in, or `None` for a new login.
        #[serde(default)]
        home: Option<String>,
    },
    /// Query matching logins for the browser extension (requires browser integration enabled).
    /// Returns [`Reply::PageLogins`]. See `Core::browser_logins`.
    BrowserLogins {
        /// Current page URL.
        page: String,
        /// Optional search query.
        #[serde(default)]
        search: String,
        /// How the extension was invoked (browser action/shortcut vs. page event). Defaults
        /// to page-initiated, which never triggers immediate single-match auto-fill.
        #[serde(default)]
        called: CalledBy,
        /// Whether this page was already auto-filled immediately and the user reopened the
        /// popup to pick a different login.
        #[serde(default)]
        filled_before: bool,
    },
    /// Report submitted form fields from a browser tab so the core can detect new or updated
    /// logins. Returns [`Reply::Waits`]. See `Core::browser_typed`.
    BrowserTyped {
        /// Browser tab ID.
        tab: u64,
        /// Page URL where the form was submitted.
        page: String,
        /// Submitted field descriptors and values.
        #[serde(default)]
        fields: Vec<HeldField>,
    },
    /// Report whether a tab still shows a password field after navigation so the core can
    /// decide whether to offer saving a submitted login. See `Core::browser_landed`.
    BrowserLanded {
        /// Browser tab ID.
        tab: u64,
        /// Whether the resulting page still contains a password input.
        asks: bool,
    },
    /// Compute field fill instructions for a chosen login in the browser extension. Returns
    /// [`Reply::PageFills`]. Cross-origin fills require `elsewhere: true`. See
    /// `Core::browser_fill`.
    BrowserFill {
        /// Item ID of the selected login.
        id: String,
        /// Current page URL.
        page: String,
        /// Fillable inputs discovered on the page.
        fields: Vec<PageField>,
        /// Whether the user explicitly confirmed filling a login that does not match this page.
        #[serde(default)]
        elsewhere: bool,
    },
    /// Query or toggle browser integration, immediately updating browser native messaging
    /// manifests. Returns [`Reply::Browser`].
    Browser {
        /// Enable or disable browser integration.
        enabled: Option<bool>,
    },
    /// Ask the host app to trigger biometric/device unlock. Immediately returns current
    /// [`Reply::Status`] without waiting for the prompt. See `Core::ask_device_unlock`.
    AskDeviceUnlock,
    /// Log out and delete local account data.
    Logout,
    /// Shut down the agent.
    Stop,
}

impl Request {
    /// Returns whether this request is permitted on the restricted AutoFill socket (see
    /// [`crate::serve_fills`]).
    pub fn is_for_filling(&self) -> bool {
        matches!(
            self,
            Request::Status
                | Request::Unlock { .. }
                | Request::AskDeviceUnlock
                | Request::FillCandidates { .. }
                | Request::FillCredential { .. }
                | Request::Passkeys { .. }
                | Request::PasskeyAssert { .. }
                | Request::PasskeyHomes { .. }
                | Request::PasskeyCreate { .. }
        )
    }

    /// Returns whether this request is restricted exclusively to the authenticated AutoFill
    /// socket.
    ///
    /// `AskDeviceUnlock` triggers a system biometric prompt in the host app's name, so it is
    /// only accepted on the AutoFill socket where the host can verify the peer's identity.
    ///
    /// Signing in with a passkey and creating one are asked there by the system's own WebAuthn
    /// client, which has checked which website is asking. On the main socket a passkey is used
    /// only through the browser requests, where the core makes that check itself and browser
    /// integration has to be turned on.
    pub fn is_for_filling_only(&self) -> bool {
        matches!(
            self,
            Request::AskDeviceUnlock
                | Request::Passkeys { .. }
                | Request::PasskeyAssert { .. }
                | Request::PasskeyHomes { .. }
                | Request::PasskeyCreate { .. }
        )
    }
}

/// Agent response to a [`Request`].
#[derive(Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum Reply {
    /// Operation succeeded with no payload.
    Done,
    /// Updated vault status.
    Status(Status),
    /// List of item summaries.
    Items(Vec<ItemSummary>),
    /// Full decrypted item.
    Item(Box<Item>),
    /// Single field value.
    Value(String),
    /// Updated item summary.
    Summary(ItemSummary),
    /// Details of a saved attachment.
    Saved(SavedAttachment),
    /// List of Sends.
    Sends(Vec<SendView>),
    /// Single Send view.
    Send(Box<SendView>),
    /// Current SSH agent status.
    SshAgent(SshAgentStatus),
    /// Current settings.
    Settings(Box<Settings>),
    /// Matching AutoFill candidates.
    Candidates(Vec<FillCandidate>),
    /// Decrypted AutoFill credential.
    Credential(FillCredential),
    /// Passkeys that can answer a sign-in request.
    Passkeys(Vec<PasskeyCandidate>),
    /// A passkey's answer to a sign-in request.
    Assertion(PasskeyAssertion),
    /// A newly created passkey.
    PasskeyCreated(PasskeyCreated),
    /// A passkey's answer to a page's sign-in request, with the client data it signed.
    PageAssertion(PageAssertion),
    /// A newly created passkey for a page, with the client data it was made for.
    PageRegistration(PageRegistration),
    /// Matching logins for a browser page and optional immediate auto-fill ID.
    PageLogins(PageLogins),
    /// Per-field fill instructions for a browser page.
    PageFills(Vec<PageFill>),
    /// Whether the submitted form is waiting on navigation outcome (does not reveal vault
    /// contents).
    Waits(bool),
    /// Browser integration status.
    Browser(BrowserStatus),
    /// Request failed with structured error details.
    Failure(Failure),
}

/// Error returned when extracting a typed payload from a [`Reply`].
#[derive(Clone, Debug)]
pub enum NotThat {
    /// The agent returned [`Reply::Failure`].
    Failed(Failure),
    /// The agent returned an unexpected [`Reply`] variant (protocol mismatch).
    Unexpected,
}

/// Generates typed extraction helpers on [`Reply`].
macro_rules! takers {
    ($($(#[$doc:meta])* $name:ident => $variant:ident($carried:ty)),* $(,)?) => {
        impl Reply {
            $(
                $(#[$doc])*
                pub fn $name(self) -> Result<$carried, NotThat> {
                    match self {
                        Reply::$variant(carried) => Ok(carried),
                        Reply::Failure(failure) => Err(NotThat::Failed(failure)),
                        _ => Err(NotThat::Unexpected),
                    }
                }
            )*
        }
    };
}

takers! {
    /// Extracts [`Reply::Status`].
    status => Status(Status),
    /// Extracts [`Reply::Items`].
    items => Items(Vec<ItemSummary>),
    /// Extracts [`Reply::Item`].
    item => Item(Box<Item>),
    /// Extracts [`Reply::Value`].
    value => Value(String),
    /// Extracts [`Reply::Summary`].
    summary => Summary(ItemSummary),
    /// Extracts [`Reply::Saved`].
    saved => Saved(SavedAttachment),
    /// Extracts [`Reply::Sends`].
    sends => Sends(Vec<SendView>),
    /// Extracts [`Reply::Send`].
    send => Send(Box<SendView>),
    /// Extracts [`Reply::SshAgent`].
    ssh_agent => SshAgent(SshAgentStatus),
    /// Extracts [`Reply::Settings`].
    settings => Settings(Box<Settings>),
    /// Extracts [`Reply::Candidates`].
    candidates => Candidates(Vec<FillCandidate>),
    /// Extracts [`Reply::Credential`].
    credential => Credential(FillCredential),
    /// Extracts [`Reply::Passkeys`].
    passkeys => Passkeys(Vec<PasskeyCandidate>),
    /// Extracts [`Reply::Assertion`].
    assertion => Assertion(PasskeyAssertion),
    /// Extracts [`Reply::PasskeyCreated`].
    passkey_created => PasskeyCreated(PasskeyCreated),
    /// Extracts [`Reply::PageAssertion`].
    page_assertion => PageAssertion(PageAssertion),
    /// Extracts [`Reply::PageRegistration`].
    page_registration => PageRegistration(PageRegistration),
    /// Extracts [`Reply::PageLogins`].
    page_logins => PageLogins(PageLogins),
    /// Extracts [`Reply::PageFills`].
    page_fills => PageFills(Vec<PageFill>),
    /// Extracts [`Reply::Waits`].
    waits => Waits(bool),
    /// Extracts [`Reply::Browser`].
    browser => Browser(BrowserStatus),
}

impl Reply {
    /// Expects a successful reply with no payload, or returns the failure.
    pub fn done(self) -> Result<(), NotThat> {
        match self {
            Reply::Failure(failure) => Err(NotThat::Failed(failure)),
            _ => Ok(()),
        }
    }
}

/// Status of browser native messaging integration (see `nw_core::browser`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserStatus {
    /// Whether browser integration is enabled in settings.
    pub enabled: bool,
    /// Whether this profile is the default profile reachable by browsers when they launch `nw`.
    /// Non-default profiles (such as test profiles) do not modify browser manifests.
    pub reachable: bool,
    /// Path to the `nw` binary registered with browsers, if found.
    pub program: Option<String>,
    /// Names of browsers currently registered with a native messaging manifest.
    pub told: Vec<String>,
}

/// Structured error returned by the agent.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Failure {
    /// Machine-readable error category.
    pub code: ErrorCode,
    /// Human-readable error message.
    pub message: String,
    /// Available 2FA providers when `code == ErrorCode::TwoFactorRequired`.
    #[serde(default)]
    pub two_factor_providers: Vec<TwoFactorProvider>,
    /// Matching items when `code == ErrorCode::Ambiguous`.
    #[serde(default)]
    pub candidates: Vec<ItemSummary>,
}

impl Failure {
    /// Creates a failure originating in the agent rather than `nw-core`.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            two_factor_providers: Vec::new(),
            candidates: Vec::new(),
        }
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        let mut failure = Failure::new(error.code(), error.to_string());
        match error {
            Error::TwoFactorRequired(providers) => failure.two_factor_providers = providers,
            Error::Ambiguous { candidates, .. } => failure.candidates = candidates,
            _ => {}
        }
        failure
    }
}

impl From<Failure> for Reply {
    fn from(failure: Failure) -> Self {
        Reply::Failure(failure)
    }
}
