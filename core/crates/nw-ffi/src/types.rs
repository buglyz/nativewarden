//! C-visible structs and enums exported in `nativewarden.h`. Opaque pointer types (`NwApp`,
//! `NwSnapshot`, `NwDraft`) are defined in `lib.rs`.

use std::ffi::{c_char, c_void};

/// Configuration passed to `nw_app_new`. Zero-initialize and populate any needed fields.
#[repr(C)]
pub struct NwAppOptions {
    /// Directory for storing local vault and settings files, or null for the platform default.
    pub data_dir: *const c_char,
    /// Whether this process hosts the local agent for the `nw` CLI so both share one unlocked
    /// vault. If a standalone background agent is running, it is asked to stop.
    pub host_agent: bool,
    /// Callback invoked with `context` whenever UI state changes. May be null.
    pub on_change: Option<extern "C" fn(context: *mut c_void)>,
    /// Schedules `function(argument)` on the shell's UI thread and returns without blocking. If
    /// null, `on_change` is invoked directly from core worker threads.
    pub dispatch: Option<
        extern "C" fn(
            context: *mut c_void,
            function: extern "C" fn(*mut c_void),
            argument: *mut c_void,
        ),
    >,
    /// Opaque user pointer passed to `on_change` and `dispatch`. Must remain valid until
    /// `nw_app_free` returns; any callbacks already queued via `dispatch` are the shell's
    /// responsibility to drain or drop.
    pub context: *mut c_void,
}

/// Top-level application screen to display.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwScreen {
    /// No account is logged in: show the login screen (server, email, and master password).
    LoggedOut = 0,
    /// An account is logged in but locked: show the unlock screen.
    Locked = 1,
    /// The vault is unlocked: show the vault browser.
    Unlocked = 2,
}

/// Current background operation in progress.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwActivity {
    /// No background operation in progress.
    Idle = 0,
    /// Logging in to the server.
    LoggingIn = 1,
    /// Unlocking the vault.
    Unlocking = 2,
    /// Syncing the vault from the server.
    Syncing = 3,
    /// Saving changes to the server.
    Saving = 4,
    /// Downloading and decrypting an attachment.
    Downloading = 5,
    /// Verifying the master password for a reprompt.
    Verifying = 6,
}

/// Section heading grouping related item fields in detail and editor views.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwFieldGroup {
    /// Primary fields (displayed without a section heading).
    Main = 0,
    /// Login website URLs.
    Websites = 1,
    /// Identity government ID numbers (SSN, passport, license).
    Identification = 2,
    /// Identity contact information (email, phone).
    Contact = 3,
    /// Identity street address fields.
    Address = 4,
    /// User-defined custom fields.
    Custom = 5,
    /// Notes field.
    Notes = 6,
    /// Send sharing options (expiration, deletion, access limits, password).
    Sharing = 7,
}

/// Editor input control type for a draft field. See `nw_draft_field_control`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwControl {
    /// Single-line text input.
    Text = 0,
    /// Single-line masked password input.
    Secret = 1,
    /// Multi-line text editor.
    Lines = 2,
    /// Multi-line secret editor, hidden until revealed.
    SecretLines = 3,
    /// Dropdown picker populated from `nw_draft_field_choice`, allowing an empty choice unless
    /// `nw_draft_field_required` is true.
    Choice = 4,
    /// Checkbox/toggle stored as `"true"` or `"false"`.
    YesOrNo = 5,
    /// File picker whose value is the selected local file path.
    File = 6,
    /// Read-only derived value (displayed, not directly editable).
    Shown = 7,
}

/// Optional item metadata sections present in some drafts. See `nw_draft_has`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwDraftPart {
    /// Folder assignment.
    Folder = 0,
    /// Favorite toggle.
    Favorite = 1,
    /// Master password reprompt toggle.
    Reprompt = 2,
}

/// Logical grouping of sidebar navigation places. See `nw_snapshot_place_section`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwPlaceSection {
    /// All Items and Favorites (shown at the top with no section heading).
    Everything = 0,
    /// Built-in item types (Logins, Cards, Identities, Secure Notes, SSH Keys).
    Kinds = 1,
    /// User folders and No Folder.
    Folders = 2,
    /// Organization collections.
    Collections = 3,
    /// Separate views outside the main vault (Sends and Trash).
    Apart = 4,
}

/// Reason the item list is empty. See `nw_snapshot_items_empty`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwEmptiness {
    /// The list is not empty, or no vault is open.
    No = 0,
    /// The current scope contains no items.
    NothingThere = 1,
    /// No items in the current scope match the search query.
    NothingFound = 2,
}

/// Status bar state for the vault. See `nw_snapshot_status`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwStatusLine {
    /// Nothing to display.
    Nothing = 0,
    /// Show the current activity (`nw_snapshot_activity`).
    Busy = 1,
    /// Show the last error (`nw_snapshot_problem`).
    Problem = 2,
    /// Show the last sync timestamp (`nw_snapshot_last_sync`).
    Synced = 3,
}

/// Value representation kind for a setting. See `nw_setting_kind`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwSettingKind {
    /// Boolean flag: 1 (enabled) or 0 (disabled).
    YesOrNo = 0,
    /// Duration in seconds (0 means never).
    Duration = 1,
    /// Character count.
    Count = 2,
    /// SSH agent confirmation policy (`NwSshAsk`).
    SshAsk = 3,
}

/// Approval policy for `NW_SETTING_SSH_AGENT_ASK`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwSshAsk {
    /// Prompt on every signing request.
    Always = 0,
    /// Prompt once per key until the vault locks.
    UntilLocked = 1,
    /// Never prompt while the vault is unlocked.
    Never = 2,
}

/// User-configurable application settings. Values are integers (seconds with 0 = never, counts,
/// enum discriminants, or 0/1 booleans); check `nw_setting_kind`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwSetting {
    /// Auto-lock timeout after inactivity, in seconds (0 = never).
    LockTimeout = 0,
    /// Background sync interval, in seconds (0 = manual sync only).
    SyncInterval = 1,
    /// Delay before clearing copied secrets from the clipboard, in seconds (0 = never).
    ClearClipboard = 2,
    /// Fetch and display website favicons (0 or 1).
    WebsiteIcons = 3,
    /// Enable the built-in SSH agent for `ssh` and `git` (0 or 1).
    SshAgent = 4,
    /// SSH agent signing approval policy (`NwSshAsk`: 0 = always, 1 = until locked, 2 = never).
    SshAgentAsk = 5,
    /// Password generator length in characters.
    GeneratorLength = 6,
    /// Include lowercase letters in generated passwords (0 or 1). At least one character class
    /// must remain enabled.
    GeneratorLowercase = 7,
    /// Include uppercase letters in generated passwords (0 or 1).
    GeneratorUppercase = 8,
    /// Include digits in generated passwords (0 or 1).
    GeneratorDigits = 9,
    /// Include symbols in generated passwords (0 or 1).
    GeneratorSymbols = 10,
    /// Exclude visually ambiguous characters (`l`, `I`, `O`, `1`, `0`) from generated passwords
    /// (0 or 1).
    GeneratorAvoidAmbiguous = 11,
    /// Show a menu bar / system tray icon so the app stays accessible with no window open
    /// (0 or 1).
    StatusIcon = 12,
    /// Lock the vault on sleep, screen lock, or user switch reported via `nw_app_note_away`
    /// (0 or 1).
    LockWhenAway = 13,
    /// Enable Auto-Type into other application windows (0 or 1). See `nw_app_type_selected`
    /// and `nw_app_type_into`. On by default on Windows.
    Autotype = 14,
    /// Enable browser extension integration and native messaging registration (0 or 1). See
    /// `browser/README.md`.
    Browser = 15,
    /// Auto-fill immediately when the browser extension finds a single matching login (0 or 1).
    /// Only applies while `NW_SETTING_BROWSER` is enabled.
    BrowserFillsAtOnce = 16,
    /// Check for new versions in the background (0 or 1). Only builds that update themselves
    /// show and use it; readable before the vault is unlocked. See `nw_update_list_read`.
    UpdateChecks = 17,
    /// Start Auto-Type with the global shortcut `nw_app_typing_shortcut` while
    /// `NW_SETTING_AUTOTYPE` is on (0 or 1). Turning Auto-Type on turns this on too; listen for
    /// the shortcut while `nw_app_uses_typing_shortcut`. Readable before the vault is unlocked.
    AutotypeByShortcut = 18,
}

/// Action to perform with an offered TOTP verification code. See `nw_app_take_code`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwCodeUse {
    /// Type the code at the cursor in the frontmost application.
    Type = 0,
    /// Copy the code to the clipboard.
    Copy = 1,
}

/// Type of save action offered for credentials submitted in a browser. See
/// `nw_snapshot_save_kind`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwSaveKind {
    /// No save offer is active.
    None = 0,
    /// Create a new login item.
    New = 1,
    /// Update the password of an existing login item.
    Update = 2,
}

/// Credential type requested by an AutoFill client. See `nw_filler_credential`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwFillWanted {
    /// Username and password.
    Password = 0,
    /// TOTP verification code.
    Code = 1,
}

/// Current stage of an auto-type session. See `nw_snapshot_typing_stage`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwTypingStage {
    /// No auto-type session is active.
    None = 0,
    /// Vault is locked; waiting for the user to unlock.
    Unlock = 1,
    /// Prompting the user to choose a login.
    Choose = 2,
    /// Prompting for the master password for a reprompt-protected login.
    Password = 3,
    /// Ready to type fields one at a time (`nw_snapshot_typing_field_count` /
    /// `nw_app_take_typing`).
    Fields = 4,
    /// Target window cannot receive simulated keystrokes.
    Unreachable = 5,
    /// A login chosen in the app waits for the window to type it into (`nw_app_type_selected`,
    /// `nw_app_typing_target`).
    Target = 6,
}

/// Security caution explaining why auto-type requires manual login selection. See
/// `nw_snapshot_typing_caution`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwTypingCaution {
    /// No special window caution.
    None = 0,
    /// Target window is a web browser whose window title cannot reliably identify the page URL.
    Browser = 1,
}

/// Kind of field available to type during an auto-type session. See
/// `nw_snapshot_typing_field_kind`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwTypedField {
    /// Login username.
    Username = 0,
    /// Login password.
    Password = 1,
    /// Current TOTP verification code.
    Code = 2,
    /// Custom field, identified by `nw_snapshot_typing_field_label`.
    Custom = 3,
}

/// Inferred purpose of an SSH agent signing request, parsed from the request payload as an
/// informational hint (not a cryptographic guarantee).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwSshUse {
    /// Unrecognized signing payload.
    Unknown = 0,
    /// SSH server login (`nw_snapshot_ssh_request_use_detail` holds the remote username).
    Login = 1,
    /// Git commit or tag signature.
    Git = 2,
    /// Generic SSH signature (`nw_snapshot_ssh_request_use_detail` holds the namespace).
    Signature = 3,
}

/// Component of global SSH agent setup instructions. See `nw_app_ssh_setup`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwSshSetup {
    /// Agent socket path (Unix) or named pipe path (Windows).
    Address = 0,
    /// Shell export command configuring `SSH_AUTH_SOCK`.
    Shell = 1,
    /// `~/.ssh/config` block configuring `IdentityAgent` for all hosts.
    Config = 2,
}

/// Component of per-host SSH key setup instructions. See `nw_app_ssh_host_setup`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwSshHostSetup {
    /// Suggested filename for the public key under `~/.ssh`.
    FileName = 0,
    /// Public key file contents (OpenSSH format, single line).
    PublicKey = 1,
    /// `~/.ssh/config` block using `example.com` as a placeholder host.
    Config = 2,
    /// Resolved `~/.ssh` directory path for default save location, or null if home directory is
    /// unavailable.
    Folder = 3,
}

/// Prompt mode for a pending SSH signing request. See `nw_snapshot_ssh_question`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwSshQuestion {
    /// No prompt needed right now.
    None = 0,
    /// Prompt via device biometrics and report the result to `nw_app_device_answered`.
    Device = 1,
    /// Show a text confirmation dialog and report the result to `nw_app_answer_ssh_request`.
    Words = 2,
}

/// Outcome of a device biometric verification prompt. See `nw_app_device_answered`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwDeviceAnswer {
    /// User verified successfully (accompanied by the device secret when unlocking).
    Proved = 0,
    /// User canceled the prompt.
    Declined = 1,
    /// Verification was attempted and failed.
    Failed = 2,
    /// Device biometrics are currently unavailable.
    Unavailable = 3,
}

/// Protected action on the selected item that may require a master password reprompt. Pass to
/// `nw_app_ready_for` before performing the action.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwWanted {
    /// Reveal a field value.
    ShowField = 0,
    /// Copy a field value.
    CopyField = 1,
    /// Reveal a historical password.
    ShowPastPassword = 2,
    /// Copy a historical password.
    CopyPastPassword = 3,
    /// Download and save an attachment.
    SaveAttachment = 4,
    /// Remove an attachment.
    RemoveAttachment = 5,
    /// Open the item editor.
    Editor = 6,
    /// Move the item to the trash.
    Trash = 7,
    /// Permanently delete the item.
    Delete = 8,
    /// Type the login into another app (`nw_app_type_selected`).
    TypeIntoApp = 9,
}

/// A picture of the area of the screen that the user selected, for `nw_app_draft_scan_totp`.
#[repr(C)]
pub struct NwPicture {
    /// The pixels, four bytes each: blue, green, red, and alpha, in that order (alpha is
    /// ignored). Rows run from the top of the area down, each starting `stride` bytes after the
    /// one before it, so `stride * (height - 1) + 4 * width` bytes are read.
    pub pixels: *const u8,
    /// How many pixels a row has.
    pub width: usize,
    /// How many rows there are.
    pub height: usize,
    /// How many bytes there are from the start of one row to the start of the next: at least
    /// `4 * width`, and more where rows are padded.
    pub stride: usize,
}

/// Value generator action available for a draft field. See `nw_draft_field_makes`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwMakes {
    /// No generator available.
    Nothing = 0,
    /// Password generator (`nw_app_draft_generate_password`).
    Password = 1,
    /// SSH key pair generator (`nw_app_draft_generate_ssh_key`).
    SshKey = 2,
}

/// Destructive action awaiting explicit user confirmation. See `nw_snapshot_confirm`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwConfirm {
    /// No confirmation pending.
    None = 0,
    /// Log out and erase local account data.
    LogOut = 1,
    /// Permanently delete the selected item.
    DeleteItem = 2,
    /// Permanently delete the selected Send.
    DeleteSend = 3,
    /// Permanently remove an attachment from the selected item.
    RemoveAttachment = 4,
    /// Delete a folder (items inside remain in the vault).
    DeleteFolder = 5,
    /// Close the editor and discard unsaved changes.
    DiscardEdits = 6,
}

/// One-time informational notice for the user. See `nw_snapshot_notice`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwNotice {
    /// No notice pending.
    None = 0,
    /// `settings.json` failed integrity verification on unlock and was reset to defaults.
    SettingsReset = 1,
}

/// State of a master password reprompt dialog for the selected item. See
/// `nw_snapshot_password_ask`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwPasswordAsk {
    /// No reprompt active.
    None = 0,
    /// Prompt the user for their master password.
    Wanted = 1,
    /// The entered password was incorrect; prompt again with an error indicator.
    Wrong = 2,
    /// Verifying the entered password in the background.
    Checking = 3,
}

/// Active filter scope for the item list.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwScope {
    /// All non-trashed vault items.
    All = 0,
    /// Favorite items.
    Favorites = 1,
    /// Trashed items.
    Trash = 2,
    /// Items of a specific kind (`nw_snapshot_scope_kind`).
    Kind = 3,
    /// Items in a specific folder (`nw_snapshot_scope_folder`).
    Folder = 4,
    /// Items not assigned to any folder.
    NoFolder = 5,
    /// Bitwarden Sends, shown and edited through the same list/detail/draft APIs.
    Sends = 6,
    /// Items in a specific organization collection (`nw_snapshot_scope_collection`).
    Collection = 7,
}

/// Active editor mode.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwEditing {
    /// Editor is closed.
    None = 0,
    /// Editing the selected existing item or Send.
    Item = 1,
    /// Creating a new item or Send.
    NewItem = 2,
}

/// Error code reported by the core.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwProblem {
    /// No error.
    None = 0,
    /// No account is logged in.
    NotLoggedIn = 1,
    /// The vault is locked.
    Locked = 2,
    /// Invalid email address or master password.
    InvalidCredentials = 3,
    /// Master password did not unlock the vault or failed verification.
    WrongPassword = 4,
    /// A two-step login code is required.
    TwoFactorRequired = 5,
    /// An emailed new-device verification code is required.
    DeviceVerificationRequired = 6,
    /// The server session expired; log in again.
    SessionExpired = 7,
    /// Requested item, folder, or attachment was not found.
    NotFound = 8,
    /// Multiple items matched where one was expected.
    Ambiguous = 9,
    /// Requested field does not exist on the item.
    NoSuchField = 10,
    /// Network or IPC connection failed.
    Network = 11,
    /// Server returned an error response.
    Server = 12,
    /// Feature or account configuration is not supported by this client.
    Unsupported = 13,
    /// Invalid input or action not permitted in the current state.
    InvalidInput = 14,
    /// Internal client or local system error.
    Internal = 15,
    /// Server rejected the two-step or device verification code.
    InvalidCode = 16,
    /// Master password reprompt is required and was not provided.
    PasswordRequired = 17,
}

/// Active login challenge requested by the server.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwChallenge {
    /// No challenge pending.
    None = 0,
    /// Two-step login verification. See `nw_snapshot_two_factor_count`.
    TwoFactor = 1,
    /// New-device verification code sent via email.
    DeviceVerification = 2,
}

/// Two-step login provider. Discriminants match the Bitwarden protocol wire IDs accepted by
/// `nw_two_factor_can_complete`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwTwoFactorProvider {
    /// Authenticator app (TOTP).
    Authenticator = 0,
    /// Verification code sent by email (`nw_app_request_email_code`).
    Email = 1,
    /// Duo (not supported).
    Duo = 2,
    /// YubiKey OTP.
    Yubikey = 3,
    /// Organization Duo (not supported).
    OrganizationDuo = 6,
    /// WebAuthn / FIDO2 security key (not supported).
    WebAuthn = 7,
    /// Unknown provider.
    Other = 255,
}

/// Vault item or Send type.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwItemKind {
    /// Website or app login.
    Login = 0,
    /// Secure note.
    SecureNote = 1,
    /// Payment card.
    Card = 2,
    /// Personal identity.
    Identity = 3,
    /// SSH key pair.
    SshKey = 4,
    /// Unknown vault item type.
    Other = 5,
    /// Text Send.
    TextSend = 6,
    /// File Send.
    FileSend = 7,
    /// Unknown Send type.
    OtherSend = 8,
}

/// Semantic role of an item or Send field. Shells provide localized labels for built-in roles;
/// custom fields carry their own label via `nw_snapshot_detail_field_label`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum NwFieldRole {
    Username = 0,
    Password = 1,
    /// Authenticator (TOTP) field. Revealing returns the current code; editing exposes the key.
    Totp = 2,
    Uri = 3,
    Notes = 4,
    CardholderName = 5,
    CardBrand = 6,
    CardNumber = 7,
    CardExpiryMonth = 8,
    CardExpiryYear = 9,
    CardSecurityCode = 10,
    IdentityTitle = 11,
    IdentityFirstName = 12,
    IdentityMiddleName = 13,
    IdentityLastName = 14,
    IdentityUsername = 15,
    IdentityCompany = 16,
    IdentitySsn = 17,
    IdentityPassportNumber = 18,
    IdentityLicenseNumber = 19,
    IdentityEmail = 20,
    IdentityPhone = 21,
    IdentityAddress1 = 22,
    IdentityAddress2 = 23,
    IdentityAddress3 = 24,
    IdentityCity = 25,
    IdentityState = 26,
    IdentityPostalCode = 27,
    IdentityCountry = 28,
    SshPublicKey = 29,
    SshFingerprint = 30,
    SshPrivateKey = 31,
    /// User-defined text or hidden custom field.
    Custom = 32,
    /// User-defined boolean custom field (`"true"` or `"false"`).
    CustomBoolean = 33,
    /// Text shared by a Send. Concealed if marked hidden by default (`nw_app_draft_set_concealed`).
    SendText = 34,
    /// Filename shared by a File Send (local file path while creating a new Send).
    SendFile = 35,
    /// Shareable URL for a Send (always concealed; reveal via `nw_app_reveal`).
    SendLink = 36,
    /// Send deletion date: Unix timestamp when viewing; duration in seconds from now when editing
    /// (empty leaves it unchanged).
    SendDeletion = 37,
    /// Send expiration date: Unix timestamp when viewing; duration in seconds or `"never"` when
    /// editing.
    SendExpiration = 38,
    /// Number of times a Send has been accessed.
    SendAccessCount = 39,
    /// Maximum allowed access count for a Send.
    SendMaxAccessCount = 40,
    /// `"true"` when viewing a password-protected Send; password input when setting a password in
    /// the editor.
    SendPassword = 41,
    /// Hide sender email address on a Send (`"true"` or `"false"`).
    SendHideEmail = 42,
    /// Disable access to a Send (`"true"` or `"false"`).
    SendDisabled = 43,
    /// User-defined custom field linked to a built-in item field. Its value is the Bitwarden
    /// linked-field ID; map it with `nw_linked_field_role`.
    CustomLinked = 44,
    /// The login's passkey. When viewing, its value is when the passkey was created (Unix epoch
    /// seconds, `NW_VALUE_KIND_MOMENT`); in the editor it is the website the passkey signs in
    /// to, shown read-only, and the field can only be removed. The passkey's private key is in
    /// neither.
    Passkey = 45,
}

/// UI command whose availability and visibility are controlled by `nw_snapshot_can` and
/// `nw_snapshot_offers`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwCommand {
    /// Sync the vault.
    Sync = 0,
    /// Lock the vault.
    Lock = 1,
    /// Log out of the account.
    LogOut = 2,
    /// Focus the search field.
    Find = 3,
    /// Change the active sidebar scope.
    ChoosePlace = 4,
    /// Create a new vault item.
    NewItem = 5,
    /// Create a new folder.
    NewFolder = 6,
    /// Create a new Send.
    NewSend = 7,
    /// Rename the currently viewed folder.
    RenameFolder = 8,
    /// Delete the currently viewed folder.
    DeleteFolder = 9,
    /// Edit the selected item or Send.
    Edit = 10,
    /// Save the active draft.
    Save = 11,
    /// Toggle favorite status on the selected item.
    ToggleFavorite = 12,
    /// Attach a file to the selected item.
    AttachFile = 13,
    /// Move the selected item to the trash.
    MoveToTrash = 14,
    /// Restore the selected item from the trash.
    Restore = 15,
    /// Permanently delete the selected trashed item or Send.
    Delete = 16,
    /// Copy the selected Send's link.
    CopySendLink = 17,
    /// Remove password protection from the selected Send.
    RemoveSendPassword = 18,
    /// Copy the selected item's username.
    CopyUsername = 19,
    /// Copy the selected item's password.
    CopyPassword = 20,
    /// Copy the selected item's TOTP verification code.
    CopyCode = 21,
    /// Download and save an attachment on the selected item.
    SaveAttachment = 22,
    /// Remove an attachment from the selected item.
    RemoveAttachment = 23,
    /// Show per-host SSH setup instructions (`nw_app_ssh_host_setup`).
    SetUpSsh = 24,
    /// Modify settings (`nw_app_set_setting`) or disable device unlock. Only available while the
    /// vault is unlocked.
    ChangeSettings = 25,
    /// Clear the current item selection (`nw_app_select(app, NULL)`). Enabled when an item is
    /// selected and the editor is closed (typically bound to Escape).
    Deselect = 26,
    /// Type the selected login into the window the person goes to next: call `nw_app_ready_for`
    /// with `NW_WANTED_TYPE_INTO_APP`, then `nw_app_type_selected`. Offered for a login Auto-Type
    /// can type while `NW_SETTING_AUTOTYPE` is on.
    TypeIntoApp = 27,
}

/// Formatting kind for a detail field's string value.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwValueKind {
    /// Plain text, displayed verbatim.
    Text = 0,
    /// Boolean (`"true"` or `"false"`).
    YesOrNo = 1,
    /// Unix timestamp in seconds since 1970.
    Moment = 2,
    /// Numeric count.
    Count = 3,
    /// Calendar month number (`"1"`–`"12"`).
    Month = 4,
    /// Linked built-in field ID; map to a role with `nw_linked_field_role`.
    StandsFor = 5,
}

/// Character class for password syntax highlighting. See `nw_character_kind`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwCharacterKind {
    /// Any alphabetic letter or space.
    Letter = 0,
    /// Numeric digit.
    Digit = 1,
    /// Punctuation or symbol.
    Other = 2,
}

/// URI matching strategy for a login address during autofill. See `nw_filler_candidates`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwUriMatch {
    /// Use the default matching strategy.
    Default = 0,
    /// Match by registrable base domain.
    Domain = 1,
    /// Match by exact hostname and port.
    Host = 2,
    /// Match URLs starting with this prefix.
    StartsWith = 3,
    /// Match exact URLs only.
    Exact = 4,
    /// Match using a regular expression.
    RegularExpression = 5,
    /// Never auto-match this URI.
    Never = 6,
}
