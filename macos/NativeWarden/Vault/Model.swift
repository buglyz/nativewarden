import Foundation

// Swift value types mirroring state snapshots produced by the Rust core.
// All business and presentation rules live in the core; these types simply carry its output.

/// Top-level screen state.
enum Screen: Equatable, Sendable {
    /// No account is logged in.
    case loggedOut
    /// An account is logged in, but the vault is locked.
    case locked
    /// The vault is unlocked.
    case unlocked
}

/// Current background activity in the core.
enum Activity: Equatable, Sendable {
    case idle
    case loggingIn
    case unlocking
    case syncing
    /// Sending a vault or Send update to the server.
    case saving
    /// Downloading an attachment from the server to disk.
    case downloading
    /// Verifying the master password for an item reprompt.
    case verifying
}

/// User-configurable setting stored in the core. Values are encoded as `UInt64` (seconds where
/// `0` means never, counts, enum values, or `1`/`0` for booleans).
enum Setting: CaseIterable, Sendable {
    /// Inactivity timeout before automatically locking the vault.
    case lockTimeout
    /// Whether to lock the vault on sleep, screen lock, or fast user switching.
    case lockWhenAway
    /// Maximum age of the cached vault before automatically syncing again.
    case syncInterval
    /// Delay before clearing copied secrets from the clipboard.
    case clearClipboard
    /// Whether to fetch and display website icons for login items.
    case websiteIcons
    /// Whether the built-in SSH agent is enabled for `ssh` and `git`.
    case sshAgent
    /// Confirmation policy for SSH agent signing requests (encoded `SshAsk`).
    case sshAgentAsk
    /// Character length for generated passwords.
    case generatorLength
    /// Character classes included in generated passwords (at least one must remain enabled).
    case generatorLowercase
    case generatorUppercase
    case generatorDigits
    case generatorSymbols
    /// Whether generated passwords exclude visually similar characters (`l`, `I`, `O`, `1`, `0`).
    case generatorAvoidAmbiguous
    /// Whether NativeWarden shows a menu bar status icon to stay accessible without an open window.
    case statusIcon
    /// Whether Auto-Type is on: typing logins into other apps.
    case autotype
    /// Whether Auto-Type starts with its global shortcut (`Core.typingShortcut`) while it is on.
    /// Turning Auto-Type on turns this on too; see `Core.usesTypingShortcut`.
    case autotypeByShortcut
    /// Whether native messaging is registered for supported browsers and the extension is allowed
    /// to request logins.
    case browser
    /// Whether the browser extension auto-fills immediately when exactly one login matches the
    /// active page.
    case browserFillsAtOnce
    /// Whether builds that update themselves check for new versions on their own.
    case updateChecks
}

/// Confirmation policy for SSH agent signing requests.
enum SshAsk: Equatable, Sendable {
    case always
    /// Prompt once per key after each vault unlock.
    case untilLocked
    case never
}

/// Value representation for a `Setting`, provided by the core.
enum SettingKind: Equatable, Sendable {
    case yesOrNo
    /// Duration in seconds (`0` means never / manual).
    case duration
    /// Character count.
    case count
    /// Encoded `SshAsk` policy.
    case sshAsk
}

/// Intended operation parsed from an SSH signing request payload (informational hint from the
/// requesting client, not cryptographically verified).
enum SshUse: Equatable, Sendable {
    /// Authenticating to an SSH server as `user`.
    case login(user: String)
    /// Signing a git commit or tag.
    case git
    /// Signing arbitrary data under a custom `ssh-keygen` namespace.
    case signature(namespace: String)
    /// Unrecognized signing payload.
    case unknown
}

/// An action on the selected item that may require master password reprompt before executing.
/// See `Core.isReady(for:)` and `Core.takeGranted()`.
enum Wanted: Equatable, Sendable {
    /// Reveal a concealed field at the given index.
    case showField(Int)
    /// Copy a field at the given index.
    case copyField(Int)
    /// Reveal a password history entry at the given index.
    case showPastPassword(Int)
    /// Copy a password history entry at the given index.
    case copyPastPassword(Int)
    /// Download an attachment at the given index.
    case saveAttachment(Int)
    /// Remove an attachment at the given index.
    case removeAttachment(Int)
    /// Open the item editor.
    case editor
    /// Move the item to Trash.
    case trash
    /// Permanently delete the item or Send.
    case delete
    /// Type the login into another app (`Core.typeSelected()`).
    case typeIntoApp
}

/// Active master password reprompt state for the selected item.
struct PasswordAsk: Equatable, Sendable {
    /// Name of the protected item.
    let itemName: String
    /// Whether the previously submitted password was incorrect.
    let wasWrong: Bool
    /// Whether a submitted password is currently being verified.
    let isBeingChecked: Bool
}

/// How the pending SSH key signing request should be presented to the user.
enum SshQuestion: Equatable, Sendable {
    /// Do not prompt right now.
    case none
    /// Prompt using biometric/device authentication (Touch ID or Apple Watch).
    case device
    /// Prompt using a confirmation dialog.
    case words
}

/// Outcome of a biometric/device authentication attempt reported back to the core.
enum DeviceAnswer: Equatable, Sendable {
    /// Authentication succeeded and produced the device secret.
    case proved
    /// User canceled the prompt.
    case declined
    /// Authentication was attempted and failed.
    case failed
    /// Device authentication is unavailable right now.
    case unavailable
}

/// Pending SSH agent signing request waiting for unlock or user approval.
struct SshRequest: Equatable, Sendable {
    /// Request identifier used when calling `Core.answer(sshRequest:allow:)`.
    let id: UInt64
    /// Vault item ID and display name of the requested SSH key.
    let itemID: String
    let keyName: String
    /// Key fingerprint in `ssh-keygen -l` format.
    let fingerprint: String
    let use: SshUse
    /// Peer process name and parent process name, if available (informational hint only).
    let process: String?
    let parent: String?
    /// Whether the request arrived over a forwarded SSH agent connection.
    let isForwarded: Bool
    /// Whether user approval is required (if `false`, the request is only waiting for unlock).
    let needsApproval: Bool
    /// Whether explicit dialog approval is required instead of biometric approval.
    let inWords: Bool
    /// Whether unlocking the vault will still be followed by an approval prompt (used to adjust
    /// the lock screen message while an SSH request is pending).
    let asksAfterUnlock: Bool
}

/// Configuration snippets for pointing `ssh` at NativeWarden's SSH agent.
struct SshSetup: Equatable, Sendable {
    /// Agent Unix socket path.
    let address: String
    /// Shell command setting `SSH_AUTH_SOCK`.
    let shell: String
    /// Global `~/.ssh/config` `IdentityAgent` snippet.
    let config: String
}

/// Per-host SSH configuration for using a single vault key exclusively with one server.
struct SshHostSetup: Equatable, Sendable {
    /// Suggested filename for the exported public key in `~/.ssh`.
    let fileName: String
    /// Suggested destination directory (`~/.ssh`), if available.
    let folder: URL?
    /// Public key contents to save.
    let publicKey: String
    /// `~/.ssh/config` snippet using `example.com` as a placeholder host.
    let config: String
}

/// Vault filter scope selected in the sidebar.
enum Scope: Hashable, Sendable {
    /// All active (non-trashed) vault items.
    case all
    case favorites
    case trash
    /// Items of a specific `ItemKind`.
    case kind(ItemKind)
    /// Items in the named folder.
    case folder(String)
    /// Items not assigned to any folder.
    case noFolder
    /// Account Sends (shared text or file links).
    case sends
    /// Items belonging to an organization collection, identified by collection ID.
    case collection(String)
}

/// Sidebar entry representing a navigable vault scope.
struct Place: Equatable, Sendable {
    /// Index in `Snapshot.places`, passed to `Core.choosePlace(_:)`.
    let index: Int
    /// Underlying scope used to determine localized labels and icons.
    let scope: Scope
    /// Total item count in this scope, independent of the active search query.
    let count: Int
    /// Collection display name (nil for scopes whose names come from the app).
    let name: String?
    /// Sidebar section this entry belongs to.
    let section: PlaceSection

    /// Display title for this sidebar entry.
    var label: String { name ?? scope.label }
}

/// Reason why the item list is currently empty.
enum Emptiness: Equatable, Sendable {
    /// The selected scope contains no items.
    case nothingThere
    /// No items in the selected scope match the active search query.
    case nothingFound
}

/// Logical grouping for sidebar entries.
enum PlaceSection: Equatable, Sendable {
    /// Top section: All Items and Favorites.
    case everything
    case kinds, folders, collections
    /// Bottom section: Sends and Trash.
    case apart
}

/// Whether the editor is modifying an existing item or creating a new one.
enum Editing: Equatable, Sendable {
    /// Editing the currently selected item or Send.
    case item
    /// Creating a new item or Send.
    case newItem
}

/// Error reported by the core when a command fails.
struct Problem: Equatable, Sendable {
    enum Kind: Equatable, Sendable {
        case notLoggedIn
        case locked
        case invalidCredentials
        case wrongPassword
        case twoFactorRequired
        case deviceVerificationRequired
        /// Server rejected a two-step login or device verification code.
        case invalidCode
        case sessionExpired
        case notFound
        case ambiguous
        case noSuchField
        case network
        case server
        case unsupported
        case invalidInput
        case `internal`
    }

    let kind: Kind
    /// Optional extra detail from the core or server (for example, a server error message).
    let detail: String?
}

/// Determines which message takes priority in the single-line vault status bar.
enum StatusLine: Equatable, Sendable {
    case nothing
    /// Active background operation.
    case busy
    /// Error from the last command.
    case problem
    /// Timestamp of the last successful sync.
    case synced
}

/// Supported and known Bitwarden two-step login providers.
enum TwoFactorProvider: Equatable, Sendable {
    case authenticator
    case email
    case duo
    case yubiKey
    case organizationDuo
    case webAuthn
    case other
}

/// Additional verification step required by the server during login.
enum Challenge: Equatable, Sendable {
    /// Two-step login with one or more available providers.
    case twoFactor([TwoFactorProvider])
    /// New-device verification code emailed by the server.
    case deviceVerification
}

/// Core-managed login form state (server URL, HTTP warning confirmation, and challenge controls).
struct LoginForm: Equatable, Sendable {
    /// Server URL currently entered in the login form.
    var server: String
    /// Whether to warn that logging in to this URL will send credentials over plain HTTP.
    var warnsUnencrypted: Bool
    /// Whether the user has confirmed allowing an unencrypted HTTP login.
    var allowsUnencrypted: Bool
    /// Index of the selected two-step provider in the current challenge.
    var chosenMethod: Int
    /// Whether multiple two-step methods are available to choose from.
    var offersMethods: Bool
    /// Whether to offer a button to email a verification code.
    var offersEmailCode: Bool
    /// Whether the selected challenge method accepts an entered code.
    var takesCode: Bool
}

/// Type of a vault item or Send.
enum ItemKind: Hashable, Sendable {
    case login
    case secureNote
    case card
    case identity
    case sshKey
    case other
    /// Text Send.
    case textSend
    /// File Send.
    case fileSend
    /// Unrecognized Send type.
    case otherSend

    /// Whether this entry is a Bitwarden Send rather than a vault cipher.
    var isSend: Bool {
        switch self {
        case .textSend, .fileSend, .otherSend: true
        default: false
        }
    }
}

/// Summary row shown in the vault item list.
struct ItemRow: Equatable, Sendable {
    let id: String
    let name: String
    /// Secondary line (typically the username for logins). May be empty.
    let subtitle: String
    let kind: ItemKind
    let isFavorite: Bool
    /// Website hostname for fetching an icon via `Core.icon(host:)`, or `nil` for the fallback symbol.
    let icon: String?
}

/// URI match detection rule for a login's website entry.
enum UriMatch: Equatable, Sendable, CaseIterable {
    /// Use the account's default match detection rule.
    case `default`
    case domain
    case host
    case startsWith
    case exact
    case regularExpression
    case never
}

/// Semantic role of an item or Send field.
enum FieldRole: Equatable, Sendable {
    case username
    case password
    /// Time-based one-time password (TOTP) verification code / authenticator key.
    case totp
    case uri
    case notes
    case cardholderName
    case cardBrand
    case cardNumber
    case cardExpiryMonth
    case cardExpiryYear
    case cardSecurityCode
    case identityTitle
    case identityFirstName
    case identityMiddleName
    case identityLastName
    case identityUsername
    case identityCompany
    case identitySSN
    case identityPassportNumber
    case identityLicenseNumber
    case identityEmail
    case identityPhone
    case identityAddress1
    case identityAddress2
    case identityAddress3
    case identityCity
    case identityState
    case identityPostalCode
    case identityCountry
    case sshPublicKey
    case sshFingerprint
    case sshPrivateKey
    /// User-defined custom text or hidden field.
    case custom
    /// User-defined custom boolean checkbox field (`"true"` or `"false"`).
    case customBoolean
    /// Shared text of a Text Send (in the editor, `isConcealed` means hide text by default).
    case sendText
    /// Shared file of a File Send (filename when viewing, local file path when creating).
    case sendFile
    /// Shareable URL of a Send (always concealed until revealed or copied).
    case sendLink
    /// Send deletion date (Unix timestamp when viewing, duration choice when editing).
    case sendDeletion
    /// Send expiration date (Unix timestamp when viewing, duration choice when editing).
    case sendExpiration
    case sendAccessCount
    case sendMaxAccessCount
    /// Send access password (boolean indicator when viewing, password input when editing).
    case sendPassword
    case sendHideEmail
    case sendDisabled
    /// User-defined custom field linked to one of the item's built-in fields by numeric ID.
    case customLinked
    /// The login's passkey (when it was created when viewing, its website when editing, where
    /// it can only be removed). Its private key is never in the app's hands.
    case passkey
}

/// User command whose availability (`Snapshot.can`) and visibility (`Snapshot.offers`) are
/// controlled by the core.
enum Command: CaseIterable, Sendable {
    case sync, lock, logOut, find, choosePlace
    case newItem, newFolder, newSend, renameFolder, deleteFolder
    case edit, save, toggleFavorite, attachFile, moveToTrash, restore, delete
    case copySendLink, removeSendPassword, copyUsername, copyPassword, copyCode
    case saveAttachment, removeAttachment, setUpSsh
    /// Modify settings (disabled while the vault is locked).
    case changeSettings
    /// Clear the current item selection (typically via Escape when no control handles it).
    case deselect
    /// Type the selected login into the app the person goes back to (`Core.typeSelected()`).
    case typeIntoApp
}

/// Format hint telling the UI how to display a raw string field value.
enum ValueKind: Sendable {
    case text
    /// `"true"` or `"false"`.
    case yesOrNo
    /// Unix timestamp in seconds.
    case moment
    /// Numeric access count or limit.
    case count
    /// Numeric month (`"1"`–`"12"`).
    case month
    /// Numeric ID of a linked built-in field.
    case standsFor
}

/// Visual section grouping used in both the detail view and the item editor.
enum FieldGroup: Equatable, Sendable {
    /// Primary fields shown at the top without a section heading.
    case main
    case websites, identification, contact, address, custom, notes, sharing
}

/// Editor control type specified by the core for a `DraftField`.
enum Control: Equatable, Sendable {
    /// Single-line text field.
    case text
    /// Single-line masked secret field with a show/hide toggle.
    case secret
    /// Multiline text editor.
    case lines
    /// Multiline secret editor hidden until revealed.
    case secretLines
    /// Picker from predefined `choices`.
    case choice
    /// Boolean checkbox.
    case yesOrNo
    /// File chooser row.
    case file
    /// Read-only derived display value.
    case shown
}

/// Single field of an item shown in the detail view.
struct ItemField: Equatable, Sendable {
    let role: FieldRole
    /// User-defined label for custom fields; empty for built-in fields.
    let label: String
    /// Plaintext value, or `nil` if concealed (snapshots never contain secrets).
    let value: String?
    /// Formatting hint for `value`.
    let kind: ValueKind
    /// Whether the value is masked until revealed.
    let isConcealed: Bool
    /// Whether clicking the row or its Copy button copies the field value.
    let copies: Bool
    /// Validated browser URL to open for this field, or `nil` if not openable.
    let opens: URL?
    /// URI match detection rule for website fields.
    let matching: UriMatch
    /// Section group for display.
    let group: FieldGroup
    /// Whether to display the value in a monospace font.
    let isFixedWidth: Bool
}

/// Character classification used for syntax-coloring passwords and secrets.
enum CharacterKind: Sendable {
    case letter, digit, other
}

/// File attachment on a vault item.
struct Attachment: Equatable, Sendable {
    /// Original attachment name stored on the server.
    let name: String
    /// Sanitized filename suggested for the save dialog, or `nil` if none could be derived.
    let saveName: String?
    /// Stored attachment size in bytes, if reported by the server.
    let size: Int?
}

/// Full metadata for the currently selected item or Send.
struct ItemDetail: Equatable, Sendable {
    let id: String
    let name: String
    let kind: ItemKind
    let isFavorite: Bool
    let folder: String?
    let organization: String?
    /// Whether the item is currently in Trash.
    let isTrashed: Bool
    /// Non-empty fields in display order; indices are passed to `Core.reveal(itemID:field:)`.
    let fields: [ItemField]
    /// Website hostname for the header icon (see `ItemRow.icon`).
    let icon: String?
    /// Attached files; indices are passed to `Core.saveAttachment(_:to:)`.
    let attachments: [Attachment]
    /// Creation and last-modified timestamps reported by the server.
    let created: Date?
    let revised: Date?
    /// Organization collection names this item belongs to.
    let collections: [String]
    /// Whether master password reprompt is still required before accessing secrets on this item.
    let needsPassword: Bool
    /// Replacement dates of previous passwords (newest first); indices are passed to
    /// `Core.pastPassword(itemID:index:)`.
    let pastPasswords: [Date?]
    /// Maps copy commands (e.g. `.copyUsername`) to their corresponding field index in `fields`.
    let copied: [Command: Int]
}

/// Editable field description within a `Draft`.
struct DraftField: Equatable {
    /// Field role (for `.totp`, `value` is the authenticator secret key).
    let role: FieldRole
    /// User-defined label for custom fields; empty for built-in fields.
    let label: String
    /// Current draft value (including secrets).
    let value: String
    /// Whether the value should be masked while editing (or hidden by default for Text Sends).
    let isConcealed: Bool
    /// Whether the user can remove this field (e.g. website URLs and custom fields).
    let canRemove: Bool
    /// URI match detection rule for website fields.
    let matching: UriMatch
    /// Allowed option values for `.choice` fields; empty for free-text fields.
    let choices: [String]
    /// Whether this value is read-only and derived from another field (e.g. SSH public key).
    let isFixed: Bool
    /// Editor control type to render.
    let control: Control
    /// Section group for layout.
    let group: FieldGroup
    /// Whether a `.choice` field must have a selection.
    let isRequired: Bool
    /// Whether the user edits a custom label alongside the value.
    let isNamed: Bool
    /// Whether the user can toggle concealment on this field.
    let conceals: Bool
    /// Whether to display the value in a monospace font.
    let isFixedWidth: Bool
    /// Value generator supported for this field, if any.
    let makes: Makes?
    /// Whether the value can be read from a QR code on the screen, as an authenticator key can.
    let scans: Bool
    /// Whether to show a URI match detection picker on this row.
    let choosesMatching: Bool

    /// Generator action offered beside a draft field.
    enum Makes: Equatable, Sendable {
        /// Generate a password using the current generator settings.
        case password
        /// Generate a new SSH key pair and derived fields.
        case sshKey
    }
}

/// Section of related draft fields displayed together in the editor.
struct DraftGroup: Equatable {
    let group: FieldGroup
    /// Indices into `Draft.fields` (may be empty if the group only shows "Add …" buttons).
    let fields: [Int]
    /// Field roles that can be appended to this group, in display order.
    let adds: [FieldRole]
}

/// Editable copy of an item or Send fetched from the core.
///
/// Contains plaintext secrets, so it is never stored in `Snapshot` and is only fetched on demand
/// when the editor rebuilds its controls.
struct Draft: Equatable {
    let kind: ItemKind
    let name: String
    /// Selected folder name, or `nil` for no folder.
    let folder: String?
    let isFavorite: Bool
    /// All editable fields in display order; indices identify fields back to the core.
    let fields: [DraftField]
    /// Field groups in display order.
    let groups: [DraftGroup]
    /// Available vault folder names.
    let folders: [String]
    /// Whether the item requires master password reprompt.
    let asksForPassword: Bool
    /// Capabilities for this draft type (true for vault items, false for Sends).
    let isFiled: Bool
    let canBeFavorite: Bool
    let canAskAgain: Bool
}

/// Currently logged-in Bitwarden account.
struct Account: Equatable, Sendable {
    let email: String
    let server: String
}

/// Immutable point-in-time snapshot of all non-secret UI state produced by the core.
struct Snapshot: Equatable, Sendable {
    /// Monotonically increasing revision incremented on every state change.
    var revision: UInt64
    var screen: Screen
    var activity: Activity
    /// Error from the last command, cleared on the next command.
    var problem: Problem?
    /// Which status indicator to display in the status bar.
    var status: StatusLine
    var challenge: Challenge?
    /// Current login form state.
    var login: LoginForm
    var account: Account?
    var lastSync: Date?
    /// Active search filter text.
    var search: String
    /// Active sidebar filter scope.
    var scope: Scope
    /// Incremented whenever `places` changes.
    var placesRevision: UInt64
    /// Index of the active scope in `places`, if present.
    var currentPlace: Int?
    /// Sidebar scopes in display order.
    var places: [Place]
    /// Incremented whenever a newly fetched website icon becomes available.
    var iconsRevision: UInt64
    /// Incremented whenever a setting changes.
    var settingsRevision: UInt64
    /// Whether device unlock (Touch ID / Apple Watch) is enabled for this vault.
    var deviceUnlock: Bool
    /// Whether the UI should automatically trigger a device unlock prompt right now.
    /// See `Core.notePresent()`.
    var asksDevice: Bool
    /// Counter incremented each time the AutoFill extension requests a biometric unlock from
    /// the main app. See `FillUnlocker`.
    var deviceUnlockAsked: UInt64
    /// Incremented whenever `items` changes.
    var itemsRevision: UInt64
    /// Reason `items` is empty, if empty.
    var listEmpty: Emptiness?
    var items: [ItemRow]
    /// Incremented whenever `detail` changes.
    var detailRevision: UInt64
    var detail: ItemDetail?
    /// Whether the unlocked vault supports writes (false for read-only v2 encryption vaults).
    var canChange: Bool
    /// Commands currently enabled.
    var can: Set<Command>
    /// Commands applicable to the current selection (used to decide which buttons to display).
    var offers: Set<Command>
    /// Active editor mode, or `nil` when not editing.
    var editing: Editing?
    /// Incremented whenever the editor must refetch `Core.draft()` and rebuild its form.
    var draftRevision: UInt64
    /// Whether the active draft has unsaved changes.
    var draftChanged: Bool
    /// Whether the active draft is valid and ready to save.
    var draftCanSave: Bool
    /// Oldest pending SSH agent signing request, if any.
    var sshRequest: SshRequest?
    /// How to prompt the user for `sshRequest` right now.
    var sshQuestion: SshQuestion
    /// Pending master password reprompt state for the selected item.
    var passwordAsk: PasswordAsk?
    /// Pending confirmation dialog for a destructive or irreversible action.
    var confirm: Confirmation?
    /// Pending one-time notice to display to the user until dismissed via `Core.dismissNotice()`.
    var notice: Notice?
    /// Active auto-type workflow state, if any.
    var typing: Typing?
    /// Pending TOTP code offered after filling a login into a form without a code field.
    var code: OfferedCode?
    /// Pending prompt to save or update a login submitted in a browser.
    var save: SaveOffer?
}

/// Prompt offering to save or update a login submitted in a browser.
///
/// The browser extension forwards submitted credentials when saving is enabled, and the core
/// decides whether to show a prompt. The submitted password stays inside the core until saved.
struct SaveOffer: Equatable, Sendable {
    /// Whether saving will create a new login or update an existing one.
    enum Kind: Equatable, Sendable {
        /// Create a new login item.
        case new
        /// Update the password on an existing login item.
        case update
    }

    /// Unique offer ID passed back to `Core` save/dismiss methods.
    var offer: UInt64
    /// Site hostname where the login was submitted (used as the default name for a new login).
    var site: String
    /// Submitted username, if present.
    var username: String?
    var kind: Kind
    /// Name of the existing login whose password would be updated.
    var login: String?
    /// Whether saving requires master password reprompt (because the existing login requires it).
    var asksPassword: Bool
    /// Whether the user can open this offer in the full item editor before saving.
    var canEdit: Bool
    /// Whether the user can add this site to the "Never save" exclusion list.
    var canNever: Bool
    /// Whether the save request is currently in flight.
    var isSaving: Bool
    /// Error from the last save attempt, if any (the offer stays open so the user can retry).
    var problem: Problem?
    /// Screen bounds of the submitted form fields (top-left origin on the main display), if
    /// reported by the browser extension.
    var near: CGRect?
}

/// Verification code offered in a floating panel after filling a login that did not have a TOTP
/// field on the same page (via the browser extension or macOS AutoFill).
struct OfferedCode: Equatable, Sendable {
    /// Action the user can take with an offered verification code.
    enum Use: Hashable, Sendable {
        /// Type the code into the currently focused field of the frontmost app.
        case type
        /// Copy the code to the clipboard.
        case copy
    }

    /// Unique offer ID passed back to `Core.offeredCode(offer:)` and `takeCode…` methods.
    var offer: UInt64
    /// Name of the login item this verification code belongs to.
    var login: String
    /// Whether auto-typing the code is available (depends on `Setting.autotype`).
    var types: Bool
    /// Screen bounds of the filled fields (top-left origin on the main display), if reported by
    /// the browser extension. When `nil`, the panel positions near the pointer/focus.
    var near: CGRect?
}

/// State of an active global auto-type request managed by the core.
struct Typing: Equatable, Sendable {
    /// Current step in the auto-type flow.
    enum Stage: Equatable, Sendable {
        /// A login chosen in the app (`login`) waits for the app to type it into; report it with
        /// `Core.typingTarget(request:title:program:reachable:)`.
        case target
        /// Waiting for the user to unlock the vault.
        case unlock
        /// Prompting the user to choose which login to type.
        case choose
        /// Prompting for the master password for a reprompt-protected login.
        case password
        /// Displaying the chosen login's fields ready to type one by one.
        case fields
        /// Accessibility permission is missing, so keystrokes cannot reach the target window.
        case unreachable
    }

    /// Non-secret login summary shown in the auto-type chooser.
    struct Login: Equatable, Sendable {
        let id: String
        let name: String
        /// Username, or empty if the login has none.
        let username: String
    }

    /// Non-secret description of one typeable field on the chosen login.
    struct Field: Equatable, Sendable {
        enum Kind: Equatable, Sendable {
            case username, password
            /// Live TOTP verification code generated at the moment it is typed.
            case code
            /// Custom field identified by `label`.
            case custom
        }

        let kind: Kind
        /// Custom field label; empty for built-in fields.
        let label: String
        /// Visible preview value for non-secret fields, or `nil` if concealed.
        let shown: String?
    }

    /// Request ID returned by `Core.typeInto(title:program:reachable:)` or `Core.typeSelected()`.
    let request: UInt64
    /// Target window title reported to the core.
    let window: String
    let stage: Stage
    /// Whether the chooser was shown because the target is a web browser whose window title
    /// cannot reliably identify the page URL.
    let isBrowser: Bool
    /// Current search query in the login chooser.
    let search: String
    /// Candidate logins (window matches when `search` is empty, otherwise search results).
    let logins: [Login]
    /// Name of the selected login during the `.target`, `.password`, or `.fields` stage.
    let login: String?
    /// Whether the previously entered master password was incorrect.
    let wasWrong: Bool
    /// Typeable fields of the selected login in display order.
    let fields: [Field]
    /// Suggested window-title pattern to save with the chosen login in the `.choose` stage, or
    /// `nil` when remembering is unavailable (e.g. in browsers or read-only vaults).
    let remember: String?
    /// Window-title pattern saved after choosing a login, if any.
    let remembered: String?
    /// Error from validating or saving a window-title pattern, if any.
    let rememberProblem: Problem?
}

/// Global keyboard shortcut (modifier keys plus an uppercase ASCII letter or digit).
struct TypingShortcut: Equatable, Sendable {
    var control = false
    /// Option modifier key.
    var option = false
    var shift = false
    /// Command modifier key.
    var command = false
    /// Uppercase ASCII letter or digit.
    var key: Character

    /// Modifier key symbols in standard macOS menu order (`⌃⌥⇧⌘`).
    var held: String {
        (control ? "⌃" : "") + (option ? "⌥" : "") + (shift ? "⇧" : "") + (command ? "⌘" : "")
    }

    /// Formatted shortcut string in standard macOS menu notation (e.g. `"⌃⌥⌘L"`).
    var written: String {
        held + String(key)
    }
}

/// One-time informational notice surfaced by the core.
enum Notice: Equatable, Sendable {
    /// The settings file failed integrity verification on unlock and was reset to defaults.
    case settingsReset
}

/// Confirmation prompt requested by the core before an irreversible action.
struct Confirmation: Equatable, Sendable {
    enum What: Equatable, Sendable {
        /// Log out and remove local account data from this Mac.
        case logOut
        /// Permanently delete the selected item.
        case deleteItem
        /// Permanently delete the selected Send.
        case deleteSend
        /// Remove an attachment from the selected item.
        case removeAttachment
        /// Delete a folder (items inside remain in the vault).
        case deleteFolder
        /// Close the editor and discard unsaved changes.
        case discardEdits
    }

    let what: What
    /// Display name of the affected item, Send, attachment, folder, or account email.
    let subject: String
}
