import AppKit

// Localized labels and icons for core types. The core defines field roles,
// scopes, and settings; the macOS app provides their display text and symbols.

extension FieldRole {
    /// Display label for this field role. Custom fields use their own name instead.
    var label: String {
        switch self {
        case .username: String(localized: "Username")
        case .password: String(localized: "Password")
        case .totp: String(localized: "Verification Code")
        case .uri: String(localized: "Website")
        case .notes: String(localized: "Notes")
        case .cardholderName: String(localized: "Cardholder Name")
        case .cardBrand: String(localized: "Brand")
        case .cardNumber: String(localized: "Number")
        case .cardExpiryMonth: String(localized: "Expiration Month")
        case .cardExpiryYear: String(localized: "Expiration Year")
        case .cardSecurityCode: String(localized: "Security Code")
        case .identityTitle: String(localized: "Title")
        case .identityFirstName: String(localized: "First Name")
        case .identityMiddleName: String(localized: "Middle Name")
        case .identityLastName: String(localized: "Last Name")
        case .identityUsername: String(localized: "Username")
        case .identityCompany: String(localized: "Company")
        case .identitySSN: String(localized: "Social Security Number")
        case .identityPassportNumber: String(localized: "Passport Number")
        case .identityLicenseNumber: String(localized: "License Number")
        case .identityEmail: String(localized: "Email")
        case .identityPhone: String(localized: "Phone")
        case .identityAddress1: String(localized: "Address 1")
        case .identityAddress2: String(localized: "Address 2")
        case .identityAddress3: String(localized: "Address 3")
        case .identityCity: String(localized: "City")
        case .identityState: String(localized: "State or Province")
        case .identityPostalCode: String(localized: "Postal Code")
        case .identityCountry: String(localized: "Country")
        case .sshPublicKey: String(localized: "Public Key")
        case .sshFingerprint: String(localized: "Fingerprint")
        case .sshPrivateKey: String(localized: "Private Key")
        case .custom, .customBoolean, .customLinked: String(localized: "Custom Field")
        case .passkey: String(localized: "Passkey")
        case .sendText: String(localized: "Text")
        case .sendFile: String(localized: "File")
        case .sendLink: String(localized: "Link")
        case .sendDeletion: String(localized: "Deletion Date")
        case .sendExpiration: String(localized: "Expires")
        case .sendAccessCount: String(localized: "Times Accessed")
        case .sendMaxAccessCount: String(localized: "Access Limit")
        case .sendPassword: String(localized: "Password")
        case .sendHideEmail: String(localized: "Email Address")
        case .sendDisabled: String(localized: "Disabled")
        }
    }

    /// Field label shown in the editor. For example, TOTP fields display verification
    /// codes when viewed, but accept the authenticator key when edited.
    var editingLabel: String {
        switch self {
        case .totp: String(localized: "Authenticator Key")
        case .custom: String(localized: "Value")
        case .sendDeletion: String(localized: "Delete After")
        case .sendExpiration: String(localized: "Expires After")
        case .sendMaxAccessCount: String(localized: "Access Limit")
        case .sendPassword: String(localized: "Password")
        case .sendHideEmail: String(localized: "Hide my email")
        case .sendDisabled: String(localized: "Disable Send")
        default: label
        }
    }
}

extension PlaceSection {
    /// Sidebar section heading, `nil` for the top section without a heading, or an
    /// empty string for a visual divider section.
    var heading: String? {
        switch self {
        case .everything: nil
        case .kinds: String(localized: "Types")
        case .folders: String(localized: "Folders")
        case .collections: String(localized: "Collections")
        case .apart: ""
        }
    }
}

extension FieldGroup {
    /// Section heading for this field group, or `nil` for the primary group.
    var title: String? {
        switch self {
        case .main: nil
        case .websites: String(localized: "Websites")
        case .identification: String(localized: "Identification")
        case .contact: String(localized: "Contact")
        case .address: String(localized: "Address")
        case .custom: String(localized: "Custom Fields")
        case .notes: String(localized: "Notes")
        case .sharing: String(localized: "Sharing")
        }
    }
}

extension FieldRole {
    /// Label for the empty/unset option in a choice picker. For Send dates, leaving
    /// the picker unset preserves the existing date.
    var noChoiceLabel: String {
        switch self {
        case .sendDeletion, .sendExpiration: String(localized: "Leave Unchanged")
        default: String(localized: "None")
        }
    }

    /// Display label for a picker option of this field role.
    func choiceLabel(_ choice: String) -> String {
        if self == .sendDeletion || self == .sendExpiration {
            return Self.lifetimeLabel(choice)
        }
        if self == .customLinked {
            // Map the core's linked field identifier to its display label.
            return Core.linkedRole(choice)?.label ?? String(localized: "Field \(choice)")
        }
        guard self == .cardExpiryMonth, let month = Int(choice), (1...12).contains(month) else {
            return choice
        }
        let name = DateFormatter().standaloneMonthSymbols[month - 1]
        return String(format: "%02d – %@", month, name)
    }
}

extension FieldRole {
    /// Formats a Send duration (in seconds, or `"never"`) for display.
    static func lifetimeLabel(_ choice: String) -> String {
        guard let seconds = TimeInterval(choice) else {
            return choice == "never" ? String(localized: "Never") : choice
        }
        let formatter = DateComponentsFormatter()
        formatter.unitsStyle = .full
        formatter.allowedUnits = seconds < 86_400 ? [.hour] : [.day]
        return formatter.string(from: seconds) ?? choice
    }

    /// Formats a Unix timestamp (seconds since 1970) as a localized date and time.
    static func momentLabel(_ seconds: String) -> String {
        guard let seconds = TimeInterval(seconds) else { return seconds }
        let formatter = DateFormatter()
        formatter.dateStyle = .medium
        formatter.timeStyle = .short
        formatter.doesRelativeDateFormatting = true
        return formatter.string(from: Date(timeIntervalSince1970: seconds))
    }
}

extension UriMatch {
    /// Display label for this URI matching rule.
    var label: String {
        switch self {
        case .default: String(localized: "Default Match")
        case .domain: String(localized: "Base Domain")
        case .host: String(localized: "Host")
        case .startsWith: String(localized: "Starts With")
        case .exact: String(localized: "Exact")
        case .regularExpression: String(localized: "Regular Expression")
        case .never: String(localized: "Never")
        }
    }
}

extension ItemKind {
    /// SF Symbol for this item type.
    var mark: Symbol {
        switch self {
        case .login: .login
        case .secureNote: .secureNote
        case .card: .card
        case .identity: .identity
        case .sshKey: .sshKey
        case .other: .otherItem
        case .textSend, .fileSend, .otherSend: .send
        }
    }

    var label: String {
        switch self {
        case .login: String(localized: "Login")
        case .secureNote: String(localized: "Secure Note")
        case .card: String(localized: "Card")
        case .identity: String(localized: "Identity")
        case .sshKey: String(localized: "SSH Key")
        case .other: String(localized: "Item")
        case .textSend: String(localized: "Text Send")
        case .fileSend: String(localized: "File Send")
        case .otherSend: String(localized: "Send")
        }
    }

    /// Plural display name for this item type.
    var pluralLabel: String {
        switch self {
        case .login: String(localized: "Logins")
        case .secureNote: String(localized: "Secure Notes")
        case .card: String(localized: "Cards")
        case .identity: String(localized: "Identities")
        case .sshKey: String(localized: "SSH Keys")
        case .other: String(localized: "Other Items")
        case .textSend, .fileSend, .otherSend: String(localized: "Sends")
        }
    }

    /// Fallback tile color when an item has no website icon.
    var tint: NSColor {
        switch self {
        case .login: .systemBlue
        case .secureNote: .systemYellow
        case .card: .systemGreen
        case .identity: .systemOrange
        case .sshKey: .systemPurple
        case .other: .systemGray
        case .textSend, .fileSend, .otherSend: .systemTeal
        }
    }

    /// SF Symbol image with this item type's name as its accessibility description.
    var symbol: NSImage? {
        mark.image(label)
    }
}

extension Scope {
    /// Display name for this vault scope.
    var label: String {
        switch self {
        case .all: String(localized: "All Items")
        case .favorites: String(localized: "Favorites")
        case .trash: String(localized: "Trash")
        case .kind(let kind): kind.pluralLabel
        case .folder(let name): name
        case .noFolder: String(localized: "No Folder")
        case .sends: String(localized: "Sends")
        // Collection names come from the organization via `Place.label`.
        case .collection: String(localized: "Collection")
        }
    }

    /// Empty-state title shown when this scope contains no items.
    var emptyLabel: String {
        switch self {
        case .all: String(localized: "No Items")
        case .favorites: String(localized: "No Favorites")
        case .trash: String(localized: "Trash Is Empty")
        case .kind(let kind): String(localized: "No \(kind.pluralLabel)")
        case .folder, .noFolder, .collection: String(localized: "No Items")
        case .sends: String(localized: "No Sends")
        }
    }

    /// Sidebar SF Symbol for this scope.
    var mark: Symbol {
        switch self {
        case .all: .allItems
        case .favorites: .favorites
        case .trash: .trash
        case .kind(.login): .logins
        case .kind(.card): .cards
        case .kind(.identity): .identities
        case .kind(.secureNote): .secureNote
        case .kind(.sshKey): .sshKeys
        case .kind(.other), .kind(.textSend), .kind(.fileSend), .kind(.otherSend): .otherItem
        case .sends: .sends
        case .collection: .collection
        case .folder: .folder
        case .noFolder: .noFolder
        }
    }
}

extension Activity {
    /// Status text describing the current in-progress operation.
    var label: String? {
        switch self {
        case .idle: nil
        case .loggingIn: String(localized: "Logging In…")
        case .unlocking: String(localized: "Unlocking…")
        case .syncing: String(localized: "Syncing…")
        case .saving: String(localized: "Saving…")
        case .downloading: String(localized: "Downloading…")
        case .verifying: String(localized: "Verifying…")
        }
    }
}

extension Snapshot {
    /// Display title for the currently selected scope, using the organization's
    /// collection name when applicable.
    var scopeLabel: String {
        places.first { $0.scope == scope }?.label ?? scope.label
    }
}

extension Setting {
    /// Display label for this setting in the Settings window and popovers.
    var label: String {
        switch self {
        case .lockTimeout: String(localized: "Lock vault after")
        case .lockWhenAway:
            String(localized: "Lock vault when Mac sleeps or screen locks")
        case .syncInterval: String(localized: "Sync vault every")
        case .clearClipboard: String(localized: "Clear copied secrets after")
        case .websiteIcons: String(localized: "Show website icons")
        case .sshAgent: String(localized: "Use vault SSH keys with ssh and git")
        case .sshAgentAsk: String(localized: "Ask before using a key")
        case .generatorLength: String(localized: "Length")
        case .generatorLowercase: String(localized: "Lowercase letters")
        case .generatorUppercase: String(localized: "Uppercase letters")
        case .generatorDigits: String(localized: "Digits")
        case .generatorSymbols: String(localized: "Symbols")
        case .generatorAvoidAmbiguous:
            String(localized: "Avoid ambiguous characters (l, I, O, 1, 0)")
        case .statusIcon: String(localized: "Show NativeWarden in the menu bar")
        case .autotype: String(localized: "Type logins into other apps")
        case .autotypeByShortcut: String(localized: "Keyboard shortcut")
        case .browser: String(localized: "Allow browser extension to fill logins")
        case .browserFillsAtOnce:
            String(localized: "Auto-fill single match immediately")
        case .updateChecks: String(localized: "Check for updates automatically")
        }
    }

    /// Formats a setting value for display (durations, counts, booleans, or enum options).
    func valueLabel(_ value: UInt64) -> String {
        // The core defines the value kind; format it into localized text here.
        switch kind {
        case .sshAsk:
            return SshAsk(number: value).label
        case .yesOrNo:
            return value != 0 ? String(localized: "Yes") : String(localized: "No")
        case .count:
            return String(localized: "\(value) characters")
        case .duration where value == 0:
            return self == .syncInterval
                ? String(localized: "Manually") : String(localized: "Never")
        case .duration:
            break
        }
        let formatter = DateComponentsFormatter()
        formatter.unitsStyle = .full
        // Use the largest unit that divides evenly (e.g. 90 seconds instead of 2 minutes).
        formatter.allowedUnits =
            value.isMultiple(of: 86_400)
            ? [.day] : value.isMultiple(of: 3_600) ? [.hour] : value.isMultiple(of: 60) ? [.minute] : [.second]
        return formatter.string(from: TimeInterval(value)) ?? "\(value)"
    }
}

extension SshAsk {
    /// Display label for this SSH confirmation policy.
    var label: String {
        switch self {
        case .always: String(localized: "Every Time")
        case .untilLocked: String(localized: "Once per Unlock")
        case .never: String(localized: "Never")
        }
    }
}

extension TwoFactorProvider {
    /// Display name for this two-step login method.
    var label: String {
        switch self {
        case .authenticator: String(localized: "Authenticator App")
        case .email: String(localized: "Email")
        case .duo, .organizationDuo: String(localized: "Duo")
        case .yubiKey: String(localized: "YubiKey")
        case .webAuthn: String(localized: "Passkey or Security Key")
        case .other: String(localized: "Other Method")
        }
    }

    /// Instructions shown to the user for entering a code from this provider.
    var instructions: String {
        switch self {
        case .authenticator:
            String(localized: "Enter the 6-digit code from your authenticator app.")
        case .email:
            String(localized: "Enter the verification code sent to your email address.")
        case .yubiKey:
            String(localized: "Click the code field, then touch your YubiKey.")
        case .duo, .organizationDuo, .webAuthn, .other:
            String(localized: "This method is not supported yet.")
        }
    }
}
