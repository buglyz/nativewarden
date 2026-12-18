import AuthenticationServices

/// A non-secret summary of a login shared with macOS so AutoFill can suggest it in password fields.
struct FillIdentity: Equatable, Sendable {
    /// The item ID returned by macOS when the user picks this suggestion.
    let id: String
    /// The login's target: a domain, or a full URL if `serviceIsURL` is true.
    let service: String
    let serviceIsURL: Bool
    let username: String
    /// Whether this login has an authenticator key and can provide one-time codes.
    let hasCode: Bool
}

/// A non-secret summary of a passkey shared with macOS so AutoFill can offer it where its
/// website asks to sign in.
struct PasskeyIdentity: Equatable, Sendable {
    /// The item ID of the login holding the passkey.
    let id: String
    /// The website's relying party ID.
    let relyingParty: String
    /// The name of the account the passkey signs in to.
    let userName: String
    let credentialID: Data
    /// The website's identifier for the account; empty when the passkey has none.
    let userHandle: Data
}

/// Abstracts the macOS AutoFill system APIs: enabled state, suggested credentials, and opening
/// System Settings. Tests supply a fake implementation to avoid touching system state.
@MainActor
protocol AutoFillSystem: AnyObject {
    /// Whether this build is signed for AutoFill and includes the extension.
    var isAvailable: Bool { get }
    /// Whether the app is listening for its extension after startup (`nil` before attempting).
    /// AutoFill cannot fill logins unless the app is listening.
    var isListening: Bool? { get set }
    /// Whether the user has enabled NativeWarden as an AutoFill provider in System Settings.
    func isEnabled() async -> Bool
    /// Replaces the system's suggested credentials with `identities` and `passkeys`.
    func replaceSuggestions(with identities: [FillIdentity], passkeys: [PasskeyIdentity]) async
    /// Clears all suggested credentials from the system store.
    func removeSuggestions() async
    /// Whether the system API supports opening AutoFill settings directly.
    var canShowSettings: Bool { get }
    /// Prompts the user to enable AutoFill or opens the relevant System Settings pane.
    func showSettings()
}

/// Live implementation backed by `ASCredentialIdentityStore` and `ASSettingsHelper`.
@MainActor
final class SystemAutoFill: AutoFillSystem {
    var isAvailable: Bool { FillPlace.isProvider && FillPlace.socket != nil }
    var isListening: Bool?

    func isEnabled() async -> Bool {
        guard isAvailable else { return false }
        return await withCheckedContinuation { continuation in
            ASCredentialIdentityStore.shared.getState { state in
                continuation.resume(returning: state.isEnabled)
            }
        }
    }

    private static func service(of identity: FillIdentity) -> ASCredentialServiceIdentifier {
        ASCredentialServiceIdentifier(
            identifier: identity.service, type: identity.serviceIsURL ? .URL : .domain)
    }

    func replaceSuggestions(with identities: [FillIdentity], passkeys: [PasskeyIdentity]) async {
        guard isAvailable else { return }
        let passwords = identities.map { identity in
            ASPasswordCredentialIdentity(
                serviceIdentifier: Self.service(of: identity), user: identity.username,
                recordIdentifier: identity.id)
        }
        let store = ASCredentialIdentityStore.shared
        if #available(macOS 14.0, *) {
            var all: [any ASCredentialIdentity] = passwords
            // On macOS 15+, also register one-time code identities for logins that have TOTP.
            if #available(macOS 15.0, *) {
                all += identities.filter(\.hasCode).map { identity in
                    ASOneTimeCodeCredentialIdentity(
                        serviceIdentifier: Self.service(of: identity), label: identity.username,
                        recordIdentifier: identity.id)
                }
            }
            // Third-party passkeys came with macOS 14, as did this way of writing identities.
            all += passkeys.map { passkey in
                ASPasskeyCredentialIdentity(
                    relyingPartyIdentifier: passkey.relyingParty, userName: passkey.userName,
                    credentialID: passkey.credentialID, userHandle: passkey.userHandle,
                    recordIdentifier: passkey.id)
            }
            // Ignore write errors; suggestions will be rewritten on the next vault change.
            try? await store.replaceCredentialIdentities(all)
        } else {
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                store.replaceCredentialIdentities(with: passwords) { _, _ in
                    continuation.resume()
                }
            }
        }
    }

    func removeSuggestions() async {
        guard isAvailable else { return }
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            ASCredentialIdentityStore.shared.removeAllCredentialIdentities { _, _ in
                continuation.resume()
            }
        }
    }

    var canShowSettings: Bool {
        if #available(macOS 14.0, *) { isAvailable } else { false }
    }

    func showSettings() {
        if #available(macOS 15.0, *) {
            // Prompt directly to enable the extension if it is currently off.
            ASSettingsHelper.requestToTurnOnCredentialProviderExtension { turnedOn in
                if !turnedOn {
                    ASSettingsHelper.openCredentialProviderAppSettings()
                }
            }
        } else if #available(macOS 14.0, *) {
            ASSettingsHelper.openCredentialProviderAppSettings()
        }
    }
}

/// Describes where to enable AutoFill in System Settings/Preferences for a given macOS version.
/// The setting moved twice: on macOS 12 it is under Extensions in System Preferences (verified on
/// macOS 12.6); on macOS 13–14 under Passwords in System Settings; and on macOS 15+ on its own
/// AutoFill & Passwords pane (verified on macOS 27).
///
/// Direct settings deep-linking requires macOS 14+, so earlier versions rely on this text alone.
enum AutoFillPlace {
    /// Phrase describing the System Settings location, following "Turn NativeWarden on" or
    /// "It is turned on".
    static func words(
        on system: OperatingSystemVersion = ProcessInfo.processInfo.operatingSystemVersion
    ) -> String {
        switch system.majorVersion {
        case ..<13:
            String(localized: "under Extensions and Password AutoFill in System Preferences")
        case 13, 14:
            String(localized: "under Passwords and Password Options in System Settings")
        default:
            String(localized: "under AutoFill & Passwords in System Settings")
        }
    }
}

/// Keeps macOS's AutoFill credential identity store in sync with the vault.
///
/// While unlocked, the store mirrors the vault's logins and passkeys and updates whenever they
/// change. Locking
/// the vault leaves existing suggestions intact so picking one prompts to unlock. Logging out
/// clears the store. Nothing is written while the provider is disabled in System Settings; the
/// enabled state is re-checked whenever the user leaves System Settings or brings the app forward.
@MainActor
final class FillSuggestions {
    private let core: Core
    private let system: any AutoFillSystem
    /// What is written to the system store: the vault's logins and its passkeys.
    private struct Suggested: Equatable {
        var logins: [FillIdentity] = []
        var passkeys: [PasskeyIdentity] = []
        var isEmpty: Bool { logins.isEmpty && passkeys.isEmpty }
    }

    /// The last lists written to the system store, if any.
    private var written: Suggested?
    private var isWriting = false
    private var wantsAnother = false

    init(core: Core, system: any AutoFillSystem) {
        self.core = core
        self.system = system
        core.follow(self) { $0.update() }
        update()
    }

    /// Bundle identifier for both System Preferences and System Settings across macOS versions.
    static let systemSettings = "com.apple.systempreferences"

    /// Called when another application loses focus. If it was System Settings, the user may have
    /// just toggled AutoFill on or off, so we re-sync suggestions immediately before they switch
    /// to a browser to try it.
    func left(_ bundleIdentifier: String?) {
        guard bundleIdentifier == Self.systemSettings else { return }
        update(forgettingWhatWasWritten: true)
    }

    /// Syncs the system's suggestion store if needed. Pass `forgettingWhatWasWritten: true` to
    /// force a rewrite in case macOS cleared the store (for example, after toggling the extension
    /// off and back on).
    func update(forgettingWhatWasWritten: Bool = false) {
        guard system.isAvailable else { return }
        if forgettingWhatWasWritten {
            written = nil
        }
        // Serialize writes, coalescing concurrent updates so the latest state wins.
        if isWriting {
            wantsAnother = true
            return
        }
        isWriting = true
        Task {
            repeat {
                wantsAnother = false
                await write()
            } while wantsAnother
            isWriting = false
        }
    }

    private func write() async {
        let wanted: Suggested
        switch core.snapshot.screen {
        case .unlocked:
            guard let identities = core.fillIdentities(),
                let passkeys = core.passkeyIdentities()
            else { return }
            wanted = Suggested(logins: identities, passkeys: passkeys)
        case .loggedOut:
            wanted = Suggested()
        case .locked:
            return
        }
        guard wanted != written, await system.isEnabled() else { return }
        if wanted.isEmpty {
            await system.removeSuggestions()
        } else {
            await system.replaceSuggestions(with: wanted.logins, passkeys: wanted.passkeys)
        }
        written = wanted
    }
}
