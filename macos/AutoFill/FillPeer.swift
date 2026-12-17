import CNativeWarden
import Foundation
import Security

/// Verifies the code signature of the peer process connected to the AutoFill IPC socket.
///
/// Because the shared App Group socket carries credentials (including the master password), both
/// the host app and the AutoFill extension verify the peer's live audit token before exchanging
/// data. The peer must carry the exact counterpart bundle identifier (app <-> `.autofill`
/// extension), be signed for the same team, and be signed either with one of that team's own
/// certificates (Apple Development, Developer ID, Apple Distribution) or by Apple for the Mac App
/// Store or TestFlight, which re-sign the app with Apple's own certificates.
///
/// Both the team ID and bundle identifier are read dynamically from this process's own signature.
enum FillPeer {
    /// Team identifier and signing identifier extracted from this process's own code signature.
    static let own: (team: String?, identifier: String?) = {
        var code: SecCode?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code else { return (nil, nil) }
        var onDisk: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &onDisk) == errSecSuccess, let onDisk else {
            return (nil, nil)
        }
        var information: CFDictionary?
        let wanted = SecCSFlags(rawValue: kSecCSSigningInformation)
        guard SecCodeCopySigningInformation(onDisk, wanted, &information) == errSecSuccess,
            let information = information as? [String: Any]
        else { return (nil, nil) }
        return (
            information[kSecCodeInfoTeamIdentifier as String] as? String,
            information[kSecCodeInfoIdentifier as String] as? String
        )
    }()

    /// Signing team ID of this process, or `nil` for unsigned/ad-hoc builds (which cannot use
    /// macOS AutoFill anyway).
    static var ownTeam: String? { own.team }

    /// Bundle identifier suffix appended to the host app's ID for the AutoFill extension.
    static let extensionSuffix = ".autofill"

    /// Derives the counterpart's signing identifier (app ID <-> extension ID).
    static func counterpart(of identifier: String) -> String {
        identifier.hasSuffix(extensionSuffix)
            ? String(identifier.dropLast(extensionSuffix.count))
            : identifier + extensionSuffix
    }

    /// Builds a macOS code signing requirement matching an Apple-rooted signature of `identifier`,
    /// made with a certificate of `team` or with Apple's Mac App Store or TestFlight certificate,
    /// returning `nil` if either input contains unexpected characters.
    ///
    /// Apple's store certificates name Apple's team, not the app's, so they are recognised by the
    /// markers Apple's own designated requirements use, and `isSigned` checks the team in the
    /// signature itself.
    static func requirement(forTeam team: String, identifier: String) -> String? {
        let isTeam = !team.isEmpty && team.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber) }
        let isIdentifier =
            !identifier.isEmpty
            && identifier.allSatisfy {
                $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "." || $0 == "-")
            }
        guard isTeam, isIdentifier else { return nil }
        return "anchor apple generic and identifier \"\(identifier)\""
            + " and (certificate leaf[subject.OU] = \"\(team)\""
            + " or certificate leaf[\(appStoreMarker)] exists"
            + " or certificate leaf[\(testFlightMarker)] exists)"
    }

    /// Marks Apple's Mac App Store signing certificate ("Apple Mac OS Application Signing").
    static let appStoreMarker = "field.1.2.840.113635.100.6.1.9"
    /// Marks Apple's TestFlight signing certificate ("TestFlight Beta Distribution").
    static let testFlightMarker = "field.1.2.840.113635.100.6.1.25.1"

    /// The running process identified by `auditToken`.
    private static func guest(_ auditToken: Data) -> SecCode? {
        var code: SecCode?
        let attributes = [kSecGuestAttributeAudit: auditToken] as CFDictionary
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess else {
            return nil
        }
        return code
    }

    /// The team the process identified by `auditToken` is signed for, from its signature: for an
    /// app Apple re-signed for the store, the app's team, not Apple's.
    static func team(of auditToken: Data) -> String? {
        guard let code = guest(auditToken) else { return nil }
        var onDisk: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &onDisk) == errSecSuccess, let onDisk else {
            return nil
        }
        var information: CFDictionary?
        let wanted = SecCSFlags(rawValue: kSecCSSigningInformation)
        guard SecCodeCopySigningInformation(onDisk, wanted, &information) == errSecSuccess,
            let information = information as? [String: Any]
        else { return nil }
        return information[kSecCodeInfoTeamIdentifier as String] as? String
    }

    /// Evaluates a code signing requirement against the running process identified by `auditToken`.
    static func meets(_ text: String, auditToken: Data) -> Bool {
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess,
            let requirement, let code = guest(auditToken)
        else { return false }
        return SecCodeCheckValidity(code, [], requirement) == errSecSuccess
    }

    /// Returns whether the process identified by `auditToken` is validly signed for `team` with
    /// signing identifier `identifier` (see `requirement(forTeam:identifier:)`).
    static func isSigned(auditToken: Data, byTeam team: String, as identifier: String) -> Bool {
        guard let text = requirement(forTeam: team, identifier: identifier) else { return false }
        return meets(text, auditToken: auditToken) && self.team(of: auditToken) == team
    }

    /// Returns whether the process identified by `auditToken` is this binary's signed counterpart.
    static func isOwn(auditToken: Data) -> Bool {
        guard let team = own.team, let identifier = own.identifier else { return false }
        return isSigned(auditToken: auditToken, byTeam: team, as: counterpart(of: identifier))
    }
}

/// Bridges a Swift peer-verification closure to the C `NwFillPeerCheck` callback expected by
/// the core. Callers must retain this instance for as long as the core may invoke it.
final class FillPeerChecker: Sendable {
    private let allows: @Sendable (Data) -> Bool

    /// Creates a checker that validates peer audit tokens using `allows`.
    init(_ allows: @escaping @Sendable (Data) -> Bool) {
        self.allows = allows
    }

    /// Standard production checker requiring the peer to be the signed counterpart binary.
    static let ownCode = FillPeerChecker { FillPeer.isOwn(auditToken: $0) }

    /// Opaque context pointer passed alongside `function` to the C FFI.
    var context: UnsafeMutableRawPointer {
        Unmanaged.passUnretained(self).toOpaque()
    }

    /// C callback invoked by the core; rejects connections with missing or empty audit tokens.
    static let function: NwFillPeerCheck = { context, token, length in
        guard let context, let token, length > 0 else { return false }
        let checker = Unmanaged<FillPeerChecker>.fromOpaque(context).takeUnretainedValue()
        return checker.allows(Data(bytes: token, count: length))
    }
}
