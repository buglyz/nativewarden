import CNativeWarden
import Foundation

/// Connection and vault state reported by the host NativeWarden app.
enum FillerState: Equatable, Sendable {
    /// No listener responded on the AutoFill socket (host app is not running).
    case unreachable
    /// Host app uses a different IPC protocol version (for example, right after an update).
    case incompatible
    case loggedOut
    case locked
    case unlocked
    /// Peer on the socket failed code signature verification; no data was sent.
    case untrusted
}

/// Non-secret summary of a login candidate returned by the host app.
struct FillCandidate: Equatable, Sendable {
    let id: String
    let name: String
    let username: String?
    /// Whether this login requires master password reprompt before filling.
    let asksAgain: Bool
    /// Credential ID of the login's passkey when this row offers signing in with it, and `nil`
    /// when it offers the login's password.
    var passkey: Data? = nil
}

/// A passkey's answer to a sign-in request: what the system hands to the website. Not secret.
struct PasskeyAssertion: Equatable, Sendable {
    let credentialID: Data
    let authenticatorData: Data
    let signature: Data
    /// The website's identifier for the account; empty when the passkey has none.
    let userHandle: Data
}

/// A request to create a passkey, as the system's WebAuthn client makes it.
struct NewPasskey: Equatable, Sendable {
    /// The website's relying party ID.
    let relyingParty: String
    /// The account's name at the website.
    let userName: String
    /// The website's identifier for the account.
    let userHandle: Data
    /// SHA-256 hash of the client data.
    let clientDataHash: Data
    /// COSE algorithm identifiers the website accepts; empty accepts any.
    var algorithms: [Int] = []
    /// Credential IDs the website says the account already has.
    var excluded: [Data] = []
}

/// A newly created passkey: what the system hands to the website to register it. Not secret.
struct PasskeyCreated: Equatable, Sendable {
    let credentialID: Data
    let attestationObject: Data
}

/// Credentials returned to AutoFill.
struct FillCredential: Sendable {
    let username: String
    let password: String
    /// Current TOTP verification code, if the login has an authenticator key.
    let code: String?
}

/// Error returned when a host app AutoFill request fails.
enum FillProblem: Error, Equatable, Sendable {
    /// Item requires master password reprompt.
    case passwordRequired
    case wrongPassword
    case locked
    case notFound
    /// Host app could not be reached.
    case unreachable
    /// Unclassified error with an optional message from the host app.
    case other(String)
}

/// Async Swift wrapper around the core's AutoFill IPC client (`nw_filler_*`).
///
/// The sandboxed AutoFill extension holds no vault data or keys; it queries the running host app
/// over a Unix socket in their shared App Group container. All FFI calls run serially on a
/// background queue so blocking IPC and unlock KDF work never stall the UI thread.
final class Filler: @unchecked Sendable {
    // The underlying C handle synchronizes internal state; the pointer itself is immutable.
    private let pointer: OpaquePointer
    private let queue = DispatchQueue(label: "app.nativewarden.filler")

    /// Peer verifier retained for the lifetime of the C client handle.
    private let peers: FillPeerChecker?

    /// Creates a client targeting `socket` (does not connect until a request is made). If `peers`
    /// is provided, the peer's code signature is verified before sending any request.
    init?(socket: String, peers: FillPeerChecker?) {
        let made =
            if let peers {
                nw_filler_new(socket, FillPeerChecker.function, peers.context)
            } else {
                nw_filler_new(socket, nil, nil)
            }
        guard let made else { return nil }
        pointer = made
        self.peers = peers
    }

    deinit {
        nw_filler_free(pointer)
    }

    /// Registers a requesting page URL or app domain for matching logins.
    func addTarget(_ value: String, isURL: Bool) {
        nw_filler_add_target(pointer, value, isURL)
    }

    private func run<T: Sendable>(_ work: @escaping @Sendable (OpaquePointer) -> T) async -> T {
        await withCheckedContinuation { continuation in
            queue.async { [self] in
                continuation.resume(returning: work(pointer))
            }
        }
    }

    private static func taken(_ text: UnsafeMutablePointer<CChar>?) -> String? {
        guard let text else { return nil }
        defer { nw_string_free(text) }
        return String(cString: text)
    }

    private static func problem(_ code: NwProblem, on pointer: OpaquePointer) -> FillProblem {
        switch code {
        case NW_PROBLEM_PASSWORD_REQUIRED: .passwordRequired
        case NW_PROBLEM_WRONG_PASSWORD: .wrongPassword
        case NW_PROBLEM_LOCKED: .locked
        case NW_PROBLEM_NOT_FOUND: .notFound
        // The host app says so when it could not reach its server; with nothing said, it is the
        // host app itself that could not be reached.
        case NW_PROBLEM_NETWORK:
            taken(nw_filler_message(pointer)).map(FillProblem.other) ?? .unreachable
        default: .other(taken(nw_filler_message(pointer)) ?? "")
        }
    }

    /// Queries the host app's current state.
    func state() async -> FillerState {
        await run { Self.state(nw_filler_state($0)) }
    }

    private static func state(_ state: NwFillerState) -> FillerState {
        switch state {
        case NW_FILLER_STATE_INCOMPATIBLE: .incompatible
        case NW_FILLER_STATE_LOGGED_OUT: .loggedOut
        case NW_FILLER_STATE_LOCKED: .locked
        case NW_FILLER_STATE_UNLOCKED: .unlocked
        case NW_FILLER_STATE_UNTRUSTED: .untrusted
        default: .unreachable
        }
    }

    /// Email address of the active account reported in the last state check.
    func account() async -> String? {
        await run { Self.taken(nw_filler_account($0)) }
    }

    /// Whether device unlock (Touch ID / Apple Watch) is available, as reported in the last
    /// state check.
    func offersDeviceUnlock() async -> Bool {
        await run { nw_filler_device_unlock($0) }
    }

    /// Asks the host app to initiate a biometric unlock prompt on its side. Returns `nil` if the
    /// request was accepted (the vault unlocks asynchronously once authentication completes).
    func askDeviceUnlock() async -> FillProblem? {
        await run { pointer in
            let problem = nw_filler_ask_device_unlock(pointer)
            return problem == NW_PROBLEM_NONE ? nil : Self.problem(problem, on: pointer)
        }
    }

    /// Unlocks the host app's vault with the master password. Returns `nil` on success.
    func unlock(password: String) async -> FillProblem? {
        await run { pointer in
            let problem = nw_filler_unlock(pointer, password)
            return problem == NW_PROBLEM_NONE ? nil : Self.problem(problem, on: pointer)
        }
    }

    /// Waits for the host app to start listening on the socket and returns its state.
    func waitForApp() async -> FillerState {
        await run { Self.state(nw_filler_wait_for_app($0)) }
    }

    /// Fetches matching login candidates (or search results when `search` is non-empty). When
    /// `withCode` is `true`, only logins with TOTP configured are returned. Returns `nil` if the
    /// vault is locked or unreachable.
    func candidates(search: String = "", withCode: Bool = false) async -> [FillCandidate]? {
        await run { pointer in
            guard let list = nw_filler_candidates(pointer, search, withCode) else { return nil }
            defer { nw_fill_candidates_free(list) }
            return (0..<nw_fill_candidates_count(list)).map { index in
                FillCandidate(
                    id: String(cString: nw_fill_candidates_id(list, index)),
                    name: String(cString: nw_fill_candidates_name(list, index)),
                    username: nw_fill_candidates_username(list, index).map { String(cString: $0) },
                    asksAgain: nw_fill_candidates_reprompt(list, index))
            }
        }
    }

    /// Copies the bytes an accessor of the C library returns along with their length.
    private static func bytes(
        _ read: (UnsafeMutablePointer<Int>) -> UnsafePointer<UInt8>?
    ) -> Data? {
        var length = 0
        guard let bytes = read(&length) else { return nil }
        return Data(bytes: bytes, count: length)
    }

    /// Calls `body` with a pointer to the bytes of `data` and their count.
    private static func with<T>(
        _ data: Data, _ body: (UnsafePointer<UInt8>?, Int) -> T
    ) -> T {
        data.withUnsafeBytes { body($0.bindMemory(to: UInt8.self).baseAddress, data.count) }
    }

    /// Fetches the passkeys that can sign in to the website `relyingParty`: those among
    /// `allowed` (credential IDs), or with none named, those that need no naming. Returns `nil`
    /// if the vault is locked or unreachable.
    func passkeys(relyingParty: String, allowed: [Data] = []) async -> [FillCandidate]? {
        await run { pointer in
            let named = nw_passkey_ids_new()
            defer { nw_passkey_ids_free(named) }
            for id in allowed {
                Self.with(id) { nw_passkey_ids_add(named, $0, $1) }
            }
            guard let list = nw_filler_passkeys(pointer, relyingParty, named) else { return nil }
            defer { nw_passkey_candidates_free(list) }
            return (0..<nw_passkey_candidates_count(list)).map { index in
                FillCandidate(
                    id: String(cString: nw_passkey_candidates_id(list, index)),
                    name: String(cString: nw_passkey_candidates_name(list, index)),
                    username: nw_passkey_candidates_user_name(list, index).map {
                        String(cString: $0)
                    },
                    asksAgain: nw_passkey_candidates_reprompt(list, index),
                    passkey: Self.bytes { nw_passkey_candidates_credential_id(list, index, $0) }
                        ?? Data())
            }
        }
    }

    /// Signs in to the website `relyingParty` with the passkey `credentialID`, for client data
    /// that hashes to `clientDataHash`, passing `password` if the login requires master
    /// password reprompt. The private key stays in the host app; what comes back is the
    /// signature.
    func passkeyAssertion(
        relyingParty: String, credentialID: Data, clientDataHash: Data, password: String? = nil
    ) async -> Result<PasskeyAssertion, FillProblem> {
        await run { pointer in
            var problem = NW_PROBLEM_NONE
            let signed = Self.with(credentialID) { id, idLength in
                Self.with(clientDataHash) { hash, hashLength in
                    nw_filler_passkey_assert(
                        pointer, relyingParty, id, idLength, hash, hashLength, password, &problem)
                }
            }
            guard let signed else { return .failure(Self.problem(problem, on: pointer)) }
            defer { nw_passkey_assertion_free(signed) }
            return .success(
                PasskeyAssertion(
                    credentialID: Self.bytes { nw_passkey_assertion_credential_id(signed, $0) }
                        ?? credentialID,
                    authenticatorData: Self.bytes {
                        nw_passkey_assertion_authenticator_data(signed, $0)
                    } ?? Data(),
                    signature: Self.bytes { nw_passkey_assertion_signature(signed, $0) } ?? Data(),
                    userHandle: Self.bytes { nw_passkey_assertion_user_handle(signed, $0) }
                        ?? Data()))
        }
    }

    /// Fetches the logins a new passkey for the website `relyingParty` could be kept in (or
    /// search results when `search` is non-empty). Returns `nil` if the vault is locked,
    /// unreachable, or cannot be written by this version; `message()` then says why.
    func passkeyHomes(relyingParty: String, search: String = "") async -> [FillCandidate]? {
        await run { pointer in
            guard let list = nw_filler_passkey_homes(pointer, relyingParty, search) else {
                return nil
            }
            defer { nw_fill_candidates_free(list) }
            return (0..<nw_fill_candidates_count(list)).map { index in
                FillCandidate(
                    id: String(cString: nw_fill_candidates_id(list, index)),
                    name: String(cString: nw_fill_candidates_name(list, index)),
                    username: nw_fill_candidates_username(list, index).map { String(cString: $0) },
                    asksAgain: nw_fill_candidates_reprompt(list, index))
            }
        }
    }

    /// Message of the host app's last refusal, if it gave one.
    func message() async -> String? {
        await run { Self.taken(nw_filler_message($0)) }
    }

    /// Creates the passkey `new` describes and saves it in the login `home`, or in a new login
    /// when `home` is `nil`, passing `password` if that login requires master password
    /// reprompt. Succeeds only once the host app has stored it on the server.
    func passkeyCreation(
        _ new: NewPasskey, home: String?, password: String? = nil
    ) async -> Result<PasskeyCreated, FillProblem> {
        await run { pointer in
            let request = Self.with(new.userHandle) { handle, handleLength in
                Self.with(new.clientDataHash) { hash, hashLength in
                    nw_new_passkey(
                        new.relyingParty, new.userName, handle, handleLength, hash, hashLength)
                }
            }
            guard let request else { return .failure(.other("")) }
            defer { nw_new_passkey_free(request) }
            for algorithm in new.algorithms {
                nw_new_passkey_accept(request, Int64(algorithm))
            }
            for id in new.excluded {
                Self.with(id) { nw_new_passkey_exclude(request, $0, $1) }
            }
            var problem = NW_PROBLEM_NONE
            guard
                let created = nw_filler_passkey_create(pointer, request, home, password, &problem)
            else {
                return .failure(Self.problem(problem, on: pointer))
            }
            defer { nw_passkey_created_free(created) }
            return .success(
                PasskeyCreated(
                    credentialID: Self.bytes { nw_passkey_created_credential_id(created, $0) }
                        ?? Data(),
                    attestationObject: Self.bytes {
                        nw_passkey_created_attestation_object(created, $0)
                    } ?? Data()))
        }
    }

    /// Retrieves credentials for the login with `id`, passing `password` if master password
    /// reprompt is required. When `wanted` is `.password`, the host app may display a floating
    /// verification code panel afterward if the login has TOTP; when `.code`, any existing offer
    /// is dismissed.
    func credential(
        id: String, password: String? = nil, wanted: FillViewController.Wanted
    ) async -> Result<FillCredential, FillProblem> {
        await run { pointer in
            var problem = NW_PROBLEM_NONE
            let filledFor = wanted == .code ? NW_FILL_WANTED_CODE : NW_FILL_WANTED_PASSWORD
            guard let given = nw_filler_credential(pointer, id, password, filledFor, &problem)
            else {
                return .failure(Self.problem(problem, on: pointer))
            }
            defer { nw_fill_credential_free(given) }
            return .success(
                FillCredential(
                    username: String(cString: nw_fill_credential_username(given)),
                    password: String(cString: nw_fill_credential_password(given)),
                    code: nw_fill_credential_code(given).map { String(cString: $0) }))
        }
    }
}
