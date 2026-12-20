import AppKit
import XCTest

@testable import NativeWarden

/// Creates an isolated `Core` in a temporary directory cleaned up after the test.
/// Does not host the local agent socket so tests never interfere with the real app.
@MainActor
func makeCore(in test: XCTestCase) throws -> Core {
    let directory = FileManager.default.temporaryDirectory
        .appendingPathComponent("nativewarden-tests-\(UUID().uuidString)", isDirectory: true)
    test.addTeardownBlock {
        try? FileManager.default.removeItem(at: directory)
    }
    return try Core(dataDirectory: directory, hostsAgent: false)
}

/// Loads a Bitwarden test account vector from the Rust workspace, including credentials,
/// wrapped keys, and encrypted/decrypted vault data.
struct Vector {
    /// Account using Bitwarden's v1 PBKDF2 encryption.
    static let classic = "v1-pbkdf2-password"
    /// Account using Bitwarden's v2 encryption format (currently read-only).
    static let newer = "v2-pbkdf2-blob"

    let contents: [String: Any]

    init(named name: String) throws {
        // Test vectors live in `core/crates/nw-core/tests/vectors/`.
        let file = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("core/crates/nw-core/tests/vectors/bitwarden/users/\(name).json")
        let parsed = try JSONSerialization.jsonObject(with: Data(contentsOf: file))
        contents = try XCTUnwrap(parsed as? [String: Any])
    }

    var account: [String: Any] { contents["account"] as? [String: Any] ?? [:] }
    var password: String { account["password"] as? String ?? "" }
}

/// Pre-encrypted SSH key fixture for `Vector.classic` (generated and verified by Rust tests).
/// The key is throwaway test data.
struct SshKeyFixture {
    let name: String
    let publicKey: String
    let fingerprint: String
    /// Cipher JSON object in server sync format.
    let encrypted: Any

    init() throws {
        let file = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("core/crates/nw-core/tests/vectors/ssh-key-item.json")
        let parsed = try JSONSerialization.jsonObject(with: Data(contentsOf: file))
        let contents = try XCTUnwrap(parsed as? [String: Any])
        name = try XCTUnwrap(contents["name"] as? String)
        publicKey = try XCTUnwrap(contents["public_key"] as? String)
        fingerprint = try XCTUnwrap(contents["fingerprint"] as? String)
        encrypted = try XCTUnwrap(contents["encrypted"])
    }

    /// Decoded SSH wire-format public key blob (the base64 payload after the key type).
    var blob: Data {
        let encoded = publicKey.split(separator: " ").dropFirst().first.map(String.init) ?? ""
        return Data(base64Encoded: encoded) ?? Data()
    }
}

/// Pre-encrypted login fixtures for AutoFill and Auto-Type tests, encrypted for
/// `Vector.classic` (generated and verified by Rust tests): a login for `example.com` with
/// TOTP, a host-matched admin login, a master-password-reprompt login, a trashed login, and
/// a password-only router login. All passwords are throwaway test data.
enum FillLogins {
    static let example = "f1110000-0000-4000-8000-000000000001"
    static let guarded = "f1110000-0000-4000-8000-000000000003"
    static let router = "f1110000-0000-4000-8000-000000000005"

    /// Cipher JSON objects in server sync format.
    static func encrypted() throws -> [Any] {
        let file = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("core/crates/nw-core/tests/vectors/fill-logins.json")
        let parsed = try JSONSerialization.jsonObject(with: Data(contentsOf: file))
        let contents = try XCTUnwrap(parsed as? [String: Any])
        return try XCTUnwrap(contents["encrypted"] as? [Any])
    }
}

/// Pre-encrypted logins with passkeys for `Vector.classic` (generated and verified by Rust
/// tests): a login with a passkey for `passkeys.example`, a master-password-reprompt login with
/// one for `guarded-passkeys.example`, and a login for `new.passkeys.example` with none. Each
/// passkey's public key is kept beside it, to check its signatures against. They guard nothing.
enum PasskeyLogins {
    static let passkey = "a55e0000-0000-4000-8000-0000000000a1"
    static let guarded = "a55e0000-0000-4000-8000-0000000000a2"
    static let home = "a55e0000-0000-4000-8000-0000000000a3"

    /// What a website keeps of a passkey, and what the system is told of it.
    struct Kept: Equatable {
        let id: String
        let name: String
        let relyingParty: String
        let userName: String
        let credentialID: Data
        let userHandle: Data
        /// The public key as a `SubjectPublicKeyInfo` document.
        let publicKey: Data
    }

    private static func contents() throws -> [String: Any] {
        let file = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("core/crates/nw-core/tests/vectors/passkey-logins.json")
        let parsed = try JSONSerialization.jsonObject(with: Data(contentsOf: file))
        return try XCTUnwrap(parsed as? [String: Any])
    }

    /// Cipher JSON objects in server sync format.
    static func encrypted() throws -> [Any] {
        try XCTUnwrap(contents()["encrypted"] as? [Any])
    }

    /// Decodes base64url without padding, as the fixture writes binary values.
    static func bytes(_ encoded: String) -> Data {
        var text = encoded.replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        text += String(repeating: "=", count: (4 - text.count % 4) % 4)
        return Data(base64Encoded: text) ?? Data()
    }

    /// The passkey of the login with `id`.
    static func kept(_ id: String) throws -> Kept {
        let all = try XCTUnwrap(contents()["passkeys"] as? [[String: String]])
        let one = try XCTUnwrap(all.first { $0["id"] == id })
        return Kept(
            id: id, name: one["name"] ?? "", relyingParty: one["rp_id"] ?? "",
            userName: one["user_name"] ?? "", credentialID: bytes(one["credential_id"] ?? ""),
            userHandle: bytes(one["user_handle"] ?? ""), publicKey: bytes(one["public_key"] ?? ""))
    }
}

/// Creates an unlocked `Core` seeded from a Bitwarden test vector on disk without a server.
/// Local reads and unlocking work offline; server requests fail with a network error.
@MainActor
///
/// - Parameters:
///   - withFillLogins: Include the AutoFill/Auto-Type login fixtures (`FillLogins`).
///   - withPasskeys: Include the logins with passkeys (`PasskeyLogins`).
///   - withSshKey: Include the SSH key fixture (`SshKeyFixture`).
///   - hostsAgent: Whether to start the local `nw`/SSH agent sockets in the data directory.
///   - place: Optional callback receiving the temporary data directory path.
func makeUnlockedCore(
    in test: XCTestCase, vector name: String = Vector.classic, withSshKey: Bool = false,
    withFillLogins: Bool = false,
    withPasskeys: Bool = false,
    hostsAgent: Bool = false,
    told place: ((URL) -> Void)? = nil
) throws -> Core {
    let vector = try Vector(named: name)
    let account = vector.account
    let unlock = try XCTUnwrap(
        (vector.contents["unlockMethods"] as? [[String: Any]])?
            .compactMap { $0["masterPasswordUnlock"] as? [String: Any] }
            .compactMap { $0["master_password_unlock"] as? [String: Any] }
            .first)
    let userKey = try XCTUnwrap(unlock["masterKeyWrappedUserKey"] as? String)
    let state = try XCTUnwrap(account["accountCryptographicState"] as? [String: [String: Any]])
    let privateKey = try XCTUnwrap((state["V1"] ?? state["V2"])?["private_key"] as? String)
    let settings = try XCTUnwrap(account["kdf"] as? [String: [String: Any]])
    let kdf: [String: Any]
    if let pbkdf2 = settings["pBKDF2"] {
        kdf = ["kind": "pbkdf2", "iterations": pbkdf2["iterations"] ?? 0]
    } else {
        let argon2 = settings["argon2id"] ?? [:]
        kdf = [
            "kind": "argon2id", "iterations": argon2["iterations"] ?? 0,
            "memory_mib": argon2["memory"] ?? 0, "parallelism": argon2["parallelism"] ?? 0,
        ]
    }
    let vault = vector.contents["vault"] as? [String: Any] ?? [:]
    let encrypted = { (name: String) -> [Any] in
        (vault[name] as? [[String: Any]] ?? []).compactMap { $0["encrypted"] }
    }

    // Port 9 (discard) has nothing listening on loopback.
    let server = "http://127.0.0.1:9"
    let now = Int(Date().timeIntervalSince1970)
    let storedAccount: [String: Any] = [
        "server": ["base": server, "api": server + "/api", "identity": server + "/identity"],
        "email": account["email"] ?? "",
        "kdf": kdf,
        "protected_user_key": userKey,
        "protected_private_key": privateKey,
        "refresh_token": NSNull(),
        "access_token": "not a token",
        "access_token_expires_at": now + 86_400,
    ]
    let storedVault: [String: Any] = [
        "synced_at": now,
        "data": [
            "profile": [
                "id": account["userId"] ?? "", "email": account["email"] ?? "",
                "key": userKey, "privateKey": privateKey, "organizations": [Any](),
            ] as [String: Any],
            "folders": encrypted("folders"),
            "ciphers": encrypted("ciphers") + (withSshKey ? [try SshKeyFixture().encrypted] : [])
                + (withFillLogins ? try FillLogins.encrypted() : [])
                + (withPasskeys ? try PasskeyLogins.encrypted() : []),
        ] as [String: Any],
    ]

    // Keep the temporary directory name short so Unix domain socket paths stay under the limit.
    let directory = FileManager.default.temporaryDirectory
        .appendingPathComponent("nw-\(UUID().uuidString.prefix(8))", isDirectory: true)
    test.addTeardownBlock {
        try? FileManager.default.removeItem(at: directory)
    }
    // Expose the data directory path to tests that inspect files on disk.
    place?(directory)
    try FileManager.default.createDirectory(
        at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    for (name, contents) in [("account.json", storedAccount), ("vault.json", storedVault)] {
        let file = directory.appendingPathComponent(name)
        try JSONSerialization.data(withJSONObject: contents).write(to: file)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
    }

    let core = try Core(dataDirectory: directory, hostsAgent: hostsAgent)
    XCTAssertEqual(core.snapshot.screen, .locked)
    core.unlock(password: vector.password)
    test.wait(for: core, toShow: "vault unlocked") { snapshot in
        snapshot.screen == .unlocked && snapshot.activity == .idle
    }
    return core
}

extension XCTestCase {
    /// Observes `.coreDidChange` notifications until `core.snapshot` satisfies `wanted`.
    @MainActor
    func wait(
        for core: Core, toShow what: String, timeout: TimeInterval = 30,
        file: StaticString = #filePath, line: UInt = #line,
        _ wanted: @escaping @MainActor (Snapshot) -> Bool
    ) {
        if wanted(core.snapshot) { return }
        let reached = expectation(description: what)
        // Notifications are always posted on the main thread.
        nonisolated(unsafe) var isDone = false
        let observer = NotificationCenter.default.addObserver(
            forName: .coreDidChange, object: core, queue: nil
        ) { _ in
            MainActor.assumeIsolated {
                if !isDone, wanted(core.snapshot) {
                    isDone = true
                    reached.fulfill()
                }
            }
        }
        wait(for: [reached], timeout: timeout)
        NotificationCenter.default.removeObserver(observer)
        if !isDone {
            XCTFail("timed out waiting for \(what); current snapshot: \(core.snapshot)", file: file, line: line)
        }
    }

    /// Returns `true` if the entire string `text` matches `pattern`.
    /// Uses `NSString` regex because Swift's `Regex` requires macOS 13+.
    func matches(_ text: String, _ pattern: String) -> Bool {
        text.range(of: "^(?:\(pattern))$", options: .regularExpression) != nil
    }

    /// Pumps the main run loop briefly to let layout and queued main-thread work complete.
    @MainActor
    func settle(_ seconds: TimeInterval = 0.05) {
        RunLoop.main.run(until: Date().addingTimeInterval(seconds))
    }
}

/// Test harness wiring up `AppDelegate`, `MainWindowController`, and an off-screen
/// `NSWindow` around a test `Core` and isolated pasteboard/device fakes.
@MainActor
final class Stage {
    let core: Core
    let pasteboard: NSPasteboard
    /// Handles menu and toolbar commands for the test window.
    let delegate = AppDelegate()
    let controller: MainWindowController
    let window: NSWindow

    /// Fake device unlocker replacing Touch ID / Apple Watch prompts in tests.
    let device: FakeDeviceUnlocker
    /// Clipboard instance backed by this stage's isolated pasteboard.
    var clipboard: Clipboard { delegate.clipboard! }

    init(core: Core, device: FakeDeviceUnlocker = FakeDeviceUnlocker()) {
        self.core = core
        self.device = device
        // Never touch the general pasteboard; that belongs to the user.
        pasteboard = NSPasteboard(name: NSPasteboard.Name("nativewarden-tests-\(UUID().uuidString)"))
        delegate.start(with: core, pasteboard: pasteboard, deviceUnlocker: device)
        controller = delegate.mainWindow!
        window = controller.window!
        window.setFrame(NSRect(x: 0, y: 0, width: 1040, height: 680), display: false)
        // Support rendering screenshots in Dark Mode via `NW_RENDER_DARK=1`.
        if ProcessInfo.processInfo.environment["NW_RENDER_DARK"] == "1" {
            window.appearance = NSAppearance(named: .darkAqua)
        }
        window.layoutIfNeeded()
    }

    func close() {
        pasteboard.releaseGlobally()
        window.close()
    }

    /// Returns whether the menu item or toolbar item for `command` is currently enabled.
    func offers(_ command: Selector) -> Bool {
        delegate.validateUserInterfaceItem(
            NSMenuItem(title: "", action: command, keyEquivalent: ""))
    }

    /// Sets the toolbar search field value and triggers its action.
    func search(for text: String) {
        let field = controller.searchField
        field.stringValue = text
        _ = field.sendAction(field.action, to: field.target)
    }

    /// Finds a visible view by identifier in the main window hierarchy (skipping hidden views).
    func find<View: NSView>(_ name: String, as type: View.Type = View.self) -> View? {
        func search(_ view: NSView) -> View? {
            if view.isHidden { return nil }
            if view.identifier?.rawValue == name, let match = view as? View { return match }
            for subview in view.subviews {
                if let match = search(subview) { return match }
            }
            return nil
        }
        return window.contentView.flatMap(search)
    }

    /// Returns the string value of the visible text field with identifier `name`.
    func text(_ name: String) -> String? {
        find(name, as: NSTextField.self)?.stringValue
    }

    func type(_ text: String, into name: String, file: StaticString = #filePath, line: UInt = #line) {
        guard let field = find(name, as: NSTextField.self) else {
            return XCTFail("no text field with identifier '\(name)'", file: file, line: line)
        }
        field.stringValue = text
        // Post the notification AppKit sends when the user edits a text field.
        NotificationCenter.default.post(name: NSControl.textDidChangeNotification, object: field)
    }

    /// Types into a multiline editor `NSTextView` (such as Notes).
    func type(
        _ text: String, intoNotes name: String, file: StaticString = #filePath, line: UInt = #line
    ) {
        guard let notes = find(name, as: NSTextView.self) else {
            return XCTFail("no text view with identifier '\(name)'", file: file, line: line)
        }
        notes.string = text
        // Notify the delegate just as interactive typing does.
        notes.delegate?.textDidChange?(
            Notification(name: NSText.didChangeNotification, object: notes))
    }

    /// Selects an option by title in a pop-up button.
    func choose(
        _ title: String, from name: String, file: StaticString = #filePath, line: UInt = #line
    ) {
        guard let button = find(name, as: NSPopUpButton.self) else {
            return XCTFail("no pop-up button with identifier '\(name)'", file: file, line: line)
        }
        XCTAssertTrue(button.isEnabled, "pop-up button '\(name)' is disabled", file: file, line: line)
        guard button.itemTitles.contains(title) else {
            return XCTFail("pop-up button '\(name)' has no item titled '\(title)'", file: file, line: line)
        }
        button.selectItem(withTitle: title)
        _ = button.sendAction(button.action, to: button.target)
    }

    /// Returns the sidebar scope labels in display order.
    func placesListed() -> [String] {
        controller.root.vault?.sidebar.placeLabels ?? []
    }

    /// Returns the currently selected sidebar row's label.
    func placeChosen() -> String? {
        guard let table = find("vault.sidebar", as: NSTableView.self), table.selectedRow >= 0,
            let cell = table.view(atColumn: 0, row: table.selectedRow, makeIfNecessary: true)
                as? NSTableCellView
        else { return nil }
        return cell.textField?.stringValue
    }

    /// Selects a sidebar scope by label.
    func choosePlace(_ label: String, file: StaticString = #filePath, line: UInt = #line) {
        guard controller.root.vault?.sidebar.choosePlace(labelled: label) == true else {
            return XCTFail("sidebar has no scope labeled '\(label)'", file: file, line: line)
        }
        RunLoop.main.run(until: Date().addingTimeInterval(0.05))
    }

    /// Selects an item row in the vault list by display name.
    func selectItem(named name: String, file: StaticString = #filePath, line: UInt = #line) {
        guard let table = find("vault.list", as: NSTableView.self),
            let row = namesListed().firstIndex(of: name)
        else {
            return XCTFail("'\(name)' is not in the item list", file: file, line: line)
        }
        table.selectRowIndexes([row], byExtendingSelection: false)
        RunLoop.main.run(until: Date().addingTimeInterval(0.05))
    }

    /// Reads the displayed item names from the vault list table cells.
    func namesListed() -> [String] {
        guard let table = find("vault.list", as: NSTableView.self) else { return [] }
        RunLoop.main.run(until: Date().addingTimeInterval(0.05))
        return (0..<table.numberOfRows).map { row in
            let cell = table.view(atColumn: 0, row: row, makeIfNecessary: true) as? NSTableCellView
            return cell?.textField?.stringValue ?? "?"
        }
    }

    func click(_ name: String, file: StaticString = #filePath, line: UInt = #line) {
        guard let button = find(name, as: NSButton.self) else {
            return XCTFail("no button with identifier '\(name)'", file: file, line: line)
        }
        XCTAssertTrue(button.isEnabled, "button '\(name)' is disabled", file: file, line: line)
        button.performClick(nil)
    }

    /// Captures a PNG screenshot of the off-screen window when `NW_RENDER_DIR` is set,
    /// allowing visual inspection without displaying windows on screen.
    func render(as name: String) {
        // Render from the theme frame superview so the title bar and toolbar are included.
        guard let directory = ProcessInfo.processInfo.environment["NW_RENDER_DIR"],
            !directory.isEmpty, let view = window.contentView?.superview ?? window.contentView
        else { return }
        window.layoutIfNeeded()
        view.layoutSubtreeIfNeeded()
        guard let bitmap = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { return }
        view.cacheDisplay(in: view.bounds, to: bitmap)
        // Off-screen rendering omits rows backed by the sidebar's NSVisualEffectView, so
        // composite the sidebar table explicitly on top.
        if let table = find("vault.sidebar", as: NSTableView.self),
            let rows = table.bitmapImageRepForCachingDisplay(in: table.visibleRect),
            let context = NSGraphicsContext(bitmapImageRep: bitmap)
        {
            table.cacheDisplay(in: table.visibleRect, to: rows)
            NSGraphicsContext.saveGraphicsState()
            NSGraphicsContext.current = context
            rows.draw(in: table.convert(table.visibleRect, to: view))
            NSGraphicsContext.restoreGraphicsState()
        }
        let folder = URL(fileURLWithPath: directory, isDirectory: true)
        let url = folder.appendingPathComponent("\(name).png")
        try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        try? bitmap.representation(using: .png, properties: [:])?.write(to: url)
    }
}

/// Captures a PNG screenshot of a secondary window (such as Settings) when `NW_RENDER_DIR` is set.
@MainActor
func render(_ window: NSWindow, as name: String) {
    guard let directory = ProcessInfo.processInfo.environment["NW_RENDER_DIR"],
        !directory.isEmpty, let view = window.contentView?.superview ?? window.contentView
    else { return }
    window.layoutIfNeeded()
    view.layoutSubtreeIfNeeded()
    guard let bitmap = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { return }
    view.cacheDisplay(in: view.bounds, to: bitmap)
    let folder = URL(fileURLWithPath: directory, isDirectory: true)
    try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    try? bitmap.representation(using: .png, properties: [:])?
        .write(to: folder.appendingPathComponent("\(name).png"))
}

/// In-memory `DeviceUnlocker` fake simulating Secure Enclave enrollment and biometric/Watch
/// prompts without touching real hardware.
@MainActor
final class FakeDeviceUnlocker: DeviceUnlocker {
    /// Simulated unavailability reasons keyed by unlock method.
    var unavailable: [DeviceProof: String] = [:]
    /// Error thrown by the next `secret(for:reason:)` call (consumed once).
    var nextFailure: DeviceUnlockError?
    /// When `true`, the next `secret(for:reason:)` call suspends until `release()` is called.
    var holdsNextAnswer = false
    private var held: CheckedContinuation<Void, Never>?

    /// Resumes a suspended `secret(for:reason:)` call.
    func release() {
        held?.resume()
        held = nil
    }

    /// Whether a `secret(for:reason:)` call is currently suspended.
    var isHolding: Bool { held != nil }
    /// When `true`, returns a mismatched 32-byte secret to simulate key/handle mismatch.
    var givesAnotherSecret = false
    /// Error thrown by the next `enroll(for:)` call (consumed once).
    var nextEnrolmentFailure: DeviceUnlockError?
    /// Length in bytes of generated secrets (core requires at least 32 bytes).
    var secretLength = 32
    /// Sets of proofs passed to each successful `enroll(for:)` call, in order.
    private(set) var enrolments: [Set<DeviceProof>] = []
    private(set) var reasons: [String] = []
    private var kept: [Data: (secret: Data, proofs: Set<DeviceProof>)] = [:]

    func unavailability(of proof: DeviceProof) -> String? {
        unavailable[proof]
    }

    func enroll(for proofs: Set<DeviceProof>) throws -> (secret: Data, handle: Data) {
        if let failure = nextEnrolmentFailure {
            nextEnrolmentFailure = nil
            throw failure
        }
        // Mirror Secure Enclave behavior: Touch ID enrollment fails without a sensor,
        // whereas Apple Watch enrollment succeeds without a watch in range.
        if proofs.contains(.fingerprint), let why = unavailable[.fingerprint] {
            throw DeviceUnlockError.failed(why)
        }
        enrolments.append(proofs)
        let secret = Data((0..<secretLength).map { _ in UInt8.random(in: 0...255) })
        let handle = Data("handle \(enrolments.count)".utf8)
        kept[handle] = (secret, proofs)
        return (secret, handle)
    }

    func proofs(for handle: Data) -> Set<DeviceProof> {
        kept[handle]?.proofs ?? []
    }

    func secret(for handle: Data, reason: String) async throws -> Data {
        reasons.append(reason)
        if holdsNextAnswer {
            holdsNextAnswer = false
            await withCheckedContinuation { held = $0 }
        }
        if let failure = nextFailure {
            nextFailure = nil
            throw failure
        }
        if givesAnotherSecret {
            return Data(repeating: 9, count: 32)
        }
        guard let kept = kept[handle] else {
            throw DeviceUnlockError.failed("no such handle")
        }
        // Mirror Secure Enclave behavior: fail if none of the enrolled methods is available.
        if kept.proofs.allSatisfy({ unavailable[$0] != nil }) {
            throw DeviceUnlockError.failed("Authentication failure.")
        }
        return kept.secret
    }
}

/// In-memory `LoginItem` fake so tests never modify the user's real macOS Login Items.
@MainActor
final class FakeLoginItem: LoginItem {
    var unavailability: String?
    var isEnabled = false
    var note: String?
    /// Error thrown by the next `setEnabled(_:)` call (consumed once).
    var nextFailure: (any Error)?
    private(set) var changes: [Bool] = []

    func setEnabled(_ enabled: Bool) throws {
        if let failure = nextFailure {
            nextFailure = nil
            throw failure
        }
        changes.append(enabled)
        isEnabled = enabled
    }
}

// MARK: SSH agent test client

/// Minimal OpenSSH agent protocol client over a Unix domain socket.
/// Accepts and returns unframed message payloads (the 4-byte length prefix is handled here).
final class SshAgentClient: @unchecked Sendable {
    private let descriptor: Int32

    /// Connects to the Unix domain socket at `path`, throwing if unavailable.
    init(path: String) throws {
        descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        let room = MemoryLayout.size(ofValue: address.sun_path)
        guard descriptor >= 0, bytes.count < room else {
            throw POSIXError(.ENAMETOOLONG)
        }
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
        let length = socklen_t(MemoryLayout<sockaddr_un>.size)
        let connected = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(descriptor, $0, length)
            }
        }
        guard connected == 0 else {
            let code = POSIXErrorCode(rawValue: errno) ?? .ECONNREFUSED
            Darwin.close(descriptor)
            throw POSIXError(code)
        }
    }

    deinit {
        Darwin.close(descriptor)
    }

    /// Sends a framed message without waiting for a reply.
    func send(_ message: Data) {
        var framed = Self.length(message.count)
        framed.append(message)
        framed.withUnsafeBytes { _ = write(descriptor, $0.baseAddress, $0.count) }
    }

    /// Reads the next framed reply synchronously (do not call on the main thread if the
    /// reply depends on main-thread UI). Returns `nil` if the agent closed the connection.
    func receive() -> Data? {
        guard let length = read(count: 4) else { return nil }
        let count = length.reduce(0) { $0 << 8 | Int($1) }
        return read(count: count)
    }

    /// Sends a message and waits synchronously for its reply.
    func ask(_ message: Data) -> Data? {
        send(message)
        return receive()
    }

    /// Shuts down the socket to simulate a client canceling its request.
    func hangUp() {
        shutdown(descriptor, SHUT_RDWR)
    }

    private func read(count: Int) -> Data? {
        var data = Data(count: count)
        var filled = 0
        while filled < count {
            let got = data.withUnsafeMutableBytes {
                Darwin.read(descriptor, $0.baseAddress! + filled, count - filled)
            }
            guard got > 0 else { return nil }
            filled += got
        }
        return data
    }

    private static func length(_ count: Int) -> Data {
        Data([UInt8(count >> 24 & 0xff), UInt8(count >> 16 & 0xff), UInt8(count >> 8 & 0xff), UInt8(count & 0xff)])
    }

    /// Encodes an SSH wire string (4-byte big-endian length followed by payload).
    static func string(_ bytes: Data) -> Data {
        var string = length(bytes.count)
        string.append(bytes)
        return string
    }

    static func string(_ text: String) -> Data {
        string(Data(text.utf8))
    }

    /// `SSH_AGENTC_REQUEST_IDENTITIES` (11).
    static let list = Data([11])

    /// Builds an `SSH_AGENTC_SIGN_REQUEST` (13) for `data` using public key `blob`.
    static func sign(with blob: Data, _ data: Data) -> Data {
        var message = Data([13])
        message.append(string(blob))
        message.append(string(data))
        message.append(length(0))
        return message
    }

    /// Builds an OpenSSH `session-bind@openssh.com` extension message marking whether the
    /// agent connection is forwarded to a remote host.
    static func bind(forwarding: Bool) -> Data {
        var message = Data([27])
        message.append(string("session-bind@openssh.com"))
        for part in ["the server's key", "what names the connection", "the server's signature"] {
            message.append(string(part))
        }
        message.append(forwarding ? 1 : 0)
        return message
    }

    /// Builds an SSH public-key userauth payload for logging in as `user` with `blob`.
    static func login(as user: String, with blob: Data) -> Data {
        var data = string("what names the connection")
        data.append(50)
        for part in [user, "ssh-connection", "publickey"] {
            data.append(string(part))
        }
        data.append(1)
        data.append(string("ssh-ed25519"))
        data.append(string(blob))
        return data
    }

    /// Builds an `SSHSIG` payload matching `ssh-keygen -Y sign` for `namespace`.
    static func sshsig(namespace: String) -> Data {
        var data = Data("SSHSIG".utf8)
        data.append(string(namespace))
        data.append(string(""))
        data.append(string("sha512"))
        data.append(string(Data(repeating: 7, count: 64)))
        return data
    }

    /// Returns `true` if `answer` is a valid Ed25519 `SSH_AGENT_SIGN_RESPONSE` (14).
    static func isSignature(_ answer: Data?) -> Bool {
        guard let answer, answer.first == 14 else { return false }
        var expected = Data([14])
        expected.append(length(4 + 11 + 4 + 64))
        expected.append(string("ssh-ed25519"))
        expected.append(length(64))
        return answer.count == expected.count + 64 && answer.starts(with: expected)
    }

    /// `SSH_AGENT_FAILURE` (5).
    static let failure = Data([5])
}

/// Thread-safe box holding an asynchronous reply from the SSH agent.
final class SshAnswer: @unchecked Sendable {
    private let lock = NSLock()
    private var answer: Data??

    fileprivate func arrived(_ data: Data?) {
        lock.lock()
        answer = .some(data)
        lock.unlock()
    }

    /// Reply payload once received: `nil` while pending, `.some(nil)` if the agent disconnected.
    var value: Data?? {
        lock.lock()
        defer { lock.unlock() }
        return answer
    }
}

extension SshAgentClient {
    /// Sends a message and reads the reply on a background thread so the main thread remains
    /// free to handle approval prompts.
    func askInBackground(_ message: Data) -> SshAnswer {
        let answer = SshAnswer()
        send(message)
        Thread.detachNewThread { [self] in
            answer.arrived(receive())
        }
        return answer
    }
}

extension XCTestCase {
    /// Connects to `core`'s SSH agent socket, retrying until the listener comes up.
    @MainActor
    func sshClient(for core: Core, file: StaticString = #filePath, line: UInt = #line) throws
        -> SshAgentClient
    {
        let path = core.sshSetup.address
        let deadline = Date().addingTimeInterval(20)
        while true {
            do {
                return try SshAgentClient(path: path)
            } catch {
                if Date() > deadline {
                    XCTFail("timed out waiting for SSH agent socket: \(error)", file: file, line: line)
                    throw error
                }
                RunLoop.main.run(until: Date().addingTimeInterval(0.02))
            }
        }
    }

    /// Pumps the main run loop until `isSo()` returns `true` or `timeout` elapses.
    @MainActor
    func waitUntil(
        _ what: String, timeout: TimeInterval = 30, file: StaticString = #filePath,
        line: UInt = #line, _ isSo: () -> Bool
    ) {
        let deadline = Date().addingTimeInterval(timeout)
        while !isSo() {
            if Date() > deadline {
                XCTFail("timed out waiting for \(what)", file: file, line: line)
                return
            }
            RunLoop.main.run(until: Date().addingTimeInterval(0.01))
        }
    }

    /// Pumps the main run loop until an asynchronous SSH agent reply arrives.
    @MainActor
    func value(
        of answer: SshAnswer, timeout: TimeInterval = 30, file: StaticString = #filePath,
        line: UInt = #line
    ) -> Data? {
        let deadline = Date().addingTimeInterval(timeout)
        while answer.value == nil {
            if Date() > deadline {
                XCTFail("timed out waiting for SSH agent reply", file: file, line: line)
                return nil
            }
            RunLoop.main.run(until: Date().addingTimeInterval(0.01))
        }
        return answer.value ?? nil
    }
}

/// In-memory `AutoFillSystem` fake recording suggestion writes, removals, and settings opens
/// without touching `ASCredentialIdentityStore`.
@MainActor
final class FakeAutoFill: AutoFillSystem {
    var isAvailable = true
    var isListening: Bool?
    var enabled = true
    var canShowSettings = true
    /// Snapshots passed to `replaceSuggestions(with:passkeys:)`, in order.
    private(set) var written: [[FillIdentity]] = []
    /// The passkeys passed along with each of them.
    private(set) var writtenPasskeys: [[PasskeyIdentity]] = []
    /// Number of times `removeSuggestions()` was called.
    private(set) var removals = 0
    /// Number of times `showSettings()` was called.
    private(set) var settingsShown = 0

    func isEnabled() async -> Bool { enabled }

    func replaceSuggestions(with identities: [FillIdentity], passkeys: [PasskeyIdentity]) async {
        written.append(identities)
        writtenPasskeys.append(passkeys)
    }

    func removeSuggestions() async {
        removals += 1
    }

    func showSettings() {
        settingsShown += 1
    }
}

/// In-memory `TypingSystem` fake replacing global hotkeys, Accessibility checks, and
/// synthetic keystroke injection in tests.
@MainActor
final class FakeTyping: TypingSystem {
    /// Simulated Accessibility permission state.
    var isTrusted = true
    /// Whether registering the primary Auto-Type shortcut succeeds.
    var givesShortcut = true
    /// Row indices whose field shortcut registration should fail (e.g., taken by another app).
    var refusedFields: Set<Int> = []
    /// Simulated Accessibility frame of the currently focused UI element.
    var focused: CGRect?
    /// Simulated frontmost app and set of running PIDs.
    var inFront: TypingFront?
    var running: Set<pid_t> = []
    var changed: (@MainActor () -> Void)?
    /// Active keyboard layout (defaults to US QWERTY; change via `layOut(_:)`).
    private(set) var keyboard = KeyboardLayout.american
    var keyboardChanged: (@MainActor () -> Void)?
    /// Simulates modifier keys being held down during a shortcut press.
    var modifiersAreDown = false

    /// History of primary shortcut registrations (including `nil` unregistrations).
    private(set) var shortcuts: [TypingShortcut?] = []
    /// History of field-shortcut maps registered while a floating panel is open.
    private(set) var fieldShortcuts: [[Int: TypingShortcut]] = []
    private(set) var trustAsked = 0
    private(set) var trustSettingsShown = 0
    private(set) var broughtForward: [pid_t] = []
    /// Strings emitted via `type(_:)`, in order.
    private(set) var typed: [String] = []
    /// Currently registered primary shortcut and per-field shortcuts.
    private(set) var listenedFor: TypingShortcut?
    private(set) var listenedForFields: [Int: TypingShortcut] = [:]
    private var pressed: (@MainActor () -> Void)?
    private var fieldPressed: (@MainActor (Int) -> Void)?
    private var waiting: [@MainActor (Bool) -> Void] = []

    func askToBeTrusted() {
        trustAsked += 1
    }

    func showTrustSettings() {
        trustSettingsShown += 1
    }

    func listen(for shortcut: TypingShortcut?, pressed: @escaping @MainActor () -> Void) -> Bool {
        shortcuts.append(shortcut)
        listenedFor = givesShortcut ? shortcut : nil
        self.pressed = listenedFor != nil ? pressed : nil
        return listenedFor != nil
    }

    func listen(
        forFields shortcuts: [Int: TypingShortcut], pressed: @escaping @MainActor (Int) -> Void
    ) -> Set<Int> {
        fieldShortcuts.append(shortcuts)
        listenedForFields = shortcuts.filter { !refusedFields.contains($0.key) }
        fieldPressed = listenedForFields.isEmpty ? nil : pressed
        return Set(listenedForFields.keys)
    }

    func whenModifiersAreUp(_ then: @escaping @MainActor (Bool) -> Void) {
        if modifiersAreDown {
            waiting.append(then)
        } else {
            then(true)
        }
    }

    func front() -> TypingFront? {
        inFront
    }

    func frontApp() -> pid_t? {
        inFront?.app
    }

    func focusedFrame() -> CGRect? {
        focused
    }

    func isInFront(_ app: pid_t) -> Bool {
        inFront?.app == app
    }

    func isRunning(_ app: pid_t) -> Bool {
        running.contains(app)
    }

    func bringForward(_ app: pid_t) {
        broughtForward.append(app)
    }

    func type(_ text: [UInt16]) {
        typed.append(String(decoding: text, as: UTF16.self))
    }

    /// Triggers the primary Auto-Type shortcut callback if currently registered.
    func press() {
        pressed?()
    }

    /// Simulates pressing `keys`, holding any modifier flags until `letGo()` is called.
    /// Returns `true` if `keys` matched either the primary shortcut or a field shortcut.
    @discardableResult
    func press(_ keys: TypingShortcut) -> Bool {
        modifiersAreDown = keys.control || keys.option || keys.shift || keys.command
        if keys == listenedFor, let pressed {
            pressed()
            return true
        }
        if let field = listenedForFields.first(where: { $0.value == keys })?.key, let fieldPressed {
            fieldPressed(field)
            return true
        }
        return false
    }

    /// Simulates releasing all modifier keys and notifies waiting callbacks.
    func letGo() {
        modifiersAreDown = false
        let waited = waiting
        waiting = []
        for then in waited {
            then(true)
        }
    }

    /// Simulates modifier-release timeout (user held the keys past the wait limit).
    func holdTooLong() {
        let waited = waiting
        waiting = []
        for then in waited {
            then(false)
        }
    }

    /// Switches the simulated keyboard layout and notifies listeners.
    func layOut(_ keyboard: KeyboardLayout) {
        self.keyboard = keyboard
        keyboardChanged?()
    }

    /// Changes the simulated frontmost app (or `nil` for NativeWarden) and notifies listeners.
    func bring(_ front: TypingFront?) {
        inFront = front
        if let front {
            running.insert(front.app)
        }
        changed?()
    }

    /// Simulates an app terminating and notifies listeners.
    func quit(_ app: pid_t) {
        running.remove(app)
        if inFront?.app == app {
            inFront = nil
        }
        changed?()
    }
}

// MARK: Core test helpers

extension Core {
    /// Runs a command and automatically confirms any resulting core confirmation prompt.
    func meaning(_ command: (Core) -> Void) {
        command(self)
        if snapshot.confirm != nil {
            answerConfirm(true)
        }
    }

    /// Logs in directly against `server`, enabling plain HTTP automatically for local test servers.
    func login(server: String, email: String, password: String) {
        setLoginServer(server)
        setLoginAllowsUnencrypted(true)
        login(email: email, password: password)
    }
}
