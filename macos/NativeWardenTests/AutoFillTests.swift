import AppKit
import AuthenticationServices
import XCTest

@testable import NativeWarden

/// Tests for macOS AutoFill: the Credential Provider extension UI, its IPC socket with the
/// main app, and credential suggestion syncing with the system.
///
/// The extension view controller is hosted directly in an off-screen test window against an
/// in-process `Core`, without invoking system AutoFill APIs.
@MainActor
final class AutoFillTests: XCTestCase {
    private var core: Core!
    private var socket: URL!
    private var password = ""
    private var outcomes: [FillViewController.Outcome] = []
    private var shown: FillViewController?
    private var window: NSWindow?

    /// Opens a test vault containing the AutoFill login fixtures and sets up a temporary
    /// socket path. Called at the start of each test rather than in `async setUp()` because
    /// unlocking pumps the main run loop.
    private func open() throws {
        core = try makeUnlockedCore(in: self, withFillLogins: true)
        password = try Vector(named: Vector.classic).password
        // Keep the socket path short to stay within Unix domain socket limits.
        socket = FileManager.default.temporaryDirectory
            .appendingPathComponent("nwf-\(UUID().uuidString.prefix(8)).sock")
        outcomes = []
    }

    override func tearDown() async throws {
        window?.close()
        window = nil
        shown = nil
        if let socket {
            try? FileManager.default.removeItem(at: socket)
        }
        core = nil
    }

    /// Starts the app's AutoFill socket listener and waits until the socket file appears.
    private func serve() {
        XCTAssertTrue(core.serveFills(at: socket, allowing: nil))
        waitUntil("AutoFill socket is listening") { FileManager.default.fileExists(atPath: self.socket.path) }
    }

    /// Requests a credential silently (without UI), matching how macOS handles QuickType
    /// suggestions. Returns `nil` when user interaction is required.
    private func quietly(
        _ filler: Filler, _ wanted: FillViewController.Wanted, record: String
    ) -> FillViewController.Outcome? {
        final class Answer {
            var given: FillViewController.Outcome??
        }
        let answer = Answer()
        Task {
            answer.given = .some(
                await FillViewController.withoutInterface(
                    filler: filler, wanted: wanted, record: record))
        }
        waitUntil("extension responds") { answer.given != nil }
        return answer.given ?? nil
    }

    /// Creates a `Filler` client configured for `address`, if provided.
    private func filler(for address: String? = "https://www.example.com/login") throws -> Filler {
        let filler = try XCTUnwrap(Filler(socket: socket.path, peers: nil))
        if let address {
            filler.addTarget(address, isURL: true)
        }
        return filler
    }

    /// Hosts `FillViewController` in an off-screen window and starts it.
    @discardableResult
    private func show(
        _ filler: Filler, wanted: FillViewController.Wanted = .password, record: String? = nil,
        subject: String? = "www.example.com"
    ) -> FillViewController {
        let fill = FillViewController(
            filler: filler, wanted: wanted, record: record, subject: subject
        ) { [unowned self] outcome in
            outcomes.append(outcome)
        }
        let window = NSWindow(contentViewController: fill)
        window.isReleasedWhenClosed = false
        self.window?.close()
        self.window = window
        shown = fill
        fill.start()
        return fill
    }

    private func find<View: NSView>(_ name: String, as type: View.Type = View.self) -> View? {
        func search(_ view: NSView) -> View? {
            if view.isHidden { return nil }
            if view.identifier?.rawValue == name, let match = view as? View { return match }
            return view.subviews.lazy.compactMap(search).first
        }
        return shown.flatMap { search($0.view) }
    }

    private func text(_ name: String) -> String? {
        find(name, as: NSTextField.self)?.stringValue
    }

    private func settled(on screen: FillViewController.Screen, _ fill: FillViewController) {
        waitUntil("extension settles on \(screen)") { fill.screen == screen && !fill.isBusy }
    }

    private func type(_ text: String, into name: String) throws {
        let field = try XCTUnwrap(find(name, as: NSTextField.self))
        field.stringValue = text
        _ = field.sendAction(field.action, to: field.target)
    }

    private func click(_ name: String) throws {
        let button = try XCTUnwrap(find(name, as: NSButton.self))
        XCTAssertTrue(button.isEnabled, name)
        button.performClick(nil)
    }

    private func isCode(_ text: String?) -> Bool {
        text?.count == 6 && text?.allSatisfy(\.isNumber) == true
    }

    func testALoginForThePageIsChosenFromAListAndTheRestCanBeLookedFor() throws {
        try open()
        serve()
        let fill = show(try filler())
        settled(on: .list, fill)
        // Only the domain-matched login appears; the host-matched admin login and trashed
        // login are excluded.
        XCTAssertEqual(fill.rows.map(\.name), ["Example"])
        XCTAssertEqual(fill.selected?.username, "me@example.com")
        XCTAssertEqual(text("fill.message"), "Logins for www.example.com")
        XCTAssertEqual(find("fill.primary", as: NSButton.self)?.title, "Fill")
        XCTAssertNil(find("fill.password"))
        XCTAssertNil(find("fill.empty"))
        if let window { render(window, as: "autofill-list") }

        // Searching looks across the entire vault.
        try type("guard", into: "fill.search")
        waitUntil("search results arrive") { fill.rows.map(\.name) == ["Guarded"] }
        XCTAssertEqual(fill.selected?.asksAgain, true)
        try type("no such thing", into: "fill.search")
        waitUntil("empty search results") { fill.rows.isEmpty && !fill.isBusy }
        XCTAssertEqual(text("fill.empty"), "No matching logins found.")
        XCTAssertEqual(find("fill.primary", as: NSButton.self)?.isEnabled, false)
        try type("", into: "fill.search")
        waitUntil("matching page logins restored") { fill.rows.map(\.name) == ["Example"] }

        // Clicking Fill returns the selected credentials.
        try click("fill.primary")
        waitUntil("credentials returned") { !self.outcomes.isEmpty }
        XCTAssertEqual(
            outcomes, [.password(username: "me@example.com", password: "example-password")])

        // A page with no matching logins shows an empty state while still allowing search.
        let elsewhere = show(try filler(for: "https://example.net"), subject: "example.net")
        settled(on: .list, elsewhere)
        XCTAssertTrue(elsewhere.rows.isEmpty)
        XCTAssertEqual(
            text("fill.empty"),
            "No matching logins found. Search to browse all logins in your vault.")
        if let window { render(window, as: "autofill-empty") }
        try click("fill.cancel")
        XCTAssertEqual(outcomes.last, .cancelled)
    }

    func testWhatIsTypedIntoTheSearchStaysWhileTheListFollowsIt() throws {
        try open()
        serve()
        let fill = show(try filler())
        settled(on: .list, fill)
        let field = try XCTUnwrap(find("fill.search", as: NSSearchField.self))
        let window = try XCTUnwrap(self.window)

        // Simulate incremental typing through the field editor while async search results
        // arrive between keystrokes. Regression test: updating the list used to select all
        // text in the search field so the next keystroke overwrote what was typed.
        func press(_ key: String) throws {
            if field.currentEditor() == nil {
                XCTAssertTrue(window.makeFirstResponder(field))
            }
            let editor = try XCTUnwrap(field.currentEditor() as? NSTextView)
            editor.insertText(key, replacementRange: NSRange(location: NSNotFound, length: 0))
            // Trigger the search action manually since the window is off-screen.
            _ = field.sendAction(field.action, to: field.target)
        }
        // Give the app time to respond and refresh the table.
        func letTheListComeBack() {
            RunLoop.current.run(until: Date().addingTimeInterval(0.4))
        }
        try press("g")
        letTheListComeBack()
        XCTAssertEqual(field.stringValue, "g")
        try press("u")
        letTheListComeBack()
        XCTAssertEqual(field.stringValue, "gu")
        try press("a")
        XCTAssertEqual(field.stringValue, "gua")
        // The list should reflect the typed search query, not the original page matches.
        waitUntil("search matches Guarded") { fill.rows.map(\.name) == ["Guarded"] }
        XCTAssertNotNil(field.currentEditor(), "field editor should remain active")
    }

    func testTheCodeOfALoginThatWasFilledInIsOfferedByTheAppAfterwards() throws {
        try open()
        serve()
        XCTAssertNil(core.snapshot.code)
        let fill = show(try filler())
        settled(on: .list, fill)
        try click("fill.primary")
        waitUntil("credentials returned") { !self.outcomes.isEmpty }
        XCTAssertEqual(
            outcomes, [.password(username: "me@example.com", password: "example-password")])
        // After filling username and password for a login that has TOTP, the main app
        // offers the verification code so the user can type or copy it on the next step.
        waitUntil("app offers verification code") { self.core.snapshot.code != nil }
        let offered = try XCTUnwrap(core.snapshot.code)
        XCTAssertEqual(offered.login, "Example")
        XCTAssertTrue(isCode(core.offeredCode(offer: offered.offer)?.code))

        // Filling a login without a TOTP secret leaves any existing code offer untouched.
        let router = show(try filler(for: "http://192.168.1.1/login"), subject: "192.168.1.1")
        settled(on: .list, router)
        XCTAssertEqual(router.selected?.username, nil)
        try click("fill.primary")
        waitUntil("second credentials returned") { self.outcomes.count == 2 }
        XCTAssertEqual(outcomes.last, .password(username: "", password: "router-password"))
        RunLoop.main.run(until: Date().addingTimeInterval(0.2))
        XCTAssertEqual(core.snapshot.code, offered)

        // When the system requests and receives the verification code directly, dismiss the offer.
        let code = show(try filler(), wanted: .code)
        settled(on: .list, code)
        try click("fill.primary")
        waitUntil("verification code returned") { self.outcomes.count == 3 }
        guard case .code(let given) = outcomes.last else {
            return XCTFail("expected a verification code outcome")
        }
        XCTAssertTrue(isCode(given))
        waitUntil("code offer dismissed") { self.core.snapshot.code == nil }
    }

    func testALockedVaultIsUnlockedRightWhereTheLoginIsAskedFor() throws {
        try open()
        serve()
        core.lock()
        let fill = show(try filler())
        settled(on: .locked, fill)
        XCTAssertEqual(
            text("fill.message"),
            "Unlock vault for \(core.snapshot.account?.email ?? "nobody").")
        XCTAssertNil(find("fill.list"))
        XCTAssertNil(find("fill.search"))
        // Device unlock is not enrolled, so the Touch ID/Watch button is hidden.
        XCTAssertNil(find("fill.device"))
        if let window { render(window, as: "autofill-locked") }

        try type("not the password", into: "fill.password")
        waitUntil("wrong password error") { self.text("fill.problem") != nil && !fill.isBusy }
        XCTAssertEqual(fill.screen, .locked)
        XCTAssertEqual(text("fill.problem"), "Incorrect master password.")
        XCTAssertEqual(core.snapshot.screen, .locked)

        // Entering the correct master password unlocks both the extension and the main app.
        try type(password, into: "fill.password")
        settled(on: .list, fill)
        XCTAssertNil(find("fill.problem"))
        XCTAssertEqual(fill.rows.map(\.name), ["Example"])
        waitUntil("main app vault unlocks") { self.core.snapshot.screen == .unlocked }
    }

    func testAVaultThatOpensWithTheDeviceIsUnlockedByTheAppWhenTheSheetAsks() throws {
        try open()
        serve()
        // Enroll a fake device unlocker and attach `FillUnlocker` to handle extension requests.
        let device = FakeDeviceUnlocker()
        var (secret, handle) = try device.enroll(for: [.fingerprint])
        core.enableDeviceUnlock(secret: secret, handle: handle, password: password)
        wait(for: core, toShow: "device unlock enabled", timeout: 60) {
            $0.activity == .idle && $0.deviceUnlock
        }
        secret.resetBytes(in: 0..<secret.count)
        XCTAssertTrue(core.snapshot.deviceUnlock)
        let unlocker = FillUnlocker(core: core, deviceUnlocker: device)
        core.lock()

        // The extension triggers device unlock automatically once. If canceled, the vault
        // stays locked and falls back to the master password field.
        device.nextFailure = .cancelled
        let fill = show(try filler())
        waitUntil("device unlock prompted") { device.reasons.count == 1 && !unlocker.isAsking }
        XCTAssertEqual(device.reasons, ["unlock your vault to fill a login"])
        settled(on: .locked, fill)
        XCTAssertNotNil(find("fill.password"))
        XCTAssertEqual(
            find("fill.device", as: NSButton.self)?.title, "Use Touch ID or Apple Watch")
        if let window { render(window, as: "autofill-locked-device") }
        settle(1.5)
        XCTAssertEqual(device.reasons.count, 1, "should not re-prompt automatically after cancel")
        XCTAssertEqual(core.snapshot.screen, .locked)

        // Clicking the device unlock button re-prompts, unlocks the vault, and advances to the list.
        try click("fill.device")
        settled(on: .list, fill)
        XCTAssertEqual(device.reasons.count, 2)
        XCTAssertEqual(fill.rows.map(\.name), ["Example"])
        XCTAssertEqual(core.snapshot.screen, .unlocked)

        // Logins requiring master password reprompt do not offer device unlock.
        try type("guard", into: "fill.search")
        waitUntil("search results arrive") { fill.rows.map(\.name) == ["Guarded"] }
        try click("fill.primary")
        settled(on: .asksAgain(FillLogins.guarded), fill)
        XCTAssertNil(find("fill.device"))
        XCTAssertEqual(device.reasons.count, 2)
    }

    func testTheSheetGoesOnByItselfWhenTheVaultIsUnlockedOrTheAppOpenedSomewhereElse() throws {
        try open()
        // With no listener, the extension reports that NativeWarden is not running.
        let fill = show(try filler())
        settled(on: .unreachable, fill)
        // When the user opens the locked app manually, the extension detects it and shows
        // the unlock prompt.
        core.lock()
        serve()
        settled(on: .locked, fill)
        XCTAssertNotNil(find("fill.password"))
        // Unlocking in the main app automatically advances the extension to the login list.
        core.unlock(password: password)
        settled(on: .list, fill)
        XCTAssertNil(find("fill.password"))
        XCTAssertEqual(fill.rows.map(\.name), ["Example"])
        XCTAssertTrue(outcomes.isEmpty)
    }

    func testTheAppIsToldToStartWithoutAWindowByWordThatIsGoodForOneStart() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("nwq-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: directory) }

        // No marker present: normal launch showing a window.
        XCTAssertFalse(FillPlace.takeQuietStart(in: directory))
        // The extension writes a one-shot quiet-start marker consumed on the next launch.
        FillPlace.askForQuietStart(in: directory)
        XCTAssertTrue(FillPlace.takeQuietStart(in: directory))
        XCTAssertFalse(FillPlace.takeQuietStart(in: directory))
        // Stale markers from an abandoned launch are ignored and removed.
        FillPlace.askForQuietStart(in: directory)
        XCTAssertFalse(
            FillPlace.takeQuietStart(in: directory, now: Date().addingTimeInterval(600)))
        XCTAssertFalse(FillPlace.takeQuietStart(in: directory))
        // Missing app group directory is a safe no-op.
        FillPlace.askForQuietStart(in: nil)
        XCTAssertFalse(FillPlace.takeQuietStart(in: nil))
    }

    func testALoginThatAsksForTheMasterPasswordAgainGivesNothingWithoutIt() throws {
        try open()
        serve()
        // Silent QuickType fulfillment must defer to UI when reprompt is required.
        XCTAssertNil(quietly(try filler(for: nil), .password, record: FillLogins.guarded))

        // macOS then opens the extension UI to request the master password.
        let fill = show(try filler(for: nil), record: FillLogins.guarded, subject: "example.org")
        settled(on: .asksAgain(FillLogins.guarded), fill)
        XCTAssertEqual(text("fill.message"), "This login requires your master password.")
        if let window { render(window, as: "autofill-asks-again") }
        try type("not the password", into: "fill.password")
        waitUntil("wrong password error") { self.text("fill.problem") != nil && !fill.isBusy }
        XCTAssertEqual(fill.screen, .asksAgain(FillLogins.guarded))
        XCTAssertEqual(text("fill.problem"), "Incorrect master password.")
        XCTAssertTrue(outcomes.isEmpty)
        try type(password, into: "fill.password")
        waitUntil("credentials returned") { !self.outcomes.isEmpty }
        XCTAssertEqual(
            outcomes, [.password(username: "guarded@example.org", password: "guarded-password")])
    }

    func testASuggestionThatWasChosenIsGivenWithoutAnythingBeingShown() throws {
        try open()
        serve()
        let filler = try filler(for: nil)
        XCTAssertEqual(
            quietly(filler, .password, record: FillLogins.example),
            .password(username: "me@example.com", password: "example-password"))
        // The app offers the login's TOTP code, just as when selected from the list.
        waitUntil("app offers verification code") { self.core.snapshot.code?.login == "Example" }

        // When macOS requests the TOTP code directly, return it and dismiss the app's offer.
        guard case .code(let code) = quietly(filler, .code, record: FillLogins.example) else {
            return XCTFail("expected a verification code outcome")
        }
        XCTAssertTrue(isCode(code))
        waitUntil("code offer dismissed") { self.core.snapshot.code == nil }
        // Logins without TOTP and missing item IDs return `.notFound`.
        XCTAssertEqual(quietly(filler, .code, record: FillLogins.router), .notFound)
        XCTAssertEqual(quietly(filler, .password, record: "no such item"), .notFound)

        // A locked vault or unreachable app requires UI interaction (`nil`).
        core.lock()
        XCTAssertNil(quietly(filler, .password, record: FillLogins.example))
        let nobody = try XCTUnwrap(Filler(socket: socket.path + ".nobody", peers: nil))
        XCTAssertNil(quietly(nobody, .password, record: FillLogins.example))
    }

    func testWithTheAppNotRunningItIsOfferedToBeOpenedAndThenAnswers() throws {
        try open()
        // No listener running yet.
        let fill = show(try filler())
        var opened = 0
        fill.openApp = { [unowned self] in
            opened += 1
            // Simulate launching the main app and starting its socket listener.
            serve()
        }
        settled(on: .unreachable, fill)
        XCTAssertEqual(find("fill.primary", as: NSButton.self)?.title, "Open NativeWarden")
        XCTAssertTrue(text("fill.message")?.contains("isn't running") == true)
        if let window { render(window, as: "autofill-not-running") }

        try click("fill.primary")
        settled(on: .list, fill)
        XCTAssertEqual(opened, 1)
        XCTAssertEqual(fill.rows.map(\.name), ["Example"])
    }

    func testEachEndAsksWhetherTheOtherIsItsOwnBeforeAWordIsSaid() throws {
        try open()
        /// Records peer audit tokens received on any thread during IPC authentication.
        final class Seen: @unchecked Sendable {
            private let lock = NSLock()
            private var tokens: [Data] = []
            private var welcome = true
            var last: Data? { lock.withLock { tokens.last } }
            var isWelcoming: Bool {
                get { lock.withLock { welcome } }
                set { lock.withLock { welcome = newValue } }
            }
            func asked(_ token: Data) -> Bool {
                lock.withLock {
                    tokens.append(token)
                    return welcome
                }
            }
        }
        let (app, extensionSide) = (Seen(), Seen())
        XCTAssertTrue(
            core.serveFills(at: socket, allowing: FillPeerChecker { app.asked($0) }))

        // When both sides accept the peer, IPC succeeds and each side receives the peer's
        // audit token (in this test, the current process).
        let known = try XCTUnwrap(
            Filler(socket: socket.path, peers: FillPeerChecker { extensionSide.asked($0) }))
        known.addTarget("https://www.example.com/login", isURL: true)
        let fill = show(known)
        settled(on: .list, fill)
        XCTAssertEqual(fill.rows.map(\.name), ["Example"])
        for token in [app.last, extensionSide.last] {
            let token = try XCTUnwrap(token)
            XCTAssertEqual(token.count, 32)
            // Verify macOS resolves the audit token to this test host's code bundle.
            var code: SecCode?
            let attributes = [kSecGuestAttributeAudit: token] as CFDictionary
            XCTAssertEqual(SecCodeCopyGuestWithAttributes(nil, attributes, [], &code), errSecSuccess)
            var onDisk: SecStaticCode?
            XCTAssertEqual(SecCodeCopyStaticCode(try XCTUnwrap(code), [], &onDisk), errSecSuccess)
            var path: CFURL?
            XCTAssertEqual(SecCodeCopyPath(try XCTUnwrap(onDisk), [], &path), errSecSuccess)
            XCTAssertEqual(
                (path as URL?)?.resolvingSymlinksInPath().path,
                Bundle.main.bundleURL.resolvingSymlinksInPath().path)
            // Ad-hoc signed test builds have no development team and must not match one.
            XCTAssertFalse(
                FillPeer.isSigned(auditToken: token, byTeam: "ABCDE12345", as: "app.nativewarden"))
            // A process should not match its own counterpart identifier.
            XCTAssertFalse(FillPeer.isOwn(auditToken: token))
            // Code signing still exposes the bundle identifier even without a team ID.
            let name = try XCTUnwrap(FillPeer.own.identifier)
            XCTAssertEqual(name, Bundle.main.bundleIdentifier)
            XCTAssertTrue(FillPeer.meets("identifier \"\(name)\"", auditToken: token))
            XCTAssertFalse(
                FillPeer.meets(
                    "identifier \"\(FillPeer.counterpart(of: name))\"", auditToken: token))
        }

        // If the extension rejects the peer on the socket, it shows the untrusted screen,
        // sends no credentials, and offers to launch NativeWarden.
        extensionSide.isWelcoming = false
        let wary = try XCTUnwrap(
            Filler(socket: socket.path, peers: FillPeerChecker { extensionSide.asked($0) }))
        let refused = show(wary)
        settled(on: .untrusted, refused)
        XCTAssertEqual(find("fill.primary", as: NSButton.self)?.title, "Open NativeWarden")
        XCTAssertTrue(text("fill.message")?.contains("no data was sent") == true)
        XCTAssertNil(find("fill.password"))
        if let window { render(window, as: "autofill-untrusted") }
        // Launching the genuine app restores trust and displays the login list.
        var opened = 0
        refused.openApp = {
            opened += 1
            extensionSide.isWelcoming = true
        }
        try click("fill.primary")
        settled(on: .list, refused)
        XCTAssertEqual(opened, 1)

        // If the app rejects the connecting peer, it drops the connection so the peer sees
        // `.unreachable`.
        app.isWelcoming = false
        let stranger = try XCTUnwrap(Filler(socket: socket.path, peers: nil))
        settled(on: .unreachable, show(stranger))
    }

    func testWhatMakesAProcessTheOtherHalfIsItsTeamAndItsName() {
        // Signed with the team's own certificate, or re-signed by Apple for the Mac App Store or
        // TestFlight, whose certificates name Apple's team; the team in the signature itself is
        // checked as well (`FillPeer.team(of:)`).
        XCTAssertEqual(
            FillPeer.requirement(forTeam: "ABCDE12345", identifier: "app.nativewarden.autofill"),
            "anchor apple generic and identifier \"app.nativewarden.autofill\""
                + " and (certificate leaf[subject.OU] = \"ABCDE12345\""
                + " or certificate leaf[field.1.2.840.113635.100.6.1.9] exists"
                + " or certificate leaf[field.1.2.840.113635.100.6.1.25.1] exists)")
        // The requirement is one the system accepts.
        var parsed: SecRequirement?
        XCTAssertEqual(
            SecRequirementCreateWithString(
                FillPeer.requirement(forTeam: "ABCDE12345", identifier: "app.nativewarden")!
                    as CFString, [], &parsed),
            errSecSuccess)
        // Each side verifies its counterpart's exact bundle identifier (`.autofill` suffix),
        // rejecting unrelated apps even from the same development team.
        XCTAssertEqual(FillPeer.counterpart(of: "app.nativewarden"), "app.nativewarden.autofill")
        XCTAssertEqual(FillPeer.counterpart(of: "app.nativewarden.autofill"), "app.nativewarden")
        XCTAssertEqual(FillPeer.counterpart(of: "org.example.fork"), "org.example.fork.autofill")
        // Malformed team IDs or bundle identifiers must be rejected before building requirements.
        for notAName in ["", "ABC\" or anchor apple", "ABC DE", "ÄBCDE12345", "A/B"] {
            XCTAssertNil(
                FillPeer.requirement(forTeam: notAName, identifier: "app.nativewarden"), notAName)
            XCTAssertNil(
                FillPeer.requirement(forTeam: "ABCDE12345", identifier: notAName), notAName)
            XCTAssertFalse(
                FillPeer.isSigned(
                    auditToken: Data(count: 32), byTeam: notAName, as: "app.nativewarden"))
        }
        // Empty or zeroed audit tokens must never pass verification.
        for token in [Data(), Data(count: 32)] {
            XCTAssertFalse(
                FillPeer.isSigned(auditToken: token, byTeam: "ABCDE12345", as: "app.nativewarden"))
            XCTAssertFalse(FillPeer.meets("identifier \"app.nativewarden\"", auditToken: token))
        }
        XCTAssertFalse(FillPeer.isOwn(auditToken: Data(count: 32)))
    }

    func testTheSystemIsToldWhereEachLoginBelongsWhileTheVaultIsOpen() throws {
        try open()
        let system = FakeAutoFill()
        let suggestions = FillSuggestions(core: core, system: system)
        waitUntil("suggestions written to system") { !system.written.isEmpty }
        XCTAssertEqual(
            system.written.last,
            [
                FillIdentity(
                    id: FillLogins.example, service: "www.example.com", serviceIsURL: false,
                    username: "me@example.com", hasCode: true),
                FillIdentity(
                    id: "f1110000-0000-4000-8000-000000000002", service: "admin.example.com",
                    serviceIsURL: false, username: "admin", hasCode: false),
                FillIdentity(
                    id: FillLogins.guarded, service: "example.org", serviceIsURL: false,
                    username: "guarded@example.org", hasCode: false),
            ])

        // Locking keeps existing suggestions intact, and unlocking with the same vault
        // avoids redundant writes.
        core.lock()
        settle(0.2)
        core.unlock(password: password)
        waitUntil("vault unlocks") { self.core.snapshot.screen == .unlocked }
        settle(0.2)
        XCTAssertEqual(system.written.count, 1)
        XCTAssertEqual(system.removals, 0)
        // Force a rewrite when the system store may have been cleared (e.g., toggled off and on).
        suggestions.update(forgettingWhatWasWritten: true)
        waitUntil("suggestions rewritten") { system.written.count == 2 }

        // Logging out clears all suggestions from the system store.
        core.meaning { $0.logOut() }
        waitUntil("suggestions removed") { system.removals == 1 }
        XCTAssertEqual(system.written.count, 2)
    }

    func testNothingIsToldToASystemThatTheAppIsNotTurnedOnIn() throws {
        try open()
        let off = FakeAutoFill()
        off.enabled = false
        let suggestions = FillSuggestions(core: core, system: off)
        settle(0.3)
        XCTAssertTrue(off.written.isEmpty)
        // Once enabled in System Settings, the next update populates suggestions.
        off.enabled = true
        suggestions.update()
        waitUntil("suggestions written") { off.written.count == 1 }

        // Leaving System Settings triggers a refresh immediately so suggestions are ready
        // when the user switches straight to a browser. Leaving other apps is ignored.
        let late = FakeAutoFill()
        late.enabled = false
        let waiting = FillSuggestions(core: core, system: late)
        settle(0.3)
        XCTAssertTrue(late.written.isEmpty)
        late.enabled = true
        waiting.left("com.apple.Safari")
        waiting.left(nil)
        settle(0.3)
        XCTAssertTrue(late.written.isEmpty)
        XCTAssertEqual(FillSuggestions.systemSettings, "com.apple.systempreferences")
        waiting.left(FillSuggestions.systemSettings)
        waitUntil("suggestions written after leaving System Settings") { late.written.count == 1 }

        // Builds without AutoFill capability never write suggestions.
        let unavailable = FakeAutoFill()
        unavailable.isAvailable = false
        _ = FillSuggestions(core: core, system: unavailable)
        settle(0.3)
        XCTAssertTrue(unavailable.written.isEmpty)
    }

    func testSettingsSayHowAutoFillStandsAndShowTheWayToTurnItOn() throws {
        try open()
        let stage = Stage(core: core)
        defer { stage.close() }
        func settings(with system: FakeAutoFill) -> SettingsWindowController {
            let settings = SettingsWindowController(
                core: core, deviceUnlocker: stage.device, clipboard: stage.clipboard,
                loginItem: FakeLoginItem(), autoFill: system, typing: FakeTyping())
            // AutoFill lives on its own Settings pane.
            settings.show(.autoFill)
            return settings
        }
        func find<View: NSView>(_ name: String, in window: NSWindow?, as type: View.Type) -> View? {
            func search(_ view: NSView) -> View? {
                if view.isHidden { return nil }
                if view.identifier?.rawValue == name, let match = view as? View { return match }
                return view.subviews.lazy.compactMap(search).first
            }
            return window?.contentView.flatMap(search)
        }
        func status(_ controller: SettingsWindowController) -> String? {
            find("settings.autoFill.status", in: controller.window, as: NSTextField.self)?.stringValue
        }

        // Disabled in System Settings: shows Off status and a button to open settings.
        let off = FakeAutoFill()
        off.enabled = false
        let first = settings(with: off)
        defer { first.window?.close() }
        waitUntil("status shows Off") { status(first) == "Off" }
        let open = try XCTUnwrap(find("settings.autoFill.open", in: first.window, as: NSButton.self))
        XCTAssertEqual(open.title, "Turn On…")
        // Instructions name the System Settings location for the running macOS version.
        XCTAssertEqual(
            find("settings.autoFill.note", in: first.window, as: NSTextField.self)?.stringValue,
            "Turn on NativeWarden \(AutoFillPlace.words()).")
        open.performClick(nil)
        XCTAssertEqual(off.settingsShown, 1)
        // Refreshing after enabling in System Settings updates the status to On.
        off.enabled = true
        first.refreshAutoFill()
        waitUntil("status shows On") { status(first) == "On" }
        XCTAssertEqual(open.title, "AutoFill Settings…")
        if let window = first.window { render(window, as: "settings-autofill") }

        // Builds without the AutoFill extension explain that it is unavailable.
        let none = FakeAutoFill()
        none.isAvailable = false
        let second = settings(with: none)
        defer { second.window?.close() }
        XCTAssertEqual(status(second), "Not Available")
        XCTAssertNil(find("settings.autoFill.open", in: second.window, as: NSButton.self))
        XCTAssertTrue(
            find("settings.autoFill.note", in: second.window, as: NSTextField.self)?
                .stringValue.contains("does not include AutoFill") == true)

        // If the IPC socket failed to start, report Not Working even if enabled in macOS.
        let deaf = FakeAutoFill()
        deaf.isListening = false
        let third = settings(with: deaf)
        defer { third.window?.close() }
        XCTAssertEqual(status(third), "Not Working")
        XCTAssertTrue(
            find("settings.autoFill.note", in: third.window, as: NSTextField.self)?
                .stringValue.contains("could not start listening") == true)
    }

    func testWhereAutoFillIsTurnedOnIsSaidAsEachSystemHasIt() {
        // macOS moved the AutoFill toggle twice across releases, and macOS 12–13 cannot
        // deep-link directly to it, so the instructional text must match each OS version.
        func place(_ major: Int) -> String {
            AutoFillPlace.words(
                on: OperatingSystemVersion(majorVersion: major, minorVersion: 0, patchVersion: 0))
        }
        XCTAssertEqual(place(12), "under Extensions and Password AutoFill in System Preferences")
        XCTAssertEqual(place(13), "under Passwords and Password Options in System Settings")
        XCTAssertEqual(place(14), place(13))
        XCTAssertEqual(place(15), "under AutoFill & Passwords in System Settings")
        XCTAssertEqual(place(27), place(15))
        // The pane's help popover references the same location.
        XCTAssertTrue(
            SettingsWindowController.Pane.autoFill.help?.contains(AutoFillPlace.words()) == true)
    }

    func testWhatAsksIsNamedByItsHost() {
        let page = ASCredentialServiceIdentifier(
            identifier: "https://login.example.com/start?x=1", type: .URL)
        XCTAssertEqual(CredentialProviderViewController.subject(of: page), "login.example.com")
        let app = ASCredentialServiceIdentifier(identifier: "example.org", type: .domain)
        XCTAssertEqual(CredentialProviderViewController.subject(of: app), "example.org")
        // Unsigned test builds have no App Group container, so SystemAutoFill is unavailable.
        XCTAssertFalse(SystemAutoFill().isAvailable)
    }
}
