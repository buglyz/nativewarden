import AppKit
import CryptoKit
import XCTest

@testable import NativeWarden

/// Tests for passkeys on macOS: what the system is told of them, signing in with one and
/// saving a new one through the Credential Provider extension's UI and its IPC socket with the
/// main app, and how a login's passkey is shown and removed.
///
/// As in `AutoFillTests`, the extension view controller is hosted in an off-screen window
/// against an in-process `Core`, without invoking system AutoFill APIs. Signatures are checked
/// the way a website checks them, with CryptoKit against each passkey's public key.
@MainActor
final class PasskeyTests: XCTestCase {
    private var core: Core!
    private var socket: URL!
    private var password = ""
    private var outcomes: [FillViewController.Outcome] = []
    private var shown: FillViewController?
    private var window: NSWindow?
    /// The hash of a request's client data, which the system's WebAuthn client would give.
    private let clientDataHash = Data(repeating: 0x5a, count: 32)

    private func open() throws {
        core = try makeUnlockedCore(in: self, withPasskeys: true)
        password = try Vector(named: Vector.classic).password
        socket = FileManager.default.temporaryDirectory
            .appendingPathComponent("nwp-\(UUID().uuidString.prefix(8)).sock")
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

    private func serve() {
        XCTAssertTrue(core.serveFills(at: socket, allowing: nil))
        waitUntil("AutoFill socket is listening") {
            FileManager.default.fileExists(atPath: self.socket.path)
        }
    }

    /// A client of the app as the extension makes one for a website's request.
    private func filler(for domain: String) throws -> Filler {
        let filler = try XCTUnwrap(Filler(socket: socket.path, peers: nil))
        filler.addTarget(domain, isURL: false)
        return filler
    }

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

    /// Hosts `FillViewController` in an off-screen window and starts it. `record` is the login
    /// the system names along with a passkey chosen in its own list.
    @discardableResult
    private func show(
        _ filler: Filler, wanted: FillViewController.Wanted, record: String? = nil
    ) -> FillViewController {
        let fill = FillViewController(
            filler: filler, wanted: wanted, record: record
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

    /// Checks an assertion as the website would: the authenticator data names the website and
    /// says the user was verified, and the signature over it and the hash of the client data
    /// is by the key the website kept.
    private func check(
        _ assertion: PasskeyAssertion, by passkey: PasskeyLogins.Kept,
        file: StaticString = #filePath, line: UInt = #line
    ) throws {
        XCTAssertEqual(assertion.credentialID, passkey.credentialID, file: file, line: line)
        XCTAssertEqual(assertion.userHandle, passkey.userHandle, file: file, line: line)
        let data = assertion.authenticatorData
        XCTAssertEqual(data.count, 37, file: file, line: line)
        XCTAssertEqual(
            data.prefix(32), Data(SHA256.hash(data: Data(passkey.relyingParty.utf8))),
            file: file, line: line)
        // The user present and verified, and the passkey backed up.
        XCTAssertEqual(data[data.startIndex + 32], 0b0001_1101, file: file, line: line)
        let key = try P256.Signing.PublicKey(derRepresentation: passkey.publicKey)
        let signature = try P256.Signing.ECDSASignature(derRepresentation: assertion.signature)
        XCTAssertTrue(key.isValidSignature(signature, for: data + clientDataHash), file: file, line: line)
        XCTAssertFalse(
            key.isValidSignature(signature, for: data + Data(repeating: 0, count: 32)),
            file: file, line: line)
    }

    func testTheSystemIsToldOfThePasskeysTheVaultHoldsAndOfNoKey() throws {
        try open()
        let passkey = try PasskeyLogins.kept(PasskeyLogins.passkey)
        let guarded = try PasskeyLogins.kept(PasskeyLogins.guarded)
        XCTAssertEqual(
            core.passkeyIdentities(),
            [passkey, guarded].map {
                PasskeyIdentity(
                    id: $0.id, relyingParty: $0.relyingParty, userName: $0.userName,
                    credentialID: $0.credentialID, userHandle: $0.userHandle)
            })

        let system = FakeAutoFill()
        _ = FillSuggestions(core: core, system: system)
        waitUntil("suggestions written to system") { !system.writtenPasskeys.isEmpty }
        XCTAssertEqual(system.writtenPasskeys.last, core.passkeyIdentities())
        XCTAssertEqual(
            system.writtenPasskeys.last?.map(\.relyingParty),
            ["passkeys.example", "guarded-passkeys.example"])
        // The logins are told of as before, with or without a passkey.
        XCTAssertEqual(
            system.written.last?.map(\.username), ["pat", "guard", "home"])

        // Locked, the app has nothing to tell.
        core.lock()
        XCTAssertNil(core.passkeyIdentities())
    }

    func testAPasskeyChosenInTheSystemsListSignsInWithoutASheet() throws {
        try open()
        serve()
        let passkey = try PasskeyLogins.kept(PasskeyLogins.passkey)
        let guarded = try PasskeyLogins.kept(PasskeyLogins.guarded)
        let filler = try filler(for: passkey.relyingParty)
        func request(_ kept: PasskeyLogins.Kept, at relyingParty: String? = nil)
            -> FillViewController.Wanted
        {
            .passkey(
                FillViewController.PasskeyRequest(
                    relyingParty: relyingParty ?? kept.relyingParty, clientDataHash: clientDataHash,
                    credentialID: kept.credentialID))
        }

        guard case .passkey(let assertion)? = quietly(filler, request(passkey), record: passkey.id)
        else { return XCTFail("the passkey signs without a sheet") }
        try check(assertion, by: passkey)

        // A passkey signs for its own website only, and one that is not in the vault not at all.
        XCTAssertEqual(
            quietly(filler, request(passkey, at: "evil.example"), record: passkey.id), .notFound)
        XCTAssertEqual(
            quietly(filler, request(guarded, at: passkey.relyingParty), record: guarded.id),
            .notFound)
        // One that asks for the master password again needs the sheet, as does a locked vault,
        // and as saving a new passkey always does.
        XCTAssertNil(quietly(filler, request(guarded), record: guarded.id))
        let new = NewPasskey(
            relyingParty: passkey.relyingParty, userName: "new", userHandle: Data([1]),
            clientDataHash: clientDataHash)
        XCTAssertNil(quietly(filler, .newPasskey(new), record: ""))
        core.lock()
        XCTAssertNil(quietly(filler, request(passkey), record: passkey.id))
    }

    func testTheSheetOffersAWebsitesPasskeysAndItsLoginsAndSignsInWithTheOneChosen() throws {
        try open()
        serve()
        let passkey = try PasskeyLogins.kept(PasskeyLogins.passkey)
        let request = FillViewController.PasskeyRequest(
            relyingParty: passkey.relyingParty, clientDataHash: clientDataHash)
        let fill = show(try filler(for: passkey.relyingParty), wanted: .passkey(request))
        settled(on: .list, fill)
        XCTAssertEqual(text("fill.message"), "Sign in to passkeys.example")
        // The website's passkey first, then its logins, for a password instead.
        XCTAssertEqual(fill.rows.map(\.name), ["Passkey", "Passkey", "Passkey Home"])
        XCTAssertEqual(fill.rows.map { $0.passkey != nil }, [true, false, false])
        XCTAssertEqual(fill.rows.first?.username, "pat@passkeys.example")
        XCTAssertEqual(fill.rows.first?.passkey, passkey.credentialID)
        XCTAssertEqual(find("fill.primary", as: NSButton.self)?.title, "Sign In")
        if let window { render(window, as: "autofill-passkeys") }

        // What the button does follows the row: a login is filled in, a passkey signs in.
        let list = try XCTUnwrap(find("fill.list", as: NSTableView.self))
        list.selectRowIndexes([1], byExtendingSelection: false)
        XCTAssertEqual(find("fill.primary", as: NSButton.self)?.title, "Fill")
        list.selectRowIndexes([0], byExtendingSelection: false)
        XCTAssertEqual(find("fill.primary", as: NSButton.self)?.title, "Sign In")

        try click("fill.primary")
        waitUntil("the passkey signs") { !self.outcomes.isEmpty }
        guard case .passkey(let assertion) = outcomes[0] else {
            return XCTFail("a passkey's signature is what comes back")
        }
        try check(assertion, by: passkey)

        // A website that names the passkeys it takes is offered those, and no other's.
        outcomes = []
        var named = request
        named.allowed = [try PasskeyLogins.kept(PasskeyLogins.guarded).credentialID]
        let none = show(try filler(for: passkey.relyingParty), wanted: .passkey(named))
        settled(on: .list, none)
        XCTAssertEqual(none.rows.map { $0.passkey != nil }, [false, false])

        // The login chosen from such a list is filled in as a password.
        try click("fill.primary")
        waitUntil("the login is filled in") { !self.outcomes.isEmpty }
        XCTAssertEqual(outcomes, [.password(username: "pat", password: "pat-password")])
    }

    func testAPasskeyInALoginThatAsksForThePasswordAgainSignsOnlyWithIt() throws {
        try open()
        serve()
        let guarded = try PasskeyLogins.kept(PasskeyLogins.guarded)
        let request = FillViewController.PasskeyRequest(
            relyingParty: guarded.relyingParty, clientDataHash: clientDataHash,
            credentialID: guarded.credentialID)
        let fill = show(
            try filler(for: guarded.relyingParty), wanted: .passkey(request), record: guarded.id)
        settled(on: .asksAgain(guarded.id), fill)
        XCTAssertEqual(text("fill.message"), "This login requires your master password.")
        XCTAssertEqual(find("fill.primary", as: NSButton.self)?.title, "Sign In")
        XCTAssertNil(find("fill.list"))

        try type("not the password", into: "fill.password")
        waitUntil("wrong password error") { self.text("fill.problem") != nil && !fill.isBusy }
        XCTAssertEqual(text("fill.problem"), "Incorrect master password.")
        XCTAssertTrue(outcomes.isEmpty)

        try type(password, into: "fill.password")
        waitUntil("the passkey signs") { !self.outcomes.isEmpty }
        guard case .passkey(let assertion) = outcomes[0] else {
            return XCTFail("a passkey's signature is what comes back")
        }
        try check(assertion, by: guarded)
    }

    func testANewPasskeyIsSavedWhereTheSheetIsToldAndOnlyOnceItIsStored() throws {
        try open()
        serve()
        let passkey = try PasskeyLogins.kept(PasskeyLogins.passkey)
        var new = NewPasskey(
            relyingParty: passkey.relyingParty, userName: "new@passkeys.example",
            userHandle: Data("user-new".utf8), clientDataHash: clientDataHash)
        new.algorithms = [-7, -257]
        let fill = show(try filler(for: passkey.relyingParty), wanted: .newPasskey(new))
        settled(on: .list, fill)
        XCTAssertEqual(
            text("fill.message"), "Save a passkey for new@passkeys.example at passkeys.example")
        // A login of its own first, then the website's login that has no passkey yet; the one
        // that has is not somewhere a second could go.
        XCTAssertEqual(fill.rows.map(\.name), ["New Login", "Passkey Home"])
        XCTAssertEqual(fill.selected, FillViewController.newLogin)
        XCTAssertEqual(find("fill.primary", as: NSButton.self)?.title, "Save Passkey")
        if let window { render(window, as: "autofill-new-passkey") }

        // Looking for a login finds it anywhere in the vault, without the row for a new one.
        try type("keyed", into: "fill.search")
        waitUntil("search results arrive") { fill.rows.map(\.name) == ["Keyed Login"] }
        try type("guard", into: "fill.search")
        waitUntil("no login with a passkey is found") { fill.rows.isEmpty }
        try type("", into: "fill.search")
        waitUntil("the website's logins are back") { fill.rows.count == 2 }

        // Saving takes the server, which this vault has none of: the website is told of no
        // passkey, and the sheet says why.
        try click("fill.primary")
        waitUntil("the sheet says it could not save") {
            self.text("fill.problem") != nil && !fill.isBusy
        }
        XCTAssertTrue(outcomes.isEmpty)
        XCTAssertEqual(fill.screen, .list)
        XCTAssertNil(core.passkeyIdentities()?.first { $0.userName == "new@passkeys.example" })
        try click("fill.cancel")
        XCTAssertEqual(outcomes, [.cancelled])

        // The website says the account has a passkey, and the vault holds it: none is made.
        outcomes = []
        new.excluded = [Data([9, 9]), passkey.credentialID]
        let again = show(try filler(for: passkey.relyingParty), wanted: .newPasskey(new))
        settled(on: .list, again)
        try click("fill.primary")
        waitUntil("the sheet says the vault has it") {
            self.text("fill.problem")?.contains("already has a passkey") == true && !again.isBusy
        }
        XCTAssertTrue(outcomes.isEmpty)

        // A website that takes no key of the kind made here is told so.
        new.excluded = []
        new.algorithms = [-257]
        let other = show(try filler(for: passkey.relyingParty), wanted: .newPasskey(new))
        settled(on: .list, other)
        try click("fill.primary")
        waitUntil("the sheet says it cannot make such a key") {
            self.text("fill.problem")?.contains("ES256") == true && !other.isBusy
        }
        XCTAssertTrue(outcomes.isEmpty)
    }

    func testALoginShowsItsPasskeyAndTheEditorLetsItBeRemoved() throws {
        try open()
        let stage = Stage(core: core)
        defer { stage.close() }
        stage.selectItem(named: "Passkey")
        let detail = try XCTUnwrap(core.snapshot.detail)
        let index = try XCTUnwrap(detail.fields.firstIndex { $0.role == .passkey })
        XCTAssertEqual(detail.fields[index].kind, .moment)
        XCTAssertFalse(detail.fields[index].isConcealed)
        XCTAssertFalse(detail.fields[index].copies)
        XCTAssertEqual(stage.text("field.\(index).caption"), "Passkey")
        let shown = try XCTUnwrap(stage.text("field.\(index).value"))
        XCTAssertTrue(shown.hasPrefix("Created "), shown)
        XCTAssertTrue(shown.contains("2026"), shown)
        // There is nothing of a passkey to reveal or to copy.
        XCTAssertNil(stage.find("field.\(index).reveal"))
        XCTAssertNil(stage.find("field.\(index).copy"))
        stage.render(as: "detail-passkey")
        // A login without one has no such field.
        stage.selectItem(named: "Passkey Home")
        XCTAssertEqual(core.snapshot.detail?.fields.contains { $0.role == .passkey }, false)

        // In the editor the passkey is shown by its website, and can only be removed.
        stage.selectItem(named: "Passkey")
        stage.click("detail.edit")
        XCTAssertEqual(core.snapshot.editing, .item)
        let draft = try XCTUnwrap(core.draft())
        let field = try XCTUnwrap(draft.fields.firstIndex { $0.role == .passkey })
        XCTAssertEqual(draft.fields[field].control, .shown)
        XCTAssertTrue(draft.fields[field].canRemove)
        XCTAssertEqual(stage.find("editor.field.\(field)")?.accessibilityLabel(), "Passkey")
        XCTAssertEqual(stage.text("editor.field.\(field)"), "passkeys.example")
        XCTAssertNotNil(stage.find("editor.field.\(field).remove"))
        XCTAssertFalse(core.snapshot.draftChanged)
        stage.render(as: "editor-passkey")

        stage.click("editor.field.\(field).remove")
        waitUntil("the passkey is out of the draft") {
            self.core.draft()?.fields.contains { $0.role == .passkey } == false
        }
        XCTAssertTrue(core.snapshot.draftChanged)
        XCTAssertTrue(core.snapshot.draftCanSave)
    }
}
