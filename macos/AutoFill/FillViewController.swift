import AppKit

/// Interactive UI for the macOS AutoFill extension: handles unlocking the vault, picking a
/// login, verification code, or passkey, choosing where a new passkey is saved, master password
/// reprompt, and status screens when the host app is unavailable.
///
/// The extension holds no vault data itself and queries the running NativeWarden app over a
/// `Filler` IPC connection. Used both by `CredentialProviderViewController` and in unit tests.
@MainActor
final class FillViewController: NSViewController, NSTableViewDataSource, NSTableViewDelegate,
    NSSearchFieldDelegate
{
    /// Type of credential requested by AutoFill.
    enum Wanted: Equatable, Sendable {
        /// Username and password.
        case password
        /// TOTP verification code.
        case code
        /// Signing in to a website with a passkey.
        case passkey(PasskeyRequest)
        /// Saving a passkey a website asked to create.
        case newPasskey(NewPasskey)
    }

    /// A website's request to sign in with a passkey, as the system's WebAuthn client makes it.
    struct PasskeyRequest: Equatable, Sendable {
        /// The website's relying party ID.
        let relyingParty: String
        /// SHA-256 hash of the client data the passkey signs.
        let clientDataHash: Data
        /// Credential IDs the website allows; empty allows any passkey that needs no naming.
        var allowed: [Data] = []
        /// The passkey already chosen in the system's own list, if one was.
        var credentialID: Data? = nil
    }

    /// Final result returned to AuthenticationServices.
    enum Outcome: Equatable, Sendable {
        case password(username: String, password: String)
        case code(String)
        /// A passkey signed in.
        case passkey(PasskeyAssertion)
        /// A new passkey was created and saved.
        case newPasskey(PasskeyCreated)
        case cancelled
        /// The requested credential ID no longer exists in the vault.
        case notFound
    }

    /// The row that stands for saving a new passkey in a login of its own. It has no item ID.
    static let newLogin = FillCandidate(
        id: "", name: String(localized: "New Login"), username: nil, asksAgain: false)

    /// Current UI state displayed in the sheet.
    enum Screen: Equatable {
        case waiting
        /// NativeWarden is not running.
        case unreachable
        /// Running host app version does not match the extension's IPC protocol.
        case incompatible
        /// Another process is listening on the AutoFill socket and failed signature verification.
        case untrusted
        case loggedOut
        case locked
        case list
        /// The selected login (identified by ID) requires master password reprompt.
        case asksAgain(String)
    }

    private let filler: Filler
    private let wanted: Wanted
    /// Completion callback invoked at most once via `finish(_:)`.
    private let report: (Outcome) -> Void
    /// Ensures `report` is called once even if async work finishes after cancellation.
    private var isFinished = false
    /// Prevents stale search results from overwriting state while a selected credential is loading.
    private var isGiving = false
    /// Specific login ID requested from an inline suggestion, or `nil` when showing the picker list.
    private let record: String?
    /// The row waiting for the master password while `screen` is `.asksAgain`.
    private var asked: FillCandidate?
    /// Hostname or domain displayed in the header subtitle.
    private let subject: String?

    /// Launches the host NativeWarden app when requested by the user.
    var openApp: () -> Void = {}

    private(set) var screen: Screen = .waiting
    private(set) var rows: [FillCandidate] = []
    private(set) var isBusy = false
    private var account: String?
    /// Whether the host app supports biometric/device unlock.
    private var offersDevice = false
    /// Ensures the automatic biometric prompt triggers only once when the lock screen first appears.
    private var askedDeviceUnprompted = false
    /// Background polling task watching for state changes made outside the extension.
    private var watcher: Task<Void, Never>?

    private let titleLabel = NSTextField(labelWithString: "NativeWarden")
    private let messageLabel = NSTextField.paragraph()
    private let problemLabel = NSTextField.paragraph()
    private let passwordField = NSSecureTextField()
    private let deviceButton = NSButton()
    private let searchField = NSSearchField()
    private let tableView = NSTableView()
    private let scrollView = NSScrollView()
    private let emptyLabel = NSTextField.paragraph()
    private let spinner = NSProgressIndicator()
    private let primaryButton = NSButton()
    private let cancelButton = NSButton()

    init(
        filler: Filler, wanted: Wanted, record: String? = nil, subject: String? = nil,
        finish: @escaping (Outcome) -> Void
    ) {
        self.filler = filler
        self.wanted = wanted
        self.record = record
        self.subject = subject
        report = finish
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view controller is created programmatically.")
    }

    // MARK: View Setup

    override func loadView() {
        titleLabel.font = .systemFont(ofSize: 15, weight: .semibold)
        titleLabel.named("fill.title")
        messageLabel.textColor = .secondaryLabelColor
        messageLabel.named("fill.message")
        problemLabel.textColor = .systemRed
        problemLabel.font = .systemFont(ofSize: 12)
        problemLabel.named("fill.problem")

        let icon = NSImageView()
        icon.image = NSImage(systemSymbolName: "lock.shield.fill", accessibilityDescription: nil)
        icon.symbolConfiguration = .init(pointSize: 26, weight: .regular)
        icon.contentTintColor = .controlAccentColor
        icon.setContentHuggingPriority(.required, for: .horizontal)
        let header = row([icon, column([titleLabel, messageLabel], spacing: 2)], spacing: 12)
        header.alignment = .centerY

        passwordField.placeholderString = String(localized: "Master Password")
        passwordField.target = self
        passwordField.action = #selector(primaryClicked)
        passwordField.setAccessibilityLabel(String(localized: "Master Password"))
        passwordField.named("fill.password")

        deviceButton.title = String(localized: "Use Touch ID or Apple Watch")
        deviceButton.image = NSImage(systemSymbolName: "touchid", accessibilityDescription: nil)
        deviceButton.imagePosition = .imageLeading
        deviceButton.bezelStyle = .rounded
        deviceButton.target = self
        deviceButton.action = #selector(deviceClicked)
        deviceButton.named("fill.device")

        searchField.placeholderString = String(localized: "Search Vault")
        searchField.sendsSearchStringImmediately = true
        searchField.delegate = self
        searchField.target = self
        searchField.action = #selector(searchChanged)
        searchField.named("fill.search")

        let nameColumn = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("login"))
        nameColumn.resizingMask = .autoresizingMask
        tableView.addTableColumn(nameColumn)
        tableView.headerView = nil
        tableView.style = .inset
        tableView.rowHeight = 44
        tableView.allowsEmptySelection = true
        tableView.dataSource = self
        tableView.delegate = self
        tableView.target = self
        tableView.doubleAction = #selector(primaryClicked)
        tableView.setAccessibilityLabel(String(localized: "Logins"))
        tableView.named("fill.list")
        scrollView.documentView = tableView
        scrollView.hasVerticalScroller = true
        scrollView.drawsBackground = false
        scrollView.borderType = .noBorder
        emptyLabel.alignment = .center
        emptyLabel.textColor = .secondaryLabelColor
        emptyLabel.named("fill.empty")

        spinner.style = .spinning
        spinner.controlSize = .small
        spinner.isDisplayedWhenStopped = false
        spinner.named("fill.busy")
        primaryButton.bezelStyle = .rounded
        primaryButton.keyEquivalent = "\r"
        primaryButton.target = self
        primaryButton.action = #selector(primaryClicked)
        primaryButton.named("fill.primary")
        cancelButton.title = String(localized: "Cancel")
        cancelButton.bezelStyle = .rounded
        cancelButton.keyEquivalent = "\u{1b}"
        cancelButton.target = self
        cancelButton.action = #selector(cancelClicked)
        cancelButton.named("fill.cancel")
        let footer = row([problemLabel, spacer(), spinner, cancelButton, primaryButton])
        footer.alignment = .centerY

        let list = NSView()
        list.addSubview(scrollView)
        list.addSubview(emptyLabel)
        scrollView.pinEdges(to: list)
        emptyLabel.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            emptyLabel.centerYAnchor.constraint(equalTo: list.centerYAnchor),
            emptyLabel.leadingAnchor.constraint(equalTo: list.leadingAnchor, constant: 24),
            emptyLabel.trailingAnchor.constraint(equalTo: list.trailingAnchor, constant: -24),
        ])
        list.setContentHuggingPriority(.init(1), for: .vertical)
        self.list = list

        // Keep the biometric button at its intrinsic width instead of stretching across the sheet.
        let device = row([deviceButton, spacer()])
        self.device = device
        let stack = column([header, passwordField, device, searchField, list, footer], spacing: 12)
        let root = NSView(frame: NSRect(x: 0, y: 0, width: 420, height: 440))
        root.addSubview(stack)
        stack.pinEdges(to: root, inset: 18)
        view = root
        preferredContentSize = root.frame.size
        show(.waiting)
    }

    private var list = NSView()
    private var device = NSView()

    /// Queries the host app's current state and transitions to the appropriate screen.
    func start() {
        Task { await refresh() }
    }

    // MARK: Screen State

    private func show(_ screen: Screen, problem: String? = nil) {
        self.screen = screen
        _ = view
        let asksPassword: Bool
        switch screen {
        case .locked, .asksAgain: asksPassword = true
        default: asksPassword = false
        }
        passwordField.isHidden = !asksPassword
        // Biometrics can unlock the vault, but master password reprompt always requires the password.
        device.isHidden = !(screen == .locked && offersDevice)
        searchField.isHidden = screen != .list
        list.isHidden = false
        scrollView.isHidden = screen != .list
        emptyLabel.isHidden = true
        problemLabel.stringValue = problem ?? ""
        problemLabel.isHidden = problem == nil
        primaryButton.isHidden = false

        switch screen {
        case .waiting:
            messageLabel.stringValue = String(localized: "Connecting to NativeWarden…")
            primaryButton.isHidden = true
        case .unreachable:
            messageLabel.stringValue = String(
                localized:
                    "NativeWarden isn't running. Open it to fill logins, or enable Open at Login in Settings."
            )
            primaryButton.title = String(localized: "Open NativeWarden")
        case .incompatible:
            messageLabel.stringValue = String(
                localized:
                    "NativeWarden was updated while running. Quit and reopen it to continue.")
            primaryButton.isHidden = true
        case .untrusted:
            messageLabel.stringValue = String(
                localized:
                    "An unrecognized app is listening on NativeWarden's AutoFill socket, so no data was sent. Open NativeWarden to reclaim it. If this persists, reinstall NativeWarden."
            )
            primaryButton.title = String(localized: "Open NativeWarden")
        case .loggedOut:
            messageLabel.stringValue = String(
                localized: "You are not logged in to NativeWarden. Open the app to log in.")
            primaryButton.title = String(localized: "Open NativeWarden")
        case .locked:
            messageLabel.stringValue =
                account.map { String(localized: "Unlock vault for \($0).") }
                ?? String(localized: "Unlock your vault.")
            primaryButton.title = String(localized: "Unlock")
        case .list:
            messageLabel.stringValue =
                switch (wanted, subject) {
                case (.password, let subject?): String(localized: "Logins for \(subject)")
                case (.password, nil): String(localized: "Choose a login")
                case (.code, let subject?): String(localized: "Verification codes for \(subject)")
                case (.code, nil): String(localized: "Choose a verification code")
                case (.passkey(let request), _):
                    String(localized: "Sign in to \(request.relyingParty)")
                case (.newPasskey(let new), _) where new.userName.isEmpty:
                    String(localized: "Save a passkey for \(new.relyingParty)")
                case (.newPasskey(let new), _):
                    String(
                        localized: "Save a passkey for \(new.userName) at \(new.relyingParty)")
                }
            tableView.reloadData()
            if !rows.isEmpty {
                tableView.selectRowIndexes([0], byExtendingSelection: false)
            }
            primaryButton.title = primaryTitle(for: selected)
            emptyLabel.isHidden = !rows.isEmpty
            emptyLabel.stringValue =
                searchField.stringValue.isEmpty
                ? String(
                    localized:
                        "No matching logins found. Search to browse all logins in your vault.")
                : String(localized: "No matching logins found.")
        case .asksAgain:
            messageLabel.stringValue = String(
                localized: "This login requires your master password.")
            primaryButton.title = primaryTitle(for: asked)
        }
        setBusy(false)
        if asksPassword {
            passwordField.stringValue = ""
            view.window?.makeFirstResponder(passwordField)
        } else if screen == .list, searchField.currentEditor() == nil {
            // Avoid re-focusing while typing: making a text field first responder selects all
            // text, which would cause the next keystroke to overwrite the query.
            view.window?.makeFirstResponder(searchField)
        }
        watch()
    }

    /// Polls the host app while waiting on an external action (opening the app, logging in,
    /// unlocking from the main window or CLI, or completing Touch ID) so the sheet advances
    /// automatically as soon as the state changes.
    private func watch() {
        watcher?.cancel()
        watcher = nil
        let watched = screen
        let shown: FillerState
        switch watched {
        case .locked: shown = .locked
        case .loggedOut: shown = .loggedOut
        case .unreachable: shown = .unreachable
        case .incompatible: shown = .incompatible
        case .untrusted: shown = .untrusted
        case .waiting, .list, .asksAgain: return
        }
        watcher = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 600_000_000)
                guard let self, !Task.isCancelled, self.screen == watched else { return }
                // Pause polling while an explicit user action is already in flight.
                if self.isBusy { continue }
                let state = await self.filler.state()
                guard !Task.isCancelled, self.screen == watched else { return }
                if state != shown, !self.isBusy {
                    await self.refresh()
                    return
                }
            }
        }
    }

    override func viewWillDisappear() {
        super.viewWillDisappear()
        watcher?.cancel()
        watcher = nil
    }

    /// What the primary button does with `row`: fill it, sign in with it, or save into it.
    private func primaryTitle(for row: FillCandidate?) -> String {
        switch wanted {
        case .password: String(localized: "Fill")
        case .code: String(localized: "Fill Code")
        // The list for a passkey request also offers the website's logins, for a password.
        case .passkey where row.map({ $0.passkey == nil }) == true: String(localized: "Fill")
        case .passkey: String(localized: "Sign In")
        case .newPasskey: String(localized: "Save Passkey")
        }
    }

    private func setBusy(_ busy: Bool) {
        isBusy = busy
        if busy { spinner.startAnimation(nil) } else { spinner.stopAnimation(nil) }
        for control in [passwordField, searchField, primaryButton, deviceButton] as [NSControl] {
            control.isEnabled = !busy
        }
        tableView.isEnabled = !busy
        if !busy, screen == .list {
            primaryButton.isEnabled = tableView.selectedRow >= 0
        }
    }

    // MARK: Host App Communication

    private func refresh() async {
        setBusy(true)
        switch await filler.state() {
        case .unreachable: show(.unreachable)
        case .incompatible: show(.incompatible)
        case .untrusted: show(.untrusted)
        case .loggedOut: show(.loggedOut)
        case .locked:
            account = await filler.account()
            offersDevice = await filler.offersDeviceUnlock()
            show(.locked)
            if offersDevice, !askedDeviceUnprompted {
                askedDeviceUnprompted = true
                await askDevice()
            }
        case .unlocked: await proceed()
        }
    }

    /// Asks the host app to show a Touch ID / Apple Watch unlock prompt. The password field stays
    /// available in case the user cancels biometrics, and `watch()` detects when the vault unlocks.
    private func askDevice() async {
        guard screen == .locked, offersDevice else { return }
        if await filler.askDeviceUnlock() != nil {
            // Device unlock is unavailable; hide the button for this session.
            offersDevice = false
            device.isHidden = true
        }
    }

    /// Once unlocked, fulfills the requested `record` directly or loads the login picker list.
    private func proceed() async {
        if case .passkey(let request) = wanted, let credentialID = request.credentialID {
            // The passkey was chosen in the system's own list.
            let chosen = FillCandidate(
                id: record ?? "", name: "", username: nil, asksAgain: false,
                passkey: credentialID)
            await give(chosen, password: nil)
        } else if let record, wanted == .password || wanted == .code {
            let chosen = FillCandidate(id: record, name: "", username: nil, asksAgain: false)
            await give(chosen, password: nil)
        } else {
            await list(search: "")
        }
    }

    /// Loads what the list offers for `search`: logins, the website's passkeys followed by its
    /// logins, or the logins a new passkey could be saved in after a row for a new login.
    private func found(search: String) async -> [FillCandidate]? {
        switch wanted {
        case .password:
            return await filler.candidates(search: search)
        case .code:
            // When filling a verification code, filter to logins that have TOTP configured.
            return await filler.candidates(search: search, withCode: true)
        case .passkey(let request):
            // A passkey is for its own website, so looking for something else finds logins.
            guard search.isEmpty else { return await filler.candidates(search: search) }
            guard
                let passkeys = await filler.passkeys(
                    relyingParty: request.relyingParty, allowed: request.allowed),
                let logins = await filler.candidates()
            else { return nil }
            return passkeys + logins
        case .newPasskey(let new):
            guard
                let homes = await filler.passkeyHomes(
                    relyingParty: new.relyingParty, search: search)
            else { return nil }
            return (search.isEmpty ? [Self.newLogin] : []) + homes
        }
    }

    private func list(search: String) async {
        guard let found = await found(search: search) else {
            // The vault locked or the app exited mid-request: show how things stand now. If it
            // is still unlocked, the app refused, as it does a passkey for a vault it cannot
            // write to; say why instead of asking again.
            guard await filler.state() == .unlocked else {
                await refresh()
                return
            }
            let why = await filler.message()
            rows = []
            show(
                .list,
                problem: why ?? String(localized: "Could not complete the request."))
            return
        }
        // Ignore stale results if the query changed or a credential was already chosen.
        guard search == searchField.stringValue, !isGiving, !isFinished else { return }
        rows = found
        show(.list)
    }

    /// Reports the final `Outcome` exactly once (Cancel remains active even while a fetch is running).
    private func finish(_ outcome: Outcome) {
        guard !isFinished else { return }
        isFinished = true
        report(outcome)
    }

    /// Fulfills the request with `row`: fills its login, signs in with its passkey, or saves the
    /// new passkey in it.
    private func give(_ row: FillCandidate, password: String?) async {
        isGiving = true
        defer { isGiving = false }
        setBusy(true)
        switch wanted {
        case .passkey(let request):
            guard let credentialID = row.passkey else {
                // A login chosen from a passkey request's list, for its password.
                return await fill(row, password: password, as: .password)
            }
            let signed = await filler.passkeyAssertion(
                relyingParty: request.relyingParty, credentialID: credentialID,
                clientDataHash: request.clientDataHash, password: password)
            switch signed {
            case .success(let assertion): finish(.passkey(assertion))
            case .failure(let problem): await failed(problem, with: row)
            }
        case .newPasskey(let new):
            let made = await filler.passkeyCreation(
                new, home: row.id.isEmpty ? nil : row.id, password: password)
            switch made {
            case .success(let created): finish(.newPasskey(created))
            case .failure(let problem): await failed(problem, with: row)
            }
        case .password, .code:
            await fill(row, password: password, as: wanted)
        }
    }

    /// Fetches the credential of the login `row` and reports its password or its code.
    private func fill(_ row: FillCandidate, password: String?, as wanted: Wanted) async {
        // Pass `wanted` so the host app knows whether to offer a follow-up TOTP panel after
        // filling a password, or dismiss an existing offer after filling a code.
        switch await filler.credential(id: row.id, password: password, wanted: wanted) {
        case .success(let credential):
            if wanted == .code {
                if let code = credential.code {
                    finish(.code(code))
                } else {
                    showProblem(String(localized: "This login has no verification code."))
                }
            } else {
                finish(.password(username: credential.username, password: credential.password))
            }
        case .failure(let problem):
            await failed(problem, with: row)
        }
    }

    /// Shows why the host app did not fulfill the request with `row`, or asks for what it needs.
    private func failed(_ problem: FillProblem, with row: FillCandidate) async {
        switch problem {
        case .passwordRequired:
            asked = row
            show(.asksAgain(row.id))
        case .wrongPassword:
            asked = row
            show(.asksAgain(row.id), problem: String(localized: "Incorrect master password."))
        case .locked, .unreachable:
            await refresh()
        case .notFound where record != nil:
            finish(.notFound)
        case .notFound:
            showProblem(String(localized: "This login is no longer in your vault."))
        case .other(let message):
            showProblem(message.isEmpty ? String(localized: "Could not complete the request.") : message)
        }
    }

    /// Displays an inline error message and re-enables controls.
    private func showProblem(_ problem: String) {
        problemLabel.stringValue = problem
        problemLabel.isHidden = false
        setBusy(false)
    }

    private func unlock() async {
        let password = passwordField.stringValue
        guard !password.isEmpty else { return }
        setBusy(true)
        switch await filler.unlock(password: password) {
        case nil:
            passwordField.stringValue = ""
            await proceed()
        case .wrongPassword:
            show(.locked, problem: String(localized: "Incorrect master password."))
        case .unreachable:
            show(.unreachable)
        case .other(let message)?:
            show(.locked, problem: message)
        default:
            await refresh()
        }
    }

    /// Waits for the host app to finish launching and bind the AutoFill socket, then refreshes.
    private func waitForApp() async {
        setBusy(true)
        // Timeout duration is controlled by the core.
        switch await filler.waitForApp() {
        case .untrusted:
            show(.untrusted)
        case .unreachable:
            show(.unreachable, problem: String(localized: "Could not start NativeWarden."))
        default:
            await refresh()
        }
    }

    /// Attempts to fulfill a credential request without showing UI. Returns `nil` if user
    /// interaction is needed (vault locked, app not running, or master password reprompt).
    static func withoutInterface(
        filler: Filler, wanted: Wanted, record: String
    ) async -> Outcome? {
        guard await filler.state() == .unlocked else { return nil }
        switch wanted {
        case .passkey(let request):
            guard let credentialID = request.credentialID else { return nil }
            let signed = await filler.passkeyAssertion(
                relyingParty: request.relyingParty, credentialID: credentialID,
                clientDataHash: request.clientDataHash)
            switch signed {
            case .success(let assertion): return .passkey(assertion)
            case .failure(.notFound): return .notFound
            case .failure: return nil
            }
        case .newPasskey:
            // Where a new passkey goes is always asked.
            return nil
        case .password, .code:
            break
        }
        switch await filler.credential(id: record, wanted: wanted) {
        case .success(let credential):
            if wanted == .code {
                return credential.code.map(Outcome.code) ?? .notFound
            }
            return .password(username: credential.username, password: credential.password)
        case .failure(.notFound):
            return .notFound
        case .failure:
            return nil
        }
    }

    // MARK: User Actions

    /// Currently selected candidate in the table view, if any.
    var selected: FillCandidate? {
        rows.indices.contains(tableView.selectedRow) ? rows[tableView.selectedRow] : nil
    }

    @objc func primaryClicked() {
        guard !isBusy else { return }
        switch screen {
        case .unreachable, .untrusted, .loggedOut:
            openApp()
            Task { await waitForApp() }
        case .locked:
            Task { await unlock() }
        case .list:
            if let selected {
                Task { await give(selected, password: nil) }
            }
        case .asksAgain:
            let password = passwordField.stringValue
            if let asked, !password.isEmpty {
                Task { await give(asked, password: password) }
            }
        case .waiting, .incompatible:
            break
        }
    }

    @objc func cancelClicked() {
        finish(.cancelled)
    }

    @objc func deviceClicked() {
        guard !isBusy else { return }
        Task { await askDevice() }
    }

    @objc private func searchChanged() {
        let search = searchField.stringValue
        Task { await list(search: search) }
    }

    /// Lets the Up/Down arrow keys navigate the login list while focus remains in the search field.
    func control(_ control: NSControl, textView: NSTextView, doCommandBy selector: Selector) -> Bool {
        let step: Int
        switch selector {
        case #selector(NSResponder.moveDown(_:)): step = 1
        case #selector(NSResponder.moveUp(_:)): step = -1
        default: return false
        }
        guard !rows.isEmpty else { return true }
        let row = min(max(tableView.selectedRow + step, 0), rows.count - 1)
        tableView.selectRowIndexes([row], byExtendingSelection: false)
        tableView.scrollRowToVisible(row)
        return true
    }

    // MARK: Table View

    func numberOfRows(in tableView: NSTableView) -> Int {
        rows.count
    }

    func tableView(
        _ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row index: Int
    ) -> NSView? {
        guard rows.indices.contains(index) else { return nil }
        let login = rows[index]
        let name = NSTextField(labelWithString: login.name)
        name.font = .systemFont(ofSize: 13, weight: .medium)
        name.lineBreakMode = .byTruncatingTail
        let isNewLogin = login == Self.newLogin
        let username = NSTextField(
            labelWithString: isNewLogin
                ? String(localized: "Save the passkey in a login of its own")
                : login.username ?? String(localized: "No username"))
        username.font = .systemFont(ofSize: 11)
        username.textColor = .secondaryLabelColor
        username.lineBreakMode = .byTruncatingMiddle
        let text = column([name, username], spacing: 1)
        var parts: [NSView] = [text, spacer()]
        if login.passkey != nil {
            let passkey = NSImageView()
            passkey.image = NSImage(
                systemSymbolName: "person.badge.key.fill",
                accessibilityDescription: String(localized: "Passkey"))
            passkey.contentTintColor = .secondaryLabelColor
            parts.append(passkey)
        }
        if login.asksAgain {
            let guarded = NSImageView()
            guarded.image = NSImage(
                systemSymbolName: "lock",
                accessibilityDescription: String(localized: "Requires master password"))
            guarded.contentTintColor = .tertiaryLabelColor
            parts.append(guarded)
        }
        let line = row(parts, spacing: 8)
        line.alignment = .centerY
        let cell = NSTableCellView()
        cell.textField = name
        cell.addSubview(line)
        line.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            line.leadingAnchor.constraint(equalTo: cell.leadingAnchor, constant: 4),
            line.trailingAnchor.constraint(equalTo: cell.trailingAnchor, constant: -4),
            line.centerYAnchor.constraint(equalTo: cell.centerYAnchor),
        ])
        return cell
    }

    func tableViewSelectionDidChange(_ notification: Notification) {
        if !isBusy, screen == .list {
            primaryButton.isEnabled = tableView.selectedRow >= 0
            primaryButton.title = primaryTitle(for: selected)
        }
    }
}
