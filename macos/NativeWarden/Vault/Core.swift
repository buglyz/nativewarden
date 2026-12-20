import CNativeWarden
import Foundation

extension Notification.Name {
    /// Posted on the main thread, with the `Core` as its object, when its snapshot has changed.
    static let coreDidChange = Notification.Name("NativeWardenCoreDidChange")
}

/// Swift wrapper around the Rust core (`nw-ffi`).
///
/// Commands return immediately, updating `snapshot` and notifying registered followers on the
/// main thread. Background callbacks from the core are dispatched back to the main thread via
/// `runOnMainThread`.
@MainActor
final class Core {
    /// Error thrown when the core fails to initialize.
    struct StartFailure: LocalizedError {
        let reason: String
        var errorDescription: String? { reason }
    }

    /// Current immutable UI snapshot from the core.
    private(set) var snapshot: Snapshot

    /// Weakly held observer notified whenever `snapshot` changes.
    private final class Follower {
        weak var owner: AnyObject?
        let changed: @MainActor (AnyObject) -> Void

        init(owner: AnyObject, changed: @escaping @MainActor (AnyObject) -> Void) {
            self.owner = owner
            self.changed = changed
        }
    }

    private var followers: [Follower] = []

    private let handle: Handle

    /// Initializes the Rust core.
    ///
    /// - Parameters:
    ///   - dataDirectory: Custom data directory, or `nil` for the default directory shared with
    ///     the `nw` CLI.
    ///   - hostsAgent: Whether this process hosts the local agent socket so the app and `nw`
    ///     share an unlocked vault.
    init(dataDirectory: URL? = nil, hostsAgent: Bool) throws {
        let relay = Relay()
        let context = Unmanaged.passRetained(relay)

        var options = NwAppOptions()
        options.host_agent = hostsAgent
        options.on_change = coreChanged
        options.dispatch = runOnMainThread
        options.context = context.toOpaque()

        var failure: UnsafeMutablePointer<CChar>?
        let app: OpaquePointer?
        if let dataDirectory {
            app = dataDirectory.path.withCString { path in
                options.data_dir = path
                return nw_app_new(&options, &failure)
            }
        } else {
            app = nw_app_new(&options, &failure)
        }
        guard let app else {
            context.release()
            let reason = failure.map { String(cString: $0) }
            nw_string_free(failure)
            throw StartFailure(reason: reason ?? "Failed to start the NativeWarden core.")
        }

        #if !NW_AUTOTYPE
            // This build may not type into other apps (see `NW_AUTOTYPE`): the core keeps
            // Auto-Type off and never offers to type.
            nw_app_set_types_into_apps(app, false)
        #endif
        handle = Handle(app: app, context: context)
        snapshot = Snapshot(readingFrom: app, after: nil)
        relay.core = self
    }

    // MARK: Commands

    /// Default hosted Bitwarden server URL.
    static var defaultServer: String { String(cString: nw_default_server()) }

    /// Shared version string from `core/Cargo.toml` used by the app, core, and `nw` CLI.
    static var version: String { String(cString: nw_version()) }

    /// Updates the server URL in the login form; derived validation state appears in `snapshot.login`.
    func setLoginServer(_ server: String) {
        nw_app_set_login_server(handle.app, server)
        refresh()
    }

    /// Sets whether the user explicitly confirmed logging in over plain HTTP. See `LoginForm`.
    func setLoginAllowsUnencrypted(_ allows: Bool) {
        nw_app_set_login_allows_unencrypted(handle.app, allows)
        refresh()
    }

    /// Starts logging in to the configured server. Plain HTTP to non-local hosts is rejected
    /// unless `allowsUnencrypted` is enabled in the login form.
    func login(email: String, password: String) {
        nw_app_login(handle.app, email, password)
        refresh()
    }

    /// Selects a two-step login method by its index in the current challenge.
    func chooseTwoFactor(_ method: Int) {
        nw_app_choose_two_factor(handle.app, method)
        refresh()
    }

    /// Submits a two-step login or new-device verification code.
    func answerCode(_ code: String) {
        nw_app_answer_code(handle.app, code)
        refresh()
    }

    /// Requests that the server send a two-step verification code by email.
    func requestEmailCode() {
        nw_app_request_email_code(handle.app)
        refresh()
    }

    /// Cancels a pending login challenge.
    func cancelLogin() {
        nw_app_cancel_login(handle.app)
        refresh()
    }

    func unlock(password: String) {
        nw_app_unlock(handle.app, password)
        refresh()
    }

    func lock() {
        nw_app_lock(handle.app)
        refresh()
    }

    /// Notifies the core that the Mac is going to sleep, the screen locked, or the user session
    /// resigned active. The core locks the vault if `Setting.lockWhenAway` is enabled.
    func noteAway() {
        nw_app_note_away(handle.app)
        refresh()
    }

    /// Notifies the core that the app became active or presented its window. If appropriate,
    /// the core sets `snapshot.asksDevice` to trigger a biometric unlock prompt.
    func notePresent() {
        nw_app_note_present(handle.app)
        refresh()
    }

    // MARK: Device Unlock

    /// Enables device unlock (Touch ID / Apple Watch) by wrapping the user key under a
    /// device-backed secret and storing `deviceHandle` to recreate it later. Requires the vault
    /// to be unlocked and the master password to verify; the result arrives in a later snapshot.
    func enableDeviceUnlock(secret: Data, handle deviceHandle: Data, password: String) {
        secret.withUnsafeBytes { secretBytes in
            deviceHandle.withUnsafeBytes { handleBytes in
                nw_app_enable_device_unlock(
                    handle.app, secretBytes.bindMemory(to: UInt8.self).baseAddress, secret.count,
                    handleBytes.bindMemory(to: UInt8.self).baseAddress, deviceHandle.count,
                    password)
            }
        }
        refresh()
    }

    /// Disables device unlock for this vault.
    func disableDeviceUnlock() {
        nw_app_disable_device_unlock(handle.app)
        refresh()
    }

    /// Starts the AutoFill IPC listener on `socket` in the shared App Group container. If
    /// `peers` is provided, connections from unauthorized processes are rejected. Returns `true`
    /// if the listener started successfully.
    func serveFills(at socket: URL, allowing peers: FillPeerChecker?) -> Bool {
        // Retain the peer checker for the lifetime of the core.
        fillPeers = peers
        if let peers {
            return nw_app_serve_fills(
                handle.app, socket.path, FillPeerChecker.function, peers.context)
        }
        return nw_app_serve_fills(handle.app, socket.path, nil, nil)
    }

    private var fillPeers: FillPeerChecker?

    /// Returns the non-secret login metadata to register with macOS AutoFill, or `nil` while locked.
    func fillIdentities() -> [FillIdentity]? {
        guard let list = nw_app_fill_identities(handle.app) else { return nil }
        defer { nw_fill_identities_free(list) }
        return (0..<nw_fill_identities_count(list)).map { index in
            FillIdentity(
                id: String(cString: nw_fill_identities_id(list, index)),
                service: String(cString: nw_fill_identities_service(list, index)),
                serviceIsURL: nw_fill_identities_service_is_url(list, index),
                username: String(cString: nw_fill_identities_username(list, index)),
                hasCode: nw_fill_identities_has_code(list, index))
        }
    }

    /// Returns the non-secret description of the vault's passkeys to register with macOS
    /// AutoFill, or `nil` while locked.
    func passkeyIdentities() -> [PasskeyIdentity]? {
        guard let list = nw_app_passkey_identities(handle.app) else { return nil }
        defer { nw_passkey_identities_free(list) }
        func bytes(_ read: (UnsafeMutablePointer<Int>) -> UnsafePointer<UInt8>?) -> Data {
            var length = 0
            guard let bytes = read(&length) else { return Data() }
            return Data(bytes: bytes, count: length)
        }
        return (0..<nw_passkey_identities_count(list)).map { index in
            PasskeyIdentity(
                id: String(cString: nw_passkey_identities_id(list, index)),
                relyingParty: String(cString: nw_passkey_identities_rp_id(list, index)),
                userName: String(cString: nw_passkey_identities_user_name(list, index)),
                credentialID: bytes { nw_passkey_identities_credential_id(list, index, $0) },
                userHandle: bytes { nw_passkey_identities_user_handle(list, index, $0) })
        }
    }

    /// Opaque handle stored when device unlock was configured, or `nil` if not enabled.
    var deviceUnlockHandle: Data? {
        var length = 0
        guard let bytes = nw_app_device_unlock_handle(handle.app, &length) else { return nil }
        defer { nw_bytes_free(bytes, length) }
        return Data(bytes: bytes, count: length)
    }

    /// Unlocks the vault using the secret recovered from the device. Updates `snapshot`
    /// synchronously with either an unlocked vault or a problem.
    func unlock(withDeviceSecret secret: Data) {
        secret.withUnsafeBytes { bytes in
            nw_app_unlock_with_device(
                handle.app, bytes.bindMemory(to: UInt8.self).baseAddress, secret.count)
        }
        refresh()
    }

    /// Reports the result of a biometric/device authentication prompt, along with the recovered
    /// secret (if successful) and the associated SSH request ID (if approving an SSH key).
    func deviceAnswered(_ answer: DeviceAnswer, secret: Data = Data(), about request: UInt64?) {
        let kind =
            switch answer {
            case .proved: NW_DEVICE_ANSWER_PROVED
            case .declined: NW_DEVICE_ANSWER_DECLINED
            case .failed: NW_DEVICE_ANSWER_FAILED
            case .unavailable: NW_DEVICE_ANSWER_UNAVAILABLE
            }
        secret.withUnsafeBytes { bytes in
            nw_app_device_answered(
                handle.app, request ?? 0, kind.rawValue,
                bytes.bindMemory(to: UInt8.self).baseAddress, secret.count)
        }
        refresh()
    }

    /// Initiates logging out, surfacing a confirmation prompt in `snapshot.confirm`.
    func logOut() {
        nw_app_logout(handle.app)
        refresh()
    }

    /// Responds to the pending `snapshot.confirm` prompt (`true` confirms, `false` cancels).
    func answerConfirm(_ yes: Bool) {
        nw_app_answer_confirm(handle.app, yes)
        refresh()
    }

    /// Acknowledges and clears the current `snapshot.notice`.
    func dismissNotice() {
        nw_app_dismiss_notice(handle.app)
        refresh()
    }

    func sync() {
        nw_app_sync(handle.app)
        refresh()
    }

    func setSearch(_ text: String) {
        nw_app_set_search(handle.app, text)
        refresh()
    }

    /// Selects a sidebar scope by its index in `snapshot.places`.
    func choosePlace(_ index: Int) {
        nw_app_choose_place(handle.app, index)
        refresh()
    }

    func setScope(_ scope: Scope) {
        switch scope {
        case .all: nw_app_set_scope(handle.app, NW_SCOPE_ALL.rawValue)
        case .favorites: nw_app_set_scope(handle.app, NW_SCOPE_FAVORITES.rawValue)
        case .trash: nw_app_set_scope(handle.app, NW_SCOPE_TRASH.rawValue)
        case .noFolder: nw_app_set_scope(handle.app, NW_SCOPE_NO_FOLDER.rawValue)
        case .sends: nw_app_set_scope(handle.app, NW_SCOPE_SENDS.rawValue)
        case .collection(let id): nw_app_set_scope_collection(handle.app, id)
        case .kind(let kind): nw_app_set_scope_kind(handle.app, kind.wireValue)
        case .folder(let name): nw_app_set_scope_folder(handle.app, name)
        }
        refresh()
    }

    // MARK: Folders

    func createFolder(named name: String) {
        nw_app_create_folder(handle.app, name)
        refresh()
    }

    func renameFolder(_ name: String, to newName: String) {
        nw_app_rename_folder(handle.app, name, newName)
        refresh()
    }

    /// Initiates deleting a folder, surfacing a confirmation prompt in `snapshot.confirm`.
    /// Items in the folder remain in the vault without a folder.
    func deleteFolder(_ name: String) {
        nw_app_delete_folder(handle.app, name)
        refresh()
    }

    // MARK: Settings

    /// Returns whether the app should launch quietly without opening a window (true when started
    /// automatically at login or by AutoFill while the menu bar icon is enabled).
    func startsQuietly(byTheUser: Bool) -> Bool {
        nw_app_starts_quietly(handle.app, byTheUser)
    }

    /// Returns a setting's current value and its allowed options in display order.
    func setting(_ setting: Setting) -> (value: UInt64, choices: [UInt64]) {
        let number = setting.wireValue
        let choices = (0..<nw_app_setting_choice_count(handle.app, number)).map { index in
            nw_app_setting_choice(handle.app, number, index)
        }
        return (nw_app_setting(handle.app, number), choices)
    }

    /// Updates and persists a setting immediately.
    func set(_ setting: Setting, to value: UInt64) {
        nw_app_set_setting(handle.app, setting.wireValue, value)
        refresh()
    }

    // MARK: Auto-Type

    /// Global keyboard shortcut that triggers auto-type while `usesTypingShortcut`.
    var typingShortcut: TypingShortcut {
        TypingShortcut(number: nw_app_typing_shortcut(handle.app))
    }

    /// Whether to listen for `typingShortcut` in every app: Auto-Type and its shortcut are both on.
    var usesTypingShortcut: Bool {
        nw_app_uses_typing_shortcut(handle.app)
    }

    /// Updates and persists the auto-type shortcut. Invalid shortcuts are rejected and reported
    /// in `snapshot.problem`.
    func setTypingShortcut(_ shortcut: TypingShortcut) {
        nw_app_set_typing_shortcut(handle.app, shortcut.number)
        refresh()
    }

    /// Starts an auto-type request for the active external window when the shortcut is pressed
    /// and returns its request ID, or `0` if the shortcut is not in use, logged out, or toggled
    /// off by pressing the shortcut again. Request progress is reflected in `snapshot.typing`.
    ///
    /// - Parameters:
    ///   - title: Target window title combined with the app name.
    ///   - program: Executable path or bundle name of the target app, if available.
    ///   - reachable: Whether Accessibility permission allows sending keystrokes to the window.
    func typeInto(title: String, program: String?, reachable: Bool) -> UInt64 {
        let request: UInt64
        if let program {
            request = nw_app_type_into(handle.app, title, program, reachable)
        } else {
            request = nw_app_type_into(handle.app, title, nil, reachable)
        }
        refresh()
        return request
    }

    /// Starts typing the selected login into another app and returns the request ID, or `0` if
    /// that is not available (the reason is in `snapshot.problem`). Call `isReady(for:)` with
    /// `.typeIntoApp` first. The request waits at `Typing.Stage.target` for
    /// `typingTarget(request:title:program:reachable:)`.
    func typeSelected() -> UInt64 {
        let request = nw_app_type_selected(handle.app)
        refresh()
        return request
    }

    /// Reports the app window the person went to while `request` waits at `.target`; described
    /// as for `typeInto(title:program:reachable:)`.
    func typingTarget(request: UInt64, title: String, program: String?, reachable: Bool) {
        if let program {
            nw_app_typing_target(handle.app, request, title, program, reachable)
        } else {
            nw_app_typing_target(handle.app, request, title, nil, reachable)
        }
        refresh()
    }

    /// Filters candidate logins in the auto-type chooser.
    func typingSearch(_ text: String) {
        nw_app_typing_search(handle.app, text)
        refresh()
    }

    /// Selects a login for the active auto-type request, optionally saving a window-title pattern
    /// in `remember` so the login matches this window automatically in the future. Invalid
    /// patterns are rejected and reported in `Typing.rememberProblem`.
    func typingChoose(itemID: String, remember: String? = nil) {
        if let remember {
            nw_app_typing_choose(handle.app, itemID, remember)
        } else {
            nw_app_typing_choose(handle.app, itemID, nil)
        }
        refresh()
    }

    /// Returns the shortcut for typing the field at `field` in `Typing.fields` while the
    /// non-activating field panel is visible, or `nil` if that slot has no shortcut.
    func typingFieldShortcut(_ field: Int) -> TypingShortcut? {
        let number = nw_app_typing_field_shortcut(handle.app, field)
        return number == 0 ? nil : TypingShortcut(number: number)
    }

    /// Submits the master password for an auto-type login that requires reprompt.
    func typingPassword(_ password: String) {
        nw_app_typing_password(handle.app, password)
        refresh()
    }

    /// Cancels the active auto-type request at any stage.
    func typingCancel() {
        nw_app_typing_cancel(handle.app)
        refresh()
    }

    /// Fetches the text to type for a field in the active auto-type request as UTF-16 code units
    /// for `CGEvent`, or `nil` if the request or field is no longer valid.
    ///
    /// Callers should zero the returned buffer after typing it.
    func takeTyping(request: UInt64, field: Int) -> [UInt16]? {
        guard let text = nw_app_take_typing(handle.app, request, field) else { return nil }
        defer { nw_string_free(text) }
        return Self.keys(for: text)
    }

    /// Transcodes a C UTF-8 string into UTF-16 code units for keyboard event synthesis.
    private static func keys(for text: UnsafeMutablePointer<CChar>) -> [UInt16] {
        let length = strlen(text)
        var units: [UInt16] = []
        // Preallocate to avoid leaving intermediate copies on the heap during growth.
        units.reserveCapacity(length)
        let bytes = UnsafeRawBufferPointer(start: text, count: length)
        _ = transcode(bytes.makeIterator(), from: UTF8.self, to: UTF16.self, stoppingOnError: false) {
            units.append($0)
        }
        return units
    }

    // MARK: Offered Verification Codes

    /// Returns the current TOTP code, remaining seconds, and period for an active `OfferedCode`,
    /// or `nil` if the offer has expired. Polling does not count as user activity.
    func offeredCode(offer: UInt64) -> (code: String, secondsLeft: Int, period: Int)? {
        var secondsLeft: UInt32 = 0
        var period: UInt32 = 0
        guard let code = nw_app_offered_code(handle.app, offer, &secondsLeft, &period) else {
            return nil
        }
        defer { nw_string_free(code) }
        return (String(cString: code), Int(secondsLeft), Int(period))
    }

    /// Returns the global shortcut for using an offered verification code while the floating
    /// panel is shown, or `nil` if none is assigned.
    func codeShortcut(_ use: OfferedCode.Use) -> TypingShortcut? {
        let number = nw_app_code_shortcut(handle.app, use.raw)
        return number == 0 ? nil : TypingShortcut(number: number)
    }

    /// Consumes the offered code for auto-typing as UTF-16 code units, ending the offer.
    /// Callers should zero the returned buffer after typing it.
    func takeCodeToType(offer: UInt64) -> [UInt16]? {
        guard let text = nw_app_take_code(handle.app, offer, NW_CODE_USE_TYPE) else { return nil }
        defer {
            nw_string_free(text)
            refresh()
        }
        return Self.keys(for: text)
    }

    /// Consumes the offered code for copying to the clipboard, ending the offer.
    func takeCodeToCopy(offer: UInt64) -> String? {
        guard let text = nw_app_take_code(handle.app, offer, NW_CODE_USE_COPY) else { return nil }
        defer {
            nw_string_free(text)
            refresh()
        }
        return String(cString: text)
    }

    /// Dismisses the current offered verification code.
    func dismissCode() {
        nw_app_dismiss_code(handle.app)
        refresh()
    }

    // MARK: Browser Login Save Prompts

    /// Saves or updates the login offered in `SaveOffer`, passing `password` when the target item
    /// requires master password reprompt. Progress and errors are reported on `snapshot.save`.
    func saveTyped(offer: UInt64, password: String? = nil) {
        nw_app_save_typed(handle.app, offer, password)
        refresh()
    }

    /// Extends the timeout of a save offer while the user is interacting with its password field.
    func attendSave(offer: UInt64) {
        nw_app_attend_save(handle.app, offer)
    }

    /// Opens the item editor prefilled with the offered login and ends the save offer. Returns
    /// `true` if the editor opened so the caller can bring the main window forward.
    func editTyped(offer: UInt64) -> Bool {
        let isOpen = nw_app_edit_typed(handle.app, offer)
        refresh()
        return isOpen
    }

    /// Adds the offered site to the "Never save" list so logins submitted there are not prompted
    /// again until removed in Settings.
    func neverSaveTyped(offer: UInt64) {
        nw_app_never_save_typed(handle.app, offer)
        refresh()
    }

    /// Returns the sorted list of sites excluded from browser login save prompts.
    func neverSavedSites() -> [String] {
        (0..<nw_app_never_saved_count(handle.app)).compactMap { index in
            guard let name = nw_app_never_saved_site(handle.app, index) else { return nil }
            defer { nw_string_free(name) }
            return String(cString: name)
        }
    }

    /// Removes `site` from the "Never save" exclusion list.
    func allowSaving(site: String) {
        nw_app_allow_saving(handle.app, site)
        refresh()
    }

    /// Dismisses the current save offer without saving.
    func dismissSave() {
        nw_app_dismiss_save(handle.app)
        refresh()
    }

    // MARK: Password Generator

    /// Generates a new password using the current generator settings.
    func generatePassword() -> String? {
        guard let password = nw_app_generate_password(handle.app) else { return nil }
        defer { nw_string_free(password) }
        return String(cString: password)
    }

    // MARK: SSH Agent

    /// Approves or denies the pending SSH key signing request in `snapshot.sshRequest`.
    func answer(sshRequest id: UInt64, allow: Bool) {
        nw_app_answer_ssh_request(handle.app, id, allow)
        refresh()
    }

    /// Returns socket path, shell export command, and `~/.ssh/config` snippet for the SSH agent.
    var sshSetup: SshSetup {
        func part(_ part: NwSshSetup) -> String {
            guard let text = nw_app_ssh_setup(handle.app, part.rawValue) else { return "" }
            defer { nw_string_free(text) }
            return String(cString: text)
        }
        return SshSetup(
            address: part(NW_SSH_SETUP_ADDRESS), shell: part(NW_SSH_SETUP_SHELL),
            config: part(NW_SSH_SETUP_CONFIG))
    }

    /// Returns the public key export metadata and per-host `~/.ssh/config` snippet for an SSH
    /// key item, or `nil` if the vault is locked or the item has no valid key.
    func sshHostSetup(itemID: String) -> SshHostSetup? {
        func part(_ part: NwSshHostSetup) -> String? {
            guard let text = nw_app_ssh_host_setup(handle.app, itemID, part.rawValue) else {
                return nil
            }
            defer { nw_string_free(text) }
            return String(cString: text)
        }
        guard let fileName = part(NW_SSH_HOST_SETUP_FILE_NAME),
            let publicKey = part(NW_SSH_HOST_SETUP_PUBLIC_KEY),
            let config = part(NW_SSH_HOST_SETUP_CONFIG)
        else { return nil }
        let folder = part(NW_SSH_HOST_SETUP_FOLDER).map {
            URL(fileURLWithPath: $0, isDirectory: true)
        }
        return SshHostSetup(
            fileName: fileName, folder: folder, publicKey: publicKey, config: config)
    }

    // MARK: Master Password Reprompt

    /// Checks whether `wanted` can execute immediately on the selected item. If master password
    /// reprompt is required first, returns `false`, sets `snapshot.passwordAsk`, and queues the
    /// action for retrieval via `takeGranted()` after verification.
    func isReady(for wanted: Wanted) -> Bool {
        let (kind, index): (NwWanted, Int) =
            switch wanted {
            case .showField(let index): (NW_WANTED_SHOW_FIELD, index)
            case .copyField(let index): (NW_WANTED_COPY_FIELD, index)
            case .showPastPassword(let index): (NW_WANTED_SHOW_PAST_PASSWORD, index)
            case .copyPastPassword(let index): (NW_WANTED_COPY_PAST_PASSWORD, index)
            case .saveAttachment(let index): (NW_WANTED_SAVE_ATTACHMENT, index)
            case .removeAttachment(let index): (NW_WANTED_REMOVE_ATTACHMENT, index)
            case .editor: (NW_WANTED_EDITOR, 0)
            case .trash: (NW_WANTED_TRASH, 0)
            case .delete: (NW_WANTED_DELETE, 0)
            case .typeIntoApp: (NW_WANTED_TYPE_INTO_APP, 0)
            }
        let isReady = nw_app_ready_for(handle.app, kind.rawValue, index)
        refresh()
        return isReady
    }

    /// Pops and returns the next action authorized after master password reprompt verification,
    /// or `nil` when none remain.
    func takeGranted() -> Wanted? {
        var kind = NW_WANTED_DELETE
        var index = 0
        guard nw_app_take_granted(handle.app, &kind, &index) else { return nil }
        switch kind {
        case NW_WANTED_SHOW_FIELD: return .showField(index)
        case NW_WANTED_COPY_FIELD: return .copyField(index)
        case NW_WANTED_SHOW_PAST_PASSWORD: return .showPastPassword(index)
        case NW_WANTED_COPY_PAST_PASSWORD: return .copyPastPassword(index)
        case NW_WANTED_SAVE_ATTACHMENT: return .saveAttachment(index)
        case NW_WANTED_REMOVE_ATTACHMENT: return .removeAttachment(index)
        case NW_WANTED_EDITOR: return .editor
        case NW_WANTED_TRASH: return .trash
        case NW_WANTED_DELETE: return .delete
        case NW_WANTED_TYPE_INTO_APP: return .typeIntoApp
        default: return nil
        }
    }

    /// Verifies the master password entered for `snapshot.passwordAsk`.
    func confirmPassword(_ password: String) {
        nw_app_confirm_password(handle.app, password)
        refresh()
    }

    /// Cancels the active master password reprompt.
    func declinePassword() {
        nw_app_decline_password(handle.app)
        refresh()
    }

    /// Returns a password history entry by its index in `ItemDetail.pastPasswords`.
    func pastPassword(itemID: String, index: Int) -> String? {
        guard let value = nw_app_past_password(handle.app, itemID, index) else { return nil }
        defer { nw_string_free(value) }
        return String(cString: value)
    }

    /// Resolves a linked custom field's numeric ID to the built-in `FieldRole` it references.
    nonisolated static func linkedRole(_ number: String) -> FieldRole? {
        guard let id = UInt32(number) else { return nil }
        let role = FieldRole(nw_linked_field_role(id))
        return role == .custom ? nil : role
    }

    // MARK: Icons and Attachments

    /// Returns cached website icon image bytes for `host`, or `nil` if unavailable or still
    /// fetching. Never blocks; `Snapshot.iconsRevision` increments when new icons arrive.
    func icon(host: String) -> Data? {
        var length = 0
        guard let bytes = nw_app_icon(handle.app, host, &length) else { return nil }
        defer { nw_bytes_free(bytes, length) }
        return Data(bytes: bytes, count: length)
    }

    /// Downloads an attachment by index in `ItemDetail.attachments` and writes it to `destination`.
    func saveAttachment(_ attachment: Int, to destination: URL) {
        nw_app_save_attachment(handle.app, attachment, destination.path)
        refresh()
    }

    /// Encrypts and uploads `file` as an attachment on the selected item.
    func attachFile(at file: URL) {
        nw_app_attach_file(handle.app, file.path)
        refresh()
    }

    /// Initiates removing an attachment by index, surfacing a confirmation prompt in `snapshot.confirm`.
    func removeAttachment(_ attachment: Int) {
        nw_app_remove_attachment(handle.app, attachment)
        refresh()
    }

    /// Selects an item by ID to display in the detail pane, or clears the selection if `nil`.
    func select(itemID: String?) {
        nw_app_select(handle.app, itemID)
        refresh()
    }

    // MARK: Vault Mutations

    /// Marks or unmarks the selected item as a favorite.
    func setFavorite(_ isFavorite: Bool) {
        nw_app_set_favorite(handle.app, isFavorite)
        refresh()
    }

    /// Moves the selected item to Trash.
    func trashSelected() {
        nw_app_trash_selected(handle.app)
        refresh()
    }

    /// Restores the selected item from Trash.
    func restoreSelected() {
        nw_app_restore_selected(handle.app)
        refresh()
    }

    /// Initiates permanently deleting the selected trashed item or Send, surfacing a confirmation
    /// prompt in `snapshot.confirm`.
    func deleteSelected() {
        nw_app_delete_selected(handle.app)
        refresh()
    }

    /// Opens the editor for a new vault item of the given type.
    func newItem(_ kind: ItemKind) {
        nw_app_new_item(handle.app, kind.wireValue)
        refresh()
    }

    /// Opens the editor for a new Send (`.textSend` or `.fileSend`).
    func newSend(_ kind: ItemKind) {
        nw_app_new_send(handle.app, kind.wireValue)
        refresh()
    }

    /// Removes the access password from the selected Send.
    func removeSendPassword() {
        nw_app_remove_send_password(handle.app)
        refresh()
    }

    /// Opens the editor for the selected item or Send.
    func editSelected() {
        nw_app_edit_selected(handle.app)
        refresh()
    }

    /// Saves the active draft to the server; closes the editor on success.
    func save() {
        nw_app_save(handle.app)
        refresh()
    }

    /// Closes the editor, surfacing a discard confirmation in `snapshot.confirm` if there are
    /// unsaved changes.
    func cancelEdit() {
        nw_app_cancel_edit(handle.app)
        refresh()
    }

    // MARK: Draft Editing

    /// Returns a copy of the active editor draft (including secrets), or `nil` if not editing.
    func draft() -> Draft? {
        guard let raw = nw_app_draft(handle.app) else { return nil }
        defer { nw_draft_free(raw) }
        return Draft(readingFrom: raw)
    }

    func setDraftName(_ name: String) {
        nw_app_draft_set_name(handle.app, name)
        refresh()
    }

    /// Updates a draft field's value by its index in `Draft.fields`.
    func setDraftValue(_ value: String, ofField field: Int) {
        nw_app_draft_set_value(handle.app, field, value)
        refresh()
    }

    /// Updates a custom draft field's label.
    func setDraftLabel(_ label: String, ofField field: Int) {
        nw_app_draft_set_label(handle.app, field, label)
        refresh()
    }

    /// Sets whether a custom field or Text Send hides its value by default.
    func setDraftConcealed(_ isConcealed: Bool, ofField field: Int) {
        nw_app_draft_set_concealed(handle.app, field, isConcealed)
        refresh()
    }

    /// Appends an empty website URI row to the draft.
    func addDraftWebsite() {
        nw_app_draft_add_field(handle.app, NW_FIELD_ROLE_URI.rawValue)
        refresh()
    }

    /// Appends an empty custom text field to the draft.
    func addDraftField() {
        nw_app_draft_add_field(handle.app, NW_FIELD_ROLE_CUSTOM.rawValue)
        refresh()
    }

    /// Appends a custom boolean checkbox field to the draft.
    func addDraftCheckbox() {
        nw_app_draft_add_field(handle.app, NW_FIELD_ROLE_CUSTOM_BOOLEAN.rawValue)
        refresh()
    }

    /// Appends a custom linked field to the draft.
    func addDraftLinkedField() {
        nw_app_draft_add_field(handle.app, NW_FIELD_ROLE_CUSTOM_LINKED.rawValue)
        refresh()
    }

    /// Sets whether the draft item requires master password reprompt.
    func setDraftAsksForPassword(_ asks: Bool) {
        nw_app_draft_set_reprompt(handle.app, asks)
        refresh()
    }

    /// Removes a removable draft field at `field`.
    func removeDraftField(_ field: Int) {
        nw_app_draft_remove_field(handle.app, field)
        refresh()
    }

    /// Assigns the draft item to `folder`, or removes it from its folder if `nil`.
    func setDraftFolder(_ folder: String?) {
        nw_app_draft_set_folder(handle.app, folder)
        refresh()
    }

    func setDraftFavorite(_ isFavorite: Bool) {
        nw_app_draft_set_favorite(handle.app, isFavorite)
        refresh()
    }

    /// Replaces the draft login's password with a newly generated password.
    func generateDraftPassword() {
        nw_app_draft_generate_password(handle.app)
        refresh()
    }

    /// Generates a new Ed25519 SSH key pair in the draft.
    func generateDraftSSHKey() {
        nw_app_draft_generate_ssh_key(handle.app)
        refresh()
    }

    /// Has the core look for a QR code in `picture`, which shows the area of the screen the user
    /// selected, and read the authenticator key it holds into the draft. `nil` stands for an
    /// area that could not be captured. The answer arrives as a new draft revision, or as a
    /// problem if no code in the area holds a key.
    func scanDraftKey(in picture: ScreenPicture?) {
        if let picture {
            // The core copies the pixels before the call returns.
            picture.pixels.withUnsafeBytes { pixels in
                var lent = NwPicture(
                    pixels: pixels.bindMemory(to: UInt8.self).baseAddress, width: picture.width,
                    height: picture.height, stride: picture.stride)
                nw_app_draft_scan_totp(handle.app, &lent)
            }
        } else {
            nw_app_draft_scan_totp(handle.app, nil)
        }
        refresh()
    }

    /// Updates the URI match detection mode for a website field in the draft.
    func setDraftMatching(_ matching: UriMatch, ofField field: Int) {
        nw_app_draft_set_matching(handle.app, field, matching.wireValue)
        refresh()
    }

    // MARK: On-Demand Secrets

    /// Configured clipboard auto-clear delay, or `nil` if auto-clearing is disabled.
    var clearsClipboardAfter: TimeInterval? {
        let seconds = nw_app_clear_clipboard_seconds(handle.app)
        return seconds == 0 ? nil : TimeInterval(seconds)
    }

    /// Reveals a concealed field value by its index in `ItemDetail.fields`, or `nil` if the vault
    /// is locked or the field is unavailable.
    func reveal(itemID: String, field: Int) -> String? {
        guard let value = nw_app_reveal(handle.app, itemID, field) else { return nil }
        defer { nw_string_free(value) }
        return String(cString: value)
    }

    /// Returns the current TOTP code, remaining seconds, and period for a login. Unlike `reveal`,
    /// polling this does not count as user activity so auto-lock timers remain accurate.
    func authenticatorCode(itemID: String) -> (code: String, secondsLeft: Int, period: Int)? {
        var secondsLeft: UInt32 = 0
        var period: UInt32 = 0
        guard let code = nw_app_totp(handle.app, itemID, &secondsLeft, &period) else {
            return nil
        }
        defer { nw_string_free(code) }
        return (String(cString: code), Int(secondsLeft), Int(period))
    }

    /// Classifies a character (letter, digit, or other) using the core's shared rules for
    /// consistent secret coloring across platforms.
    nonisolated static func kind(of character: Character) -> CharacterKind {
        guard let scalar = character.unicodeScalars.first else { return .other }
        return switch nw_character_kind(scalar.value) {
        case NW_CHARACTER_KIND_LETTER: .letter
        case NW_CHARACTER_KIND_DIGIT: .digit
        default: .other
        }
    }

    // MARK: Change Observation

    /// Invoked on the main thread when the core signals a state change.
    fileprivate func coreDidChange() {
        refresh()
    }

    /// Reads a fresh snapshot and notifies followers if the revision changed.
    ///
    /// Every command calls this synchronously so UI updates reflect user actions immediately
    /// without waiting for the asynchronous dispatch callback.
    private func refresh() {
        let next = Snapshot(readingFrom: handle.app, after: snapshot)
        guard next.revision != snapshot.revision else { return }
        snapshot = next
        // Iterate over the current follower array in registration order; a follower may trigger
        // a nested refresh while iterating.
        for follower in followers {
            if let owner = follower.owner {
                follower.changed(owner)
            }
        }
        NotificationCenter.default.post(name: .coreDidChange, object: self)
    }

    /// Registers `owner` to be notified on the main thread whenever `snapshot` changes, for as
    /// long as `owner` remains alive. Passing `owner` into `changed` avoids retain cycles and
    /// requires no manual unregistration.
    func follow<Owner: AnyObject>(_ owner: Owner, _ changed: @escaping @MainActor (Owner) -> Void) {
        followers.removeAll { $0.owner == nil }
        followers.append(
            Follower(owner: owner) { owner in
                if let owner = owner as? Owner {
                    changed(owner)
                }
            })
    }
}

// MARK: - Core Callbacks

/// Owns the underlying `nw_app` C handle and frees it on deinitialization.
private final class Handle: @unchecked Sendable {
    let app: OpaquePointer
    private let context: Unmanaged<Relay>

    init(app: OpaquePointer, context: Unmanaged<Relay>) {
        self.app = app
        self.context = context
    }

    deinit {
        // After `nw_app_free` returns, the core will not invoke any more callbacks. Any already
        // queued main-thread calls retain `Relay` themselves and see `relay.core == nil`.
        nw_app_free(app)
        context.release()
    }
}

/// Callback context bridging C function pointers back to the weakly held `Core` instance.
private final class Relay: Sendable {
    @MainActor weak var core: Core?
}

/// Work item queued by the core to run on the main thread.
private struct QueuedCall: @unchecked Sendable {
    let relay: Relay
    let function: @convention(c) (UnsafeMutableRawPointer?) -> Void
    let argument: UnsafeMutableRawPointer?
}

/// Core `dispatch` callback that schedules `function(argument)` asynchronously on the main queue.
private func runOnMainThread(
    _ context: UnsafeMutableRawPointer?,
    _ function: (@convention(c) (UnsafeMutableRawPointer?) -> Void)?,
    _ argument: UnsafeMutableRawPointer?
) {
    guard let context, let function else { return }
    // The core is alive during this call, so `Relay` is valid. Capture it strongly in `QueuedCall`
    // so it stays alive even if the core is freed before the main-queue block runs.
    let relay = Unmanaged<Relay>.fromOpaque(context).takeUnretainedValue()
    let call = QueuedCall(relay: relay, function: function, argument: argument)
    DispatchQueue.main.async {
        withExtendedLifetime(call.relay) {
            call.function(call.argument)
        }
    }
}

/// Core `on_change` callback, invoked on the main thread via `runOnMainThread`.
private func coreChanged(_ context: UnsafeMutableRawPointer?) {
    guard let context else { return }
    let relay = Unmanaged<Relay>.fromOpaque(context).takeUnretainedValue()
    MainActor.assumeIsolated {
        relay.core?.coreDidChange()
    }
}

// MARK: - Snapshot Decoding

extension Snapshot {
    /// Reads the core's current state into a Swift `Snapshot`.
    ///
    /// Reuses `places`, `items`, and `detail` from `previous` when their revision numbers are
    /// unchanged, avoiding redundant FFI copies on large vaults.
    fileprivate init(readingFrom app: OpaquePointer, after previous: Snapshot?) {
        let raw = nw_app_snapshot(app)
        defer { nw_snapshot_free(raw) }

        revision = nw_snapshot_revision(raw)
        screen =
            switch nw_snapshot_screen(raw) {
            case NW_SCREEN_LOCKED: .locked
            case NW_SCREEN_UNLOCKED: .unlocked
            default: .loggedOut
            }
        activity =
            switch nw_snapshot_activity(raw) {
            case NW_ACTIVITY_LOGGING_IN: .loggingIn
            case NW_ACTIVITY_UNLOCKING: .unlocking
            case NW_ACTIVITY_SYNCING: .syncing
            case NW_ACTIVITY_SAVING: .saving
            case NW_ACTIVITY_DOWNLOADING: .downloading
            case NW_ACTIVITY_VERIFYING: .verifying
            default: .idle
            }
        problem = Problem.Kind(nw_snapshot_problem(raw)).map { kind in
            Problem(kind: kind, detail: string(nw_snapshot_problem_detail(raw)))
        }
        status =
            switch nw_snapshot_status(raw) {
            case NW_STATUS_LINE_BUSY: .busy
            case NW_STATUS_LINE_PROBLEM: .problem
            case NW_STATUS_LINE_SYNCED: .synced
            default: .nothing
            }
        challenge =
            switch nw_snapshot_challenge(raw) {
            case NW_CHALLENGE_TWO_FACTOR:
                .twoFactor(
                    (0..<nw_snapshot_two_factor_count(raw)).map { index in
                        TwoFactorProvider(nw_snapshot_two_factor_provider(raw, index))
                    })
            case NW_CHALLENGE_DEVICE_VERIFICATION: .deviceVerification
            default: nil
            }
        login = LoginForm(
            server: string(nw_snapshot_login_server(raw)) ?? "",
            warnsUnencrypted: nw_snapshot_login_warns_unencrypted(raw),
            allowsUnencrypted: nw_snapshot_login_allows_unencrypted(raw),
            chosenMethod: Int(nw_snapshot_two_factor_chosen(raw)),
            offersMethods: nw_snapshot_login_offers_methods(raw),
            offersEmailCode: nw_snapshot_login_offers_email_code(raw),
            takesCode: nw_snapshot_login_takes_code(raw))
        if let email = string(nw_snapshot_email(raw)), let server = string(nw_snapshot_server(raw)) {
            account = Account(email: email, server: server)
        } else {
            account = nil
        }
        let syncedAt = nw_snapshot_last_sync(raw)
        lastSync = syncedAt < 0 ? nil : Date(timeIntervalSince1970: TimeInterval(syncedAt))
        search = string(nw_snapshot_search(raw)) ?? ""
        scope = Scope(
            nw_snapshot_scope(raw), kind: nw_snapshot_scope_kind(raw),
            folder: string(nw_snapshot_scope_folder(raw)),
            collection: string(nw_snapshot_scope_collection(raw)))
        settingsRevision = nw_snapshot_settings_revision(raw)
        deviceUnlock = nw_snapshot_device_unlock(raw)
        asksDevice = nw_snapshot_asks_device(raw)
        deviceUnlockAsked = nw_snapshot_device_unlock_asked(raw)
        let waiting = nw_snapshot_ssh_request(raw)
        if waiting != 0, let itemID = string(nw_snapshot_ssh_request_item_id(raw)) {
            let detail = string(nw_snapshot_ssh_request_use_detail(raw)) ?? ""
            let use: SshUse =
                switch nw_snapshot_ssh_request_use(raw) {
                case NW_SSH_USE_LOGIN: .login(user: detail)
                case NW_SSH_USE_GIT: .git
                case NW_SSH_USE_SIGNATURE: .signature(namespace: detail)
                default: .unknown
                }
            sshRequest = SshRequest(
                id: waiting, itemID: itemID,
                keyName: string(nw_snapshot_ssh_request_key_name(raw)) ?? "",
                fingerprint: string(nw_snapshot_ssh_request_fingerprint(raw)) ?? "",
                use: use, process: string(nw_snapshot_ssh_request_process(raw)),
                parent: string(nw_snapshot_ssh_request_parent(raw)),
                isForwarded: nw_snapshot_ssh_request_forwarded(raw),
                needsApproval: nw_snapshot_ssh_request_needs_approval(raw),
                inWords: nw_snapshot_ssh_request_in_words(raw),
                asksAfterUnlock: nw_snapshot_ssh_request_asks_after_unlock(raw))
        } else {
            sshRequest = nil
        }
        sshQuestion =
            switch nw_snapshot_ssh_question(raw) {
            case NW_SSH_QUESTION_DEVICE: .device
            case NW_SSH_QUESTION_WORDS: .words
            default: .none
            }
        let what: Confirmation.What? =
            switch nw_snapshot_confirm(raw) {
            case NW_CONFIRM_LOG_OUT: .logOut
            case NW_CONFIRM_DELETE_ITEM: .deleteItem
            case NW_CONFIRM_DELETE_SEND: .deleteSend
            case NW_CONFIRM_REMOVE_ATTACHMENT: .removeAttachment
            case NW_CONFIRM_DELETE_FOLDER: .deleteFolder
            case NW_CONFIRM_DISCARD_EDITS: .discardEdits
            default: nil
            }
        confirm = what.map {
            Confirmation(what: $0, subject: string(nw_snapshot_confirm_subject(raw)) ?? "")
        }
        notice = nw_snapshot_notice(raw) == NW_NOTICE_SETTINGS_RESET ? .settingsReset : nil
        typing = Typing(readingFrom: raw)
        let offer = nw_snapshot_code_offer(raw)
        code =
            offer == 0
            ? nil
            : OfferedCode(
                offer: offer, login: string(nw_snapshot_code_login(raw)) ?? "",
                types: nw_snapshot_code_types(raw), near: Self.codeNear(raw))
        save = SaveOffer(readingFrom: raw)
        let ask = nw_snapshot_password_ask(raw)
        passwordAsk =
            ask == NW_PASSWORD_ASK_NONE
            ? nil
            : PasswordAsk(
                itemName: string(nw_snapshot_password_ask_item(raw)) ?? "",
                wasWrong: ask == NW_PASSWORD_ASK_WRONG,
                isBeingChecked: ask == NW_PASSWORD_ASK_CHECKING)
        placesRevision = nw_snapshot_places_revision(raw)
        if let previous, previous.placesRevision == placesRevision {
            places = previous.places
        } else {
            places = (0..<nw_snapshot_place_count(raw)).map { index in
                Place(
                    index: index,
                    scope: Scope(
                        nw_snapshot_place_scope(raw, index),
                        kind: nw_snapshot_place_kind(raw, index),
                        folder: string(nw_snapshot_place_folder(raw, index)),
                        collection: string(nw_snapshot_place_collection(raw, index))),
                    count: nw_snapshot_place_items(raw, index),
                    name: string(nw_snapshot_place_name(raw, index)),
                    section: PlaceSection(nw_snapshot_place_section(raw, index)))
            }
        }
        let current = nw_snapshot_place_current(raw)
        currentPlace = current < places.count ? current : nil
        iconsRevision = nw_snapshot_icons_revision(raw)
        canChange = nw_snapshot_can_change(raw)
        can = Set(Command.allCases.filter { nw_snapshot_can(raw, $0.wireValue) })
        offers = Set(Command.allCases.filter { nw_snapshot_offers(raw, $0.wireValue) })
        editing =
            switch nw_snapshot_editing(raw) {
            case NW_EDITING_ITEM: .item
            case NW_EDITING_NEW_ITEM: .newItem
            default: nil
            }
        draftRevision = nw_snapshot_draft_revision(raw)
        draftChanged = nw_snapshot_draft_changed(raw)
        draftCanSave = nw_snapshot_draft_can_save(raw)

        itemsRevision = nw_snapshot_items_revision(raw)
        listEmpty =
            switch nw_snapshot_items_empty(raw) {
            case NW_EMPTINESS_NOTHING_THERE: .nothingThere
            case NW_EMPTINESS_NOTHING_FOUND: .nothingFound
            default: nil
            }
        if let previous, previous.itemsRevision == itemsRevision {
            items = previous.items
        } else {
            items = (0..<nw_snapshot_item_count(raw)).map { index in
                ItemRow(
                    id: string(nw_snapshot_item_id(raw, index)) ?? "",
                    name: string(nw_snapshot_item_name(raw, index)) ?? "",
                    subtitle: string(nw_snapshot_item_subtitle(raw, index)) ?? "",
                    kind: ItemKind(nw_snapshot_item_kind(raw, index)),
                    isFavorite: nw_snapshot_item_favorite(raw, index),
                    icon: string(nw_snapshot_item_icon(raw, index)))
            }
        }

        detailRevision = nw_snapshot_detail_revision(raw)
        if let previous, previous.detailRevision == detailRevision {
            detail = previous.detail
        } else if nw_snapshot_has_detail(raw) {
            detail = ItemDetail(
                id: string(nw_snapshot_detail_id(raw)) ?? "",
                name: string(nw_snapshot_detail_name(raw)) ?? "",
                kind: ItemKind(nw_snapshot_detail_kind(raw)),
                isFavorite: nw_snapshot_detail_favorite(raw),
                folder: string(nw_snapshot_detail_folder(raw)),
                organization: string(nw_snapshot_detail_organization(raw)),
                isTrashed: nw_snapshot_detail_trashed(raw),
                fields: (0..<nw_snapshot_detail_field_count(raw)).map { index in
                    let kind: ValueKind =
                        switch nw_snapshot_detail_field_kind(raw, index) {
                        case NW_VALUE_KIND_YES_OR_NO: .yesOrNo
                        case NW_VALUE_KIND_MOMENT: .moment
                        case NW_VALUE_KIND_COUNT: .count
                        case NW_VALUE_KIND_MONTH: .month
                        case NW_VALUE_KIND_STANDS_FOR: .standsFor
                        default: .text
                        }
                    return ItemField(
                        role: FieldRole(nw_snapshot_detail_field_role(raw, index)),
                        label: string(nw_snapshot_detail_field_label(raw, index)) ?? "",
                        value: string(nw_snapshot_detail_field_value(raw, index)),
                        kind: kind,
                        isConcealed: nw_snapshot_detail_field_concealed(raw, index),
                        copies: nw_snapshot_detail_field_copies(raw, index),
                        opens: string(nw_snapshot_detail_field_opens(raw, index))
                            .flatMap(URL.init(string:)),
                        matching: UriMatch(nw_snapshot_detail_field_matching(raw, index)),
                        group: FieldGroup(nw_snapshot_detail_field_group(raw, index)),
                        isFixedWidth: nw_snapshot_detail_field_fixed_width(raw, index))
                },
                icon: string(nw_snapshot_detail_icon(raw)),
                attachments: (0..<nw_snapshot_detail_attachment_count(raw)).map { index in
                    let size = nw_snapshot_detail_attachment_size(raw, index)
                    return Attachment(
                        name: string(nw_snapshot_detail_attachment_name(raw, index)) ?? "",
                        saveName: string(nw_snapshot_detail_attachment_save_name(raw, index)),
                        size: size < 0 ? nil : Int(size))
                },
                created: date(nw_snapshot_detail_created(raw)),
                revised: date(nw_snapshot_detail_revised(raw)),
                collections: (0..<nw_snapshot_detail_collection_count(raw)).compactMap { index in
                    string(nw_snapshot_detail_collection_name(raw, index))
                },
                needsPassword: nw_snapshot_detail_needs_password(raw),
                pastPasswords: (0..<nw_snapshot_detail_past_password_count(raw)).map { index in
                    date(nw_snapshot_detail_past_password_date(raw, index))
                },
                copied: Dictionary(
                    uniqueKeysWithValues: Command.allCases.compactMap { command in
                        // Sentinel value past the field count indicates no matching field.
                        let field = nw_snapshot_detail_command_field(raw, command.wireValue)
                        let fields = 0..<nw_snapshot_detail_field_count(raw)
                        return fields.contains(field) ? (command, field) : nil
                    }))
        } else {
            detail = nil
        }
    }
}

extension Draft {
    /// Reads the active editor draft from the FFI pointer.
    fileprivate init(readingFrom raw: OpaquePointer) {
        kind = ItemKind(nw_draft_kind(raw))
        name = string(nw_draft_name(raw)) ?? ""
        folder = string(nw_draft_folder(raw))
        isFavorite = nw_draft_favorite(raw)
        fields = (0..<nw_draft_field_count(raw)).map { index in
            DraftField(
                role: FieldRole(nw_draft_field_role(raw, index)),
                label: string(nw_draft_field_label(raw, index)) ?? "",
                value: string(nw_draft_field_value(raw, index)) ?? "",
                isConcealed: nw_draft_field_concealed(raw, index),
                canRemove: nw_draft_field_can_remove(raw, index),
                matching: UriMatch(nw_draft_field_matching(raw, index)),
                choices: (0..<nw_draft_field_choice_count(raw, index)).compactMap { choice in
                    string(nw_draft_field_choice(raw, index, choice))
                },
                isFixed: nw_draft_field_fixed(raw, index),
                control: Control(nw_draft_field_control(raw, index)),
                group: FieldGroup(nw_draft_field_group(raw, index)),
                isRequired: nw_draft_field_required(raw, index),
                isNamed: nw_draft_field_named(raw, index),
                conceals: nw_draft_field_conceals(raw, index),
                isFixedWidth: nw_draft_field_fixed_width(raw, index),
                makes: {
                    switch nw_draft_field_makes(raw, index) {
                    case NW_MAKES_PASSWORD: .password
                    case NW_MAKES_SSH_KEY: .sshKey
                    default: nil
                    }
                }(),
                scans: nw_draft_field_scans(raw, index),
                choosesMatching: nw_draft_field_chooses_matching(raw, index))
        }
        folders = (0..<nw_draft_folder_count(raw)).compactMap { index in
            string(nw_draft_folder_name(raw, index))
        }
        groups = (0..<nw_draft_group_count(raw)).map { group in
            DraftGroup(
                group: FieldGroup(nw_draft_group(raw, group)),
                fields: (0..<nw_draft_group_field_count(raw, group)).map {
                    nw_draft_group_field(raw, group, $0)
                },
                adds: (0..<nw_draft_group_add_count(raw, group)).map {
                    FieldRole(nw_draft_group_add(raw, group, $0))
                })
        }
        asksForPassword = nw_draft_reprompt(raw)
        isFiled = nw_draft_has(raw, NW_DRAFT_PART_FOLDER.rawValue)
        canBeFavorite = nw_draft_has(raw, NW_DRAFT_PART_FAVORITE.rawValue)
        canAskAgain = nw_draft_has(raw, NW_DRAFT_PART_REPROMPT.rawValue)
    }
}

extension FieldGroup {
    fileprivate init(_ group: NwFieldGroup) {
        self =
            switch group {
            case NW_FIELD_GROUP_WEBSITES: .websites
            case NW_FIELD_GROUP_IDENTIFICATION: .identification
            case NW_FIELD_GROUP_CONTACT: .contact
            case NW_FIELD_GROUP_ADDRESS: .address
            case NW_FIELD_GROUP_CUSTOM: .custom
            case NW_FIELD_GROUP_NOTES: .notes
            case NW_FIELD_GROUP_SHARING: .sharing
            default: .main
            }
    }
}

extension Control {
    fileprivate init(_ control: NwControl) {
        self =
            switch control {
            case NW_CONTROL_SECRET: .secret
            case NW_CONTROL_LINES: .lines
            case NW_CONTROL_SECRET_LINES: .secretLines
            case NW_CONTROL_CHOICE: .choice
            case NW_CONTROL_YES_OR_NO: .yesOrNo
            case NW_CONTROL_FILE: .file
            case NW_CONTROL_SHOWN: .shown
            default: .text
            }
    }
}

extension Scope {
    /// Converts a core scope enum and its associated payload into a Swift `Scope`.
    fileprivate init(_ scope: NwScope, kind: NwItemKind, folder: String?, collection: String?) {
        self =
            switch scope {
            case NW_SCOPE_FAVORITES: .favorites
            case NW_SCOPE_TRASH: .trash
            case NW_SCOPE_KIND: .kind(ItemKind(kind))
            case NW_SCOPE_FOLDER: .folder(folder ?? "")
            case NW_SCOPE_NO_FOLDER: .noFolder
            case NW_SCOPE_SENDS: .sends
            case NW_SCOPE_COLLECTION: .collection(collection ?? "")
            default: .all
            }
    }
}

extension Command {
    /// FFI enum raw value for this command.
    fileprivate var wireValue: UInt32 {
        let command =
            switch self {
            case .sync: NW_COMMAND_SYNC
            case .lock: NW_COMMAND_LOCK
            case .logOut: NW_COMMAND_LOG_OUT
            case .find: NW_COMMAND_FIND
            case .choosePlace: NW_COMMAND_CHOOSE_PLACE
            case .newItem: NW_COMMAND_NEW_ITEM
            case .newFolder: NW_COMMAND_NEW_FOLDER
            case .newSend: NW_COMMAND_NEW_SEND
            case .renameFolder: NW_COMMAND_RENAME_FOLDER
            case .deleteFolder: NW_COMMAND_DELETE_FOLDER
            case .edit: NW_COMMAND_EDIT
            case .save: NW_COMMAND_SAVE
            case .toggleFavorite: NW_COMMAND_TOGGLE_FAVORITE
            case .attachFile: NW_COMMAND_ATTACH_FILE
            case .moveToTrash: NW_COMMAND_MOVE_TO_TRASH
            case .restore: NW_COMMAND_RESTORE
            case .delete: NW_COMMAND_DELETE
            case .copySendLink: NW_COMMAND_COPY_SEND_LINK
            case .removeSendPassword: NW_COMMAND_REMOVE_SEND_PASSWORD
            case .copyUsername: NW_COMMAND_COPY_USERNAME
            case .copyPassword: NW_COMMAND_COPY_PASSWORD
            case .copyCode: NW_COMMAND_COPY_CODE
            case .saveAttachment: NW_COMMAND_SAVE_ATTACHMENT
            case .removeAttachment: NW_COMMAND_REMOVE_ATTACHMENT
            case .setUpSsh: NW_COMMAND_SET_UP_SSH
            case .changeSettings: NW_COMMAND_CHANGE_SETTINGS
            case .deselect: NW_COMMAND_DESELECT
            case .typeIntoApp: NW_COMMAND_TYPE_INTO_APP
            }
        return command.rawValue
    }
}

extension Setting {
    /// FFI enum raw value for this setting.
    fileprivate var wireValue: UInt32 {
        let setting =
            switch self {
            case .lockTimeout: NW_SETTING_LOCK_TIMEOUT
            case .lockWhenAway: NW_SETTING_LOCK_WHEN_AWAY
            case .syncInterval: NW_SETTING_SYNC_INTERVAL
            case .clearClipboard: NW_SETTING_CLEAR_CLIPBOARD
            case .websiteIcons: NW_SETTING_WEBSITE_ICONS
            case .sshAgent: NW_SETTING_SSH_AGENT
            case .sshAgentAsk: NW_SETTING_SSH_AGENT_ASK
            case .generatorLength: NW_SETTING_GENERATOR_LENGTH
            case .generatorLowercase: NW_SETTING_GENERATOR_LOWERCASE
            case .generatorUppercase: NW_SETTING_GENERATOR_UPPERCASE
            case .generatorDigits: NW_SETTING_GENERATOR_DIGITS
            case .generatorSymbols: NW_SETTING_GENERATOR_SYMBOLS
            case .generatorAvoidAmbiguous: NW_SETTING_GENERATOR_AVOID_AMBIGUOUS
            case .statusIcon: NW_SETTING_STATUS_ICON
            case .autotype: NW_SETTING_AUTOTYPE
            case .autotypeByShortcut: NW_SETTING_AUTOTYPE_BY_SHORTCUT
            case .browser: NW_SETTING_BROWSER
            case .browserFillsAtOnce: NW_SETTING_BROWSER_FILLS_AT_ONCE
            case .updateChecks: NW_SETTING_UPDATE_CHECKS
            }
        return setting.rawValue
    }
}

extension UriMatch {
    fileprivate init(_ matching: NwUriMatch) {
        self =
            switch matching {
            case NW_URI_MATCH_DOMAIN: .domain
            case NW_URI_MATCH_HOST: .host
            case NW_URI_MATCH_STARTS_WITH: .startsWith
            case NW_URI_MATCH_EXACT: .exact
            case NW_URI_MATCH_REGULAR_EXPRESSION: .regularExpression
            case NW_URI_MATCH_NEVER: .never
            default: .default
            }
    }

    /// FFI enum raw value for this URI match rule.
    fileprivate var wireValue: UInt32 {
        let matching =
            switch self {
            case .default: NW_URI_MATCH_DEFAULT
            case .domain: NW_URI_MATCH_DOMAIN
            case .host: NW_URI_MATCH_HOST
            case .startsWith: NW_URI_MATCH_STARTS_WITH
            case .exact: NW_URI_MATCH_EXACT
            case .regularExpression: NW_URI_MATCH_REGULAR_EXPRESSION
            case .never: NW_URI_MATCH_NEVER
            }
        return matching.rawValue
    }
}

/// Converts a Unix timestamp in seconds to a `Date`, treating negative values as `nil`.
private func date(_ seconds: Int64) -> Date? {
    seconds < 0 ? nil : Date(timeIntervalSince1970: TimeInterval(seconds))
}

/// Copies a nullable C string into a Swift `String?`.
private func string(_ pointer: UnsafePointer<CChar>?) -> String? {
    pointer.map { String(cString: $0) }
}

extension Problem.Kind {
    fileprivate init?(_ code: NwProblem) {
        switch code {
        case NW_PROBLEM_NONE: return nil
        case NW_PROBLEM_NOT_LOGGED_IN: self = .notLoggedIn
        case NW_PROBLEM_LOCKED: self = .locked
        case NW_PROBLEM_INVALID_CREDENTIALS: self = .invalidCredentials
        case NW_PROBLEM_WRONG_PASSWORD: self = .wrongPassword
        case NW_PROBLEM_TWO_FACTOR_REQUIRED: self = .twoFactorRequired
        case NW_PROBLEM_DEVICE_VERIFICATION_REQUIRED: self = .deviceVerificationRequired
        case NW_PROBLEM_INVALID_CODE: self = .invalidCode
        case NW_PROBLEM_SESSION_EXPIRED: self = .sessionExpired
        case NW_PROBLEM_NOT_FOUND: self = .notFound
        case NW_PROBLEM_AMBIGUOUS: self = .ambiguous
        case NW_PROBLEM_NO_SUCH_FIELD: self = .noSuchField
        case NW_PROBLEM_NETWORK: self = .network
        case NW_PROBLEM_SERVER: self = .server
        case NW_PROBLEM_UNSUPPORTED: self = .unsupported
        case NW_PROBLEM_INVALID_INPUT: self = .invalidInput
        default: self = .internal
        }
    }
}

extension TwoFactorProvider {
    fileprivate init(_ provider: NwTwoFactorProvider) {
        self =
            switch provider {
            case NW_TWO_FACTOR_PROVIDER_AUTHENTICATOR: .authenticator
            case NW_TWO_FACTOR_PROVIDER_EMAIL: .email
            case NW_TWO_FACTOR_PROVIDER_DUO: .duo
            case NW_TWO_FACTOR_PROVIDER_YUBIKEY: .yubiKey
            case NW_TWO_FACTOR_PROVIDER_ORGANIZATION_DUO: .organizationDuo
            case NW_TWO_FACTOR_PROVIDER_WEB_AUTHN: .webAuthn
            default: .other
            }
    }

    /// FFI enum raw value for this two-factor provider.
    fileprivate var wireValue: UInt32 {
        let provider =
            switch self {
            case .authenticator: NW_TWO_FACTOR_PROVIDER_AUTHENTICATOR
            case .email: NW_TWO_FACTOR_PROVIDER_EMAIL
            case .duo: NW_TWO_FACTOR_PROVIDER_DUO
            case .yubiKey: NW_TWO_FACTOR_PROVIDER_YUBIKEY
            case .organizationDuo: NW_TWO_FACTOR_PROVIDER_ORGANIZATION_DUO
            case .webAuthn: NW_TWO_FACTOR_PROVIDER_WEB_AUTHN
            case .other: NW_TWO_FACTOR_PROVIDER_OTHER
            }
        return provider.rawValue
    }
}

extension Snapshot {
    /// Reads the screen bounds of the filled fields for an offered code, if provided.
    fileprivate static func codeNear(_ raw: OpaquePointer?) -> CGRect? {
        var x: Int32 = 0
        var y: Int32 = 0
        var width: UInt32 = 0
        var height: UInt32 = 0
        guard nw_snapshot_code_near(raw, &x, &y, &width, &height), width > 0, height > 0 else {
            return nil
        }
        return CGRect(x: Int(x), y: Int(y), width: Int(width), height: Int(height))
    }
}

extension SaveOffer {
    /// Reads a pending browser login save offer from the snapshot, if present.
    fileprivate init?(readingFrom raw: OpaquePointer?) {
        let offer = nw_snapshot_save_offer(raw)
        let kind: Kind
        switch nw_snapshot_save_kind(raw) {
        case NW_SAVE_KIND_NEW: kind = .new
        case NW_SAVE_KIND_UPDATE: kind = .update
        default: return nil
        }
        guard offer != 0 else { return nil }
        self.offer = offer
        self.kind = kind
        site = string(nw_snapshot_save_site(raw)) ?? ""
        username = string(nw_snapshot_save_username(raw))
        login = string(nw_snapshot_save_login(raw))
        asksPassword = nw_snapshot_save_asks_password(raw)
        canEdit = nw_snapshot_save_can_edit(raw)
        canNever = nw_snapshot_save_can_never(raw)
        isSaving = nw_snapshot_save_saving(raw)
        problem = Problem.Kind(nw_snapshot_save_problem(raw)).map { kind in
            Problem(kind: kind, detail: string(nw_snapshot_save_problem_message(raw)))
        }
        var x: Int32 = 0
        var y: Int32 = 0
        var width: UInt32 = 0
        var height: UInt32 = 0
        near =
            nw_snapshot_save_near(raw, &x, &y, &width, &height) && width > 0 && height > 0
            ? CGRect(x: Int(x), y: Int(y), width: Int(width), height: Int(height)) : nil
    }
}

extension OfferedCode.Use {
    /// FFI enum value for this code usage action.
    fileprivate var raw: NwCodeUse {
        switch self {
        case .type: NW_CODE_USE_TYPE
        case .copy: NW_CODE_USE_COPY
        }
    }
}

extension Typing {
    /// Reads the active auto-type state from the snapshot, if any.
    fileprivate init?(readingFrom raw: OpaquePointer?) {
        let stage: Stage
        switch nw_snapshot_typing_stage(raw) {
        case NW_TYPING_STAGE_TARGET: stage = .target
        case NW_TYPING_STAGE_UNLOCK: stage = .unlock
        case NW_TYPING_STAGE_CHOOSE: stage = .choose
        case NW_TYPING_STAGE_PASSWORD: stage = .password
        case NW_TYPING_STAGE_FIELDS: stage = .fields
        case NW_TYPING_STAGE_UNREACHABLE: stage = .unreachable
        default: return nil
        }
        self.stage = stage
        request = nw_snapshot_typing_request(raw)
        window = string(nw_snapshot_typing_window(raw)) ?? ""
        isBrowser = nw_snapshot_typing_caution(raw) == NW_TYPING_CAUTION_BROWSER
        search = string(nw_snapshot_typing_search(raw)) ?? ""
        logins = (0..<nw_snapshot_typing_login_count(raw)).map { index in
            Login(
                id: string(nw_snapshot_typing_login_id(raw, index)) ?? "",
                name: string(nw_snapshot_typing_login_name(raw, index)) ?? "",
                username: string(nw_snapshot_typing_login_username(raw, index)) ?? "")
        }
        login = string(nw_snapshot_typing_login(raw))
        wasWrong = nw_snapshot_typing_wrong(raw)
        fields = (0..<nw_snapshot_typing_field_count(raw)).map { index in
            let kind: Field.Kind =
                switch nw_snapshot_typing_field_kind(raw, index) {
                case NW_TYPED_FIELD_USERNAME: .username
                case NW_TYPED_FIELD_PASSWORD: .password
                case NW_TYPED_FIELD_CODE: .code
                default: .custom
                }
            return Field(
                kind: kind, label: string(nw_snapshot_typing_field_label(raw, index)) ?? "",
                shown: string(nw_snapshot_typing_field_shown(raw, index)))
        }
        remember = string(nw_snapshot_typing_remember(raw))
        remembered = string(nw_snapshot_typing_remembered(raw))
        rememberProblem = Problem.Kind(nw_snapshot_typing_remember_problem(raw)).map { kind in
            Problem(
                kind: kind, detail: string(nw_snapshot_typing_remember_problem_message(raw)))
        }
    }
}

extension TypingShortcut {
    /// Decodes a packed core shortcut bitmask (ASCII key in the low 8 bits, modifier flags above).
    init(number: UInt32) {
        control = number & UInt32(NW_SHORTCUT_CONTROL) != 0
        option = number & UInt32(NW_SHORTCUT_ALT) != 0
        shift = number & UInt32(NW_SHORTCUT_SHIFT) != 0
        command = number & UInt32(NW_SHORTCUT_META) != 0
        key = Character(Unicode.Scalar(UInt8(number & 0xFF)))
    }

    /// Encodes the shortcut into the core's bitmask representation. Non-ASCII keys encode as `0`
    /// and are rejected by the core.
    var number: UInt32 {
        var number = UInt32(key.asciiValue ?? 0)
        if control { number |= UInt32(NW_SHORTCUT_CONTROL) }
        if option { number |= UInt32(NW_SHORTCUT_ALT) }
        if shift { number |= UInt32(NW_SHORTCUT_SHIFT) }
        if command { number |= UInt32(NW_SHORTCUT_META) }
        return number
    }
}

extension Setting {
    /// Value kind reported by the core for formatting and editing this setting.
    var kind: SettingKind {
        switch nw_setting_kind(wireValue) {
        case NW_SETTING_KIND_DURATION: .duration
        case NW_SETTING_KIND_COUNT: .count
        case NW_SETTING_KIND_SSH_ASK: .sshAsk
        default: .yesOrNo
        }
    }
}

extension SshAsk {
    /// Decodes the core's numeric representation of an SSH confirmation policy.
    init(number: UInt64) {
        self =
            switch number {
            case UInt64(NW_SSH_ASK_UNTIL_LOCKED.rawValue): .untilLocked
            case UInt64(NW_SSH_ASK_NEVER.rawValue): .never
            default: .always
            }
    }
}

extension PlaceSection {
    fileprivate init(_ section: NwPlaceSection) {
        self =
            switch section {
            case NW_PLACE_SECTION_KINDS: .kinds
            case NW_PLACE_SECTION_FOLDERS: .folders
            case NW_PLACE_SECTION_COLLECTIONS: .collections
            case NW_PLACE_SECTION_APART: .apart
            default: .everything
            }
    }
}

extension Core {
    /// Formats a verification code for display (for example, splitting 6 digits into two halves).
    static func grouped(_ code: String) -> String {
        guard let shown = nw_code_grouped(code) else { return code }
        defer { nw_string_free(shown) }
        return String(cString: shown)
    }

    /// Set of symbol characters used by the password generator.
    static var generatorSymbols: String {
        String(cString: nw_generator_symbols())
    }
}

extension ItemKind {
    /// Item types supported for filtering and creation, in the core's display order.
    static let creatable: [ItemKind] = (0..<nw_item_kind_count()).map { ItemKind(nw_item_kind($0)) }

    fileprivate init(_ kind: NwItemKind) {
        self =
            switch kind {
            case NW_ITEM_KIND_LOGIN: .login
            case NW_ITEM_KIND_SECURE_NOTE: .secureNote
            case NW_ITEM_KIND_CARD: .card
            case NW_ITEM_KIND_IDENTITY: .identity
            case NW_ITEM_KIND_SSH_KEY: .sshKey
            case NW_ITEM_KIND_TEXT_SEND: .textSend
            case NW_ITEM_KIND_FILE_SEND: .fileSend
            case NW_ITEM_KIND_OTHER_SEND: .otherSend
            default: .other
            }
    }

    /// FFI enum raw value for this item type.
    fileprivate var wireValue: UInt32 {
        let kind =
            switch self {
            case .login: NW_ITEM_KIND_LOGIN
            case .secureNote: NW_ITEM_KIND_SECURE_NOTE
            case .card: NW_ITEM_KIND_CARD
            case .identity: NW_ITEM_KIND_IDENTITY
            case .sshKey: NW_ITEM_KIND_SSH_KEY
            case .other: NW_ITEM_KIND_OTHER
            case .textSend: NW_ITEM_KIND_TEXT_SEND
            case .fileSend: NW_ITEM_KIND_FILE_SEND
            case .otherSend: NW_ITEM_KIND_OTHER_SEND
            }
        return kind.rawValue
    }
}

extension FieldRole {
    fileprivate init(_ role: NwFieldRole) {
        self =
            switch role {
            case NW_FIELD_ROLE_USERNAME: .username
            case NW_FIELD_ROLE_PASSWORD: .password
            case NW_FIELD_ROLE_TOTP: .totp
            case NW_FIELD_ROLE_URI: .uri
            case NW_FIELD_ROLE_NOTES: .notes
            case NW_FIELD_ROLE_CARDHOLDER_NAME: .cardholderName
            case NW_FIELD_ROLE_CARD_BRAND: .cardBrand
            case NW_FIELD_ROLE_CARD_NUMBER: .cardNumber
            case NW_FIELD_ROLE_CARD_EXPIRY_MONTH: .cardExpiryMonth
            case NW_FIELD_ROLE_CARD_EXPIRY_YEAR: .cardExpiryYear
            case NW_FIELD_ROLE_CARD_SECURITY_CODE: .cardSecurityCode
            case NW_FIELD_ROLE_IDENTITY_TITLE: .identityTitle
            case NW_FIELD_ROLE_IDENTITY_FIRST_NAME: .identityFirstName
            case NW_FIELD_ROLE_IDENTITY_MIDDLE_NAME: .identityMiddleName
            case NW_FIELD_ROLE_IDENTITY_LAST_NAME: .identityLastName
            case NW_FIELD_ROLE_IDENTITY_USERNAME: .identityUsername
            case NW_FIELD_ROLE_IDENTITY_COMPANY: .identityCompany
            case NW_FIELD_ROLE_IDENTITY_SSN: .identitySSN
            case NW_FIELD_ROLE_IDENTITY_PASSPORT_NUMBER: .identityPassportNumber
            case NW_FIELD_ROLE_IDENTITY_LICENSE_NUMBER: .identityLicenseNumber
            case NW_FIELD_ROLE_IDENTITY_EMAIL: .identityEmail
            case NW_FIELD_ROLE_IDENTITY_PHONE: .identityPhone
            case NW_FIELD_ROLE_IDENTITY_ADDRESS1: .identityAddress1
            case NW_FIELD_ROLE_IDENTITY_ADDRESS2: .identityAddress2
            case NW_FIELD_ROLE_IDENTITY_ADDRESS3: .identityAddress3
            case NW_FIELD_ROLE_IDENTITY_CITY: .identityCity
            case NW_FIELD_ROLE_IDENTITY_STATE: .identityState
            case NW_FIELD_ROLE_IDENTITY_POSTAL_CODE: .identityPostalCode
            case NW_FIELD_ROLE_IDENTITY_COUNTRY: .identityCountry
            case NW_FIELD_ROLE_SSH_PUBLIC_KEY: .sshPublicKey
            case NW_FIELD_ROLE_SSH_FINGERPRINT: .sshFingerprint
            case NW_FIELD_ROLE_SSH_PRIVATE_KEY: .sshPrivateKey
            case NW_FIELD_ROLE_CUSTOM_BOOLEAN: .customBoolean
            case NW_FIELD_ROLE_SEND_TEXT: .sendText
            case NW_FIELD_ROLE_SEND_FILE: .sendFile
            case NW_FIELD_ROLE_SEND_LINK: .sendLink
            case NW_FIELD_ROLE_SEND_DELETION: .sendDeletion
            case NW_FIELD_ROLE_SEND_EXPIRATION: .sendExpiration
            case NW_FIELD_ROLE_SEND_ACCESS_COUNT: .sendAccessCount
            case NW_FIELD_ROLE_SEND_MAX_ACCESS_COUNT: .sendMaxAccessCount
            case NW_FIELD_ROLE_SEND_PASSWORD: .sendPassword
            case NW_FIELD_ROLE_SEND_HIDE_EMAIL: .sendHideEmail
            case NW_FIELD_ROLE_SEND_DISABLED: .sendDisabled
            case NW_FIELD_ROLE_CUSTOM_LINKED: .customLinked
            case NW_FIELD_ROLE_PASSKEY: .passkey
            default: .custom
            }
    }
}
