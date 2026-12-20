import AppKit

/// Initializes the Rust core, manages application windows, and dispatches menu and toolbar commands.
///
/// Also manages Dock and menu bar presence. When any standard window is open, the app appears
/// in the Dock normally. When the last window closes, the app keeps running to hold the unlocked
/// vault for `nw` and `ssh`, hiding from the Dock if the menu bar status icon is enabled. Clicking
/// the status icon reopens the main window and restores the Dock icon. If the menu bar icon is
/// disabled in Settings, the app remains in the Dock.
@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSUserInterfaceValidations {
    private var core: Core?
    private(set) var clipboard: Clipboard?
    private(set) var mainWindow: MainWindowController?
    /// Settings window controller, created lazily on first request.
    private(set) var settingsWindow: SettingsWindowController?
    /// Password generator window controller, created lazily on first request.
    private(set) var generatorWindow: GeneratorWindowController?
    private let statusItem = StatusItemController()
    /// System login-item controller. Replaced with a fake in tests.
    var loginItem: any LoginItem = SystemLoginItem()
    /// System AutoFill integration. Replaced with a fake in tests.
    var autoFill: any AutoFillSystem = SystemAutoFill()
    /// System auto-type integration (global hotkeys, frontmost app, synthetic typing).
    /// Replaced with a fake in tests.
    var typingSystem: any TypingSystem = SystemTyping()
    /// Coordinates auto-type requests, verification code panels, and save-login prompts.
    private(set) var typing: TypingController?
    /// Keeps the macOS AutoFill credential store in sync with the vault.
    private(set) var fillSuggestions: FillSuggestions?
    /// Handles Touch ID / Apple Watch unlock requests from the AutoFill extension.
    private(set) var fillUnlocker: FillUnlocker?
    /// Last `settingsRevision` applied to shell-level settings (such as the menu bar icon).
    private var appliedSettings: UInt64?
    #if NW_UPDATES
        /// Finds and installs new versions; absent in builds a store updates.
        private(set) var updates: Updates?
    #endif

    func applicationDidFinishLaunching(_ notification: Notification) {
        // NativeWarden is a single-window app; disable automatic window tabbing before building
        // the menu bar so macOS does not insert tab commands into the View menu.
        NSWindow.allowsAutomaticWindowTabbing = false
        NSApp.mainMenu = MainMenu.make()
        do {
            // Host the local agent so the `nw` CLI and the desktop app share one unlocked vault.
            let core = try Core(hostsAgent: true)
            start(with: core)
            #if NW_UPDATES
                // Whether to check is read before the vault is unlocked, so checks run either way.
                let updates = Updates(checksAutomatically: core.setting(.updateChecks).value != 0)
                updates.comeForward = { [weak self] in self?.comeForward() }
                self.updates = updates
            #endif
            // Bring the app forward and into the Dock when an SSH signing request arrives.
            mainWindow?.sshRequests?.comeForward = { [weak self] in self?.comeForward() }
            NotificationCenter.default.addObserver(
                self, selector: #selector(windowWillClose(_:)),
                name: NSWindow.willCloseNotification, object: nil)
            applyShellSettings()
            startAutoFill()
            startTyping()
            watchForBeingLeft()
            // When launched at login or by the AutoFill extension, start quietly in the menu bar
            // if the core allows it (for AutoFill, unlock happens directly in the extension UI).
            let forAFill = FillPlace.takeQuietStart()
            if core.startsQuietly(byTheUser: !(Self.wasOpenedAtLogin || forAFill)) {
                settleInDock()
                return
            }
            if forAFill {
                // Without a menu bar icon, open the window without stealing focus.
                mainWindow?.showWindow(nil)
            } else {
                showMainWindow(nil)
            }
        } catch {
            let alert = NSAlert()
            alert.alertStyle = .critical
            alert.messageText = String(localized: "NativeWarden could not start.")
            alert.informativeText = error.localizedDescription
            alert.runModal()
            NSApp.terminate(nil)
        }
    }

    /// Biometric / device unlock provider (Touch ID and Apple Watch by default; overridable in tests).
    private var deviceUnlocker: any DeviceUnlocker = EnclaveUnlocker()

    /// Creates the main window and controllers for `core` without showing the window.
    func start(
        with core: Core, pasteboard: NSPasteboard = .general,
        deviceUnlocker: (any DeviceUnlocker)? = nil
    ) {
        if let deviceUnlocker {
            self.deviceUnlocker = deviceUnlocker
        }
        // Read the clipboard timeout dynamically so changes in Settings take effect immediately.
        let clipboard = Clipboard(
            pasteboard: pasteboard, clearsAfter: { [weak core] in core?.clearsClipboardAfter })
        self.core = core
        self.clipboard = clipboard
        mainWindow = MainWindowController(
            core: core, clipboard: clipboard, deviceUnlocker: self.deviceUnlocker)
        fillUnlocker = FillUnlocker(core: core, deviceUnlocker: self.deviceUnlocker)
        statusItem.clicked = { [weak self] in self?.showMainWindow(nil) }
        statusItem.menu = { [weak core] in
            StatusItemController.menu(offeringToLock: core?.snapshot.can.contains(.lock) ?? false)
        }
        core.follow(self) { $0.coreDidChange() }
    }

    /// System notifications indicating the user stepped away (sleep, fast user switch, screen lock).
    static let awayNotifications: [(center: NotificationCenter, name: Notification.Name)] = [
        (NSWorkspace.shared.notificationCenter, NSWorkspace.willSleepNotification),
        (NSWorkspace.shared.notificationCenter, NSWorkspace.sessionDidResignActiveNotification),
        (DistributedNotificationCenter.default(), Notification.Name("com.apple.screenIsLocked")),
    ]

    /// Notifies the core when the Mac sleeps, switches users, or locks its screen so the core
    /// can lock the vault according to user settings.
    private func watchForBeingLeft() {
        for (center, name) in Self.awayNotifications {
            center.addObserver(self, selector: #selector(wasLeft(_:)), name: name, object: nil)
        }
    }

    @objc func wasLeft(_ notification: Notification) {
        core?.noteAway()
    }

    /// Whether macOS launched the app as a login item rather than directly by the user.
    private static var wasOpenedAtLogin: Bool {
        let event = NSAppleEventManager.shared().currentAppleEvent
        return event?.eventID == kAEOpenApplication
            && event?.paramDescriptor(forKeyword: keyAEPropData)?.enumCodeValue
                == keyAELaunchedAsLogInItem
    }

    /// Starts the AutoFill extension socket server and syncs vault logins with the system
    /// AutoFill credential store when this build includes AutoFill support.
    func startAutoFill() {
        guard let core, autoFill.isAvailable else { return }
        if !isHostingTests, let socket = FillPlace.socket {
            // Ensure the shared App Group directory exists before binding the socket.
            try? FileManager.default.createDirectory(
                at: socket.deletingLastPathComponent(), withIntermediateDirectories: true)
            // Restrict socket access to our own signed AutoFill extension since it serves
            // credentials. Any failure is surfaced in Settings.
            autoFill.isListening = core.serveFills(at: socket, allowing: .ownCode)
        }
        fillSuggestions = FillSuggestions(core: core, system: autoFill)
        // Refresh AutoFill suggestions and Settings status when the user leaves System Settings.
        NSWorkspace.shared.notificationCenter.addObserver(
            self, selector: #selector(anotherAppWasLeft(_:)),
            name: NSWorkspace.didDeactivateApplicationNotification, object: nil)
    }

    @objc private func anotherAppWasLeft(_ notification: Notification) {
        let left =
            (notification.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication)?
            .bundleIdentifier
        fillSuggestions?.left(left)
        if left == FillSuggestions.systemSettings {
            settingsWindow?.refreshAutoFill()
        }
    }

    /// Initializes the auto-type controller to listen for the configured shortcut and handle
    /// auto-type, verification code, and save-login panels.
    func startTyping() {
        guard let core, let clipboard else { return }
        typing = TypingController(core: core, system: typingSystem, clipboard: clipboard) {
            [weak self] in
            self?.showMainWindow(nil)
        }
    }

    /// Refreshes system-managed states (AutoFill and Accessibility permissions) when returning
    /// to NativeWarden from another app such as System Settings.
    func applicationDidBecomeActive(_ notification: Notification) {
        fillSuggestions?.update(forgettingWhatWasWritten: true)
        settingsWindow?.refreshAutoFill()
        settingsWindow?.refreshTyping()
    }

    private func coreDidChange() {
        followQuitting()
        // Never register a status item or change Dock visibility during unit tests.
        if !isHostingTests, applyShellSettings() {
            settleInDock()
        }
    }

    /// Syncs shell-level settings (currently the menu bar status item) with the core.
    /// Returns `true` if settings changed since the last update.
    @discardableResult
    private func applyShellSettings() -> Bool {
        guard let core, appliedSettings != core.snapshot.settingsRevision else { return false }
        appliedSettings = core.snapshot.settingsRevision
        statusItem.setVisible(core.setting(.statusIcon).value != 0)
        #if NW_UPDATES
            updates?.checksAutomatically(core.setting(.updateChecks).value != 0)
        #endif
        return true
    }

    // MARK: The Dock

    /// Returns `true` if the app should appear in the Dock: whenever a window is open, or
    /// when the menu bar icon is disabled so the user still has a way to reach the app.
    nonisolated static func belongsInDock(hasWindows: Bool, hasStatusIcon: Bool) -> Bool {
        hasWindows || !hasStatusIcon
    }

    /// Returns `true` if any standard titled window (visible or minimized) is open, excluding
    /// `closing` and transient floating panels.
    private func hasWindows(otherThan closing: NSWindow?) -> Bool {
        NSApp.windows.contains { window in
            // Exclude auto-type floating panels since they are transient overlays.
            window !== closing && window.styleMask.contains(.titled)
                && window !== typing?.chooser.window && window !== typing?.panel.window
                && (window.isVisible || window.isMiniaturized)
        }
    }

    @objc private func windowWillClose(_ notification: Notification) {
        // Re-evaluate Dock visibility on the next run-loop turn after the window closes.
        let closing = notification.object as? NSWindow
        Task { @MainActor [weak self] in
            self?.settleInDock(without: closing)
        }
    }

    /// Updates `activationPolicy` to show or hide the Dock icon based on open windows and
    /// menu bar icon visibility.
    private func settleInDock(without closing: NSWindow? = nil) {
        // Leave activation policy untouched while hosting unit tests.
        guard !isHostingTests, let core else { return }
        let belongs = Self.belongsInDock(
            hasWindows: hasWindows(otherThan: closing),
            hasStatusIcon: core.setting(.statusIcon).value != 0)
        let policy: NSApplication.ActivationPolicy = belongs ? .regular : .accessory
        guard NSApp.activationPolicy() != policy else { return }
        if !belongs {
            // Hide before switching to `.accessory` so the previously active app regains focus
            // and its menu bar cleanly.
            NSApp.hide(nil)
        }
        NSApp.setActivationPolicy(policy)
    }

    /// Restores the Dock icon if hidden and activates NativeWarden in front of other apps.
    private func comeForward() {
        guard !isHostingTests else { return }
        // Switch to `.regular` before activating so macOS displays NativeWarden's menu bar.
        if NSApp.activationPolicy() != .regular {
            NSApp.setActivationPolicy(.regular)
        }
        if NSApp.isHidden {
            NSApp.unhide(nil)
        }
        // Force activation when triggered from the menu bar icon or an external `ssh` request.
        NSApp.activate(ignoringOtherApps: true)
    }

    /// Activates the app and shows the given window controller.
    private func show(_ window: NSWindowController?) {
        // Never display windows on screen during unit tests.
        guard !isHostingTests else { return }
        comeForward()
        window?.showWindow(nil)
    }

    /// Callback to respond to delayed termination. Replaced in unit tests.
    var replyToQuitting: (Bool) -> Void = { quits in
        NSApp.reply(toApplicationShouldTerminate: quits)
    }
    /// Whether termination is paused while waiting for the unsaved-changes confirmation.
    private var isWaitingToQuit = false

    /// Checks for unsaved editor changes before quitting. Delegates to `core.cancelEdit()`,
    /// which requests confirmation if the draft is dirty.
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard let core, core.snapshot.editing != nil else { return .terminateNow }
        core.cancelEdit()
        guard core.snapshot.confirm?.what == .discardEdits else {
            return core.snapshot.editing == nil ? .terminateNow : .terminateCancel
        }
        // Bring the main window forward so the discard-changes sheet is visible.
        showMainWindow(nil)
        isWaitingToQuit = true
        return .terminateLater
    }

    /// Completes or cancels pending termination once the discard-changes prompt resolves.
    private func followQuitting() {
        guard isWaitingToQuit, let core, core.snapshot.confirm?.what != .discardEdits else {
            return
        }
        isWaitingToQuit = false
        replyToQuitting(core.snapshot.editing == nil)
    }

    /// Clears any copied secret still on the clipboard before the app terminates.
    func applicationWillTerminate(_ notification: Notification) {
        clipboard?.takeSecretOff()
    }

    /// Keeps the app running after the last window closes so the background agent stays available.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows: Bool) -> Bool {
        if !hasVisibleWindows {
            showMainWindow(nil)
        }
        return true
    }

    func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool {
        true
    }

    // MARK: Commands

    @objc func checkForUpdates(_ sender: Any?) {
        #if NW_UPDATES
            updates?.checkNow()
        #endif
    }

    @objc func showMainWindow(_ sender: Any?) {
        show(mainWindow)
    }

    @objc func showSettings(_ sender: Any?) {
        guard let core, let clipboard, core.snapshot.can.contains(.changeSettings) else {
            return
        }
        let settings =
            settingsWindow
            ?? SettingsWindowController(
                core: core, deviceUnlocker: deviceUnlocker, clipboard: clipboard,
                loginItem: loginItem, autoFill: autoFill, typing: typingSystem,
                typingListens: { [weak self] in self?.typing?.listens })
        settingsWindow = settings
        show(settings)
    }

    @objc func showGenerator(_ sender: Any?) {
        guard let core, let clipboard else { return }
        let generator = generatorWindow ?? GeneratorWindowController(core: core, clipboard: clipboard)
        generatorWindow = generator
        show(generator)
    }

    @objc func syncVault(_ sender: Any?) {
        core?.sync()
    }

    @objc func lockVault(_ sender: Any?) {
        core?.lock()
    }

    /// Triggers log-out confirmation in the main window.
    @objc func logOut(_ sender: Any?) {
        guard let core else { return }
        showMainWindow(nil)
        core.logOut()
    }

    @objc func findInVault(_ sender: Any?) {
        mainWindow?.showWindow(nil)
        mainWindow?.focusSearch()
    }

    /// Scopes shown in the View menu with Cmd+1..9 shortcuts. Each menu item's `tag` indexes
    /// into this array.
    static let menuScopes: [Scope] =
        [.all, .favorites] + ItemKind.creatable.map(Scope.kind) + [.sends, .trash]

    @objc func showScope(_ sender: NSMenuItem) {
        guard Self.menuScopes.indices.contains(sender.tag) else { return }
        mainWindow?.showWindow(nil)
        core?.setScope(Self.menuScopes[sender.tag])
    }

    @objc func toggleSidebar(_ sender: Any?) {
        mainWindow?.root.vault?.toggleSidebar(sender)
    }

    private func newItem(_ kind: ItemKind) {
        mainWindow?.showWindow(nil)
        core?.newItem(kind)
    }

    @objc func newLogin(_ sender: Any?) {
        newItem(.login)
    }

    @objc func newCard(_ sender: Any?) {
        newItem(.card)
    }

    @objc func newIdentity(_ sender: Any?) {
        newItem(.identity)
    }

    @objc func newSecureNote(_ sender: Any?) {
        newItem(.secureNote)
    }

    @objc func newSSHKey(_ sender: Any?) {
        newItem(.sshKey)
    }

    /// Returns the selector that creates a new item of the given kind.
    static func newItemAction(for kind: ItemKind) -> Selector? {
        switch kind {
        case .login: #selector(newLogin(_:))
        case .card: #selector(newCard(_:))
        case .identity: #selector(newIdentity(_:))
        case .secureNote: #selector(newSecureNote(_:))
        case .sshKey: #selector(newSSHKey(_:))
        case .textSend: #selector(newTextSend(_:))
        case .fileSend: #selector(newFileSend(_:))
        case .other, .otherSend: nil
        }
    }

    @objc func newTextSend(_ sender: Any?) {
        mainWindow?.showWindow(nil)
        core?.newSend(.textSend)
    }

    @objc func newFileSend(_ sender: Any?) {
        mainWindow?.showWindow(nil)
        core?.newSend(.fileSend)
    }

    @objc func copySendLink(_ sender: Any?) {
        mainWindow?.root.vault?.detail.copyLink()
    }

    @objc func removeSendPassword(_ sender: Any?) {
        core?.removeSendPassword()
    }

    @objc func newFolder(_ sender: Any?) {
        mainWindow?.showWindow(nil)
        mainWindow?.root.vault?.sidebar.askForNewFolder()
    }

    /// Name of the currently selected folder, if the active scope is a folder.
    private var shownFolder: String? {
        if case .folder(let name) = core?.snapshot.scope { name } else { nil }
    }

    @objc func renameFolder(_ sender: Any?) {
        if let shownFolder {
            mainWindow?.root.vault?.sidebar.askToRename(folder: shownFolder)
        }
    }

    @objc func deleteFolder(_ sender: Any?) {
        if let shownFolder {
            mainWindow?.root.vault?.sidebar.askToDelete(folder: shownFolder)
        }
    }

    @objc func editItem(_ sender: Any?) {
        // Route through the detail view controller so master password reprompt runs if needed.
        mainWindow?.root.vault?.detail.edit()
    }

    @objc func saveItem(_ sender: Any?) {
        core?.save()
    }

    @objc func toggleFavorite(_ sender: Any?) {
        mainWindow?.root.vault?.detail.toggleFavorite()
    }

    @objc func attachFile(_ sender: Any?) {
        mainWindow?.root.vault?.detail.attachFile()
    }

    @objc func moveToTrash(_ sender: Any?) {
        mainWindow?.root.vault?.detail.moveToTrash()
    }

    @objc func restoreItem(_ sender: Any?) {
        core?.restoreSelected()
    }

    @objc func deleteItem(_ sender: Any?) {
        mainWindow?.root.vault?.detail.askToDelete()
    }

    @objc func copyUsername(_ sender: Any?) {
        mainWindow?.root.vault?.detail.copyField(for: .copyUsername)
    }

    @objc func copyPassword(_ sender: Any?) {
        mainWindow?.root.vault?.detail.copyField(for: .copyPassword)
    }

    @objc func copyVerificationCode(_ sender: Any?) {
        mainWindow?.root.vault?.detail.copyField(for: .copyCode)
    }

    @objc func typeIntoAnotherApp(_ sender: Any?) {
        mainWindow?.root.vault?.detail.typeIntoAnotherApp()
    }

    /// Maps each delegate action selector to the core `Command` that governs its enabled state.
    static let commands: [Selector: Command] = [
        #selector(syncVault(_:)): .sync,
        #selector(lockVault(_:)): .lock,
        #selector(logOut(_:)): .logOut,
        #selector(findInVault(_:)): .find,
        // Sidebar toggling is available whenever the unlocked vault view is active.
        #selector(toggleSidebar(_:)): .find,
        #selector(showScope(_:)): .choosePlace,
        #selector(newLogin(_:)): .newItem,
        #selector(newCard(_:)): .newItem,
        #selector(newIdentity(_:)): .newItem,
        #selector(newSecureNote(_:)): .newItem,
        #selector(newSSHKey(_:)): .newItem,
        #selector(newFolder(_:)): .newFolder,
        #selector(newTextSend(_:)): .newSend,
        #selector(newFileSend(_:)): .newSend,
        #selector(renameFolder(_:)): .renameFolder,
        #selector(deleteFolder(_:)): .deleteFolder,
        #selector(editItem(_:)): .edit,
        #selector(saveItem(_:)): .save,
        #selector(toggleFavorite(_:)): .toggleFavorite,
        #selector(attachFile(_:)): .attachFile,
        #selector(moveToTrash(_:)): .moveToTrash,
        #selector(restoreItem(_:)): .restore,
        #selector(deleteItem(_:)): .delete,
        #selector(copySendLink(_:)): .copySendLink,
        #selector(removeSendPassword(_:)): .removeSendPassword,
        #selector(copyUsername(_:)): .copyUsername,
        #selector(copyPassword(_:)): .copyPassword,
        #selector(copyVerificationCode(_:)): .copyCode,
        #selector(typeIntoAnotherApp(_:)): .typeIntoApp,
        // Settings can only be opened while the vault is unlocked.
        #selector(showSettings(_:)): .changeSettings,
    ]

    /// Validates menu items and toolbar buttons against the core's enabled command set.
    func validateUserInterfaceItem(_ item: any NSValidatedUserInterfaceItem) -> Bool {
        guard let core else { return false }
        let snapshot = core.snapshot
        let menuItem = item as? NSMenuItem
        // Update dynamic menu item states and titles.
        switch item.action {
        case #selector(checkForUpdates(_:)):
            #if NW_UPDATES
                return updates?.canCheck ?? false
            #else
                return false
            #endif
        case #selector(showScope(_:)):
            if let menuItem, Self.menuScopes.indices.contains(menuItem.tag) {
                let isShown =
                    snapshot.screen == .unlocked && Self.menuScopes[menuItem.tag] == snapshot.scope
                menuItem.state = isShown ? .on : .off
            }
        case #selector(toggleFavorite(_:)):
            menuItem?.title =
                snapshot.detail?.isFavorite == true
                ? String(localized: "Remove from Favorites") : String(localized: "Add to Favorites")
        default:
            break
        }
        guard let action = item.action, let command = Self.commands[action] else { return true }
        if command == .moveToTrash {
            // Cmd+Delete also deletes text to the beginning of the line while editing text,
            // so disable Move to Trash when a text field or text view has focus.
            let isTyping = mainWindow?.window?.firstResponder is NSText
            return snapshot.can.contains(.moveToTrash) && !isTyping
        }
        return snapshot.can.contains(command)
    }
}
