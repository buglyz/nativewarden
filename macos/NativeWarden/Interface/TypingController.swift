import AppKit

/// Coordinates auto-type requests, floating verification code panels, and browser
/// save-login prompts.
///
/// This controller handles the macOS mechanisms: listening for global shortcuts, inspecting
/// the frontmost window, displaying floating panels, and synthesizing keystrokes. Policy and
/// state transitions live in the core.
///
/// Auto-type stage handling:
/// - `.target`: a login chosen in the main window waits for the app to type it into. Brings back
///   the app that was in front before NativeWarden (or waits for the next one the person goes
///   to) and reports it to the core.
/// - `.unlock`: brings the main window forward at the lock screen with a context banner.
/// - `.choose` / `.password` / `.unreachable`: presents `TypingChooserController` with focus.
/// - `.fields`: brings the target app back to the front and floats `TypingPanelController`
///   above it, registering per-field global shortcuts while the panel is visible.
///
/// Also presents `CodePanelController` (after AutoFill or browser fill when no TOTP field
/// existed) and `SavePanelController` (when the browser extension detects a submitted login).
@MainActor
final class TypingController {
    private let core: Core
    private let system: any TypingSystem
    /// App clipboard manager used when copying verification codes (marks as concealed and clears).
    private let clipboard: Clipboard
    /// Brings the main window to the front (for unlocking or editing a saved login).
    private let showLockScreen: () -> Void

    /// Modal chooser window and non-activating field panel for auto-type.
    let chooser = TypingChooserController()
    let panel = TypingPanelController()
    /// Floating panel showing a login's TOTP verification code.
    let codePanel = CodePanelController()
    /// Floating panel offering to save or update a login typed in a browser.
    let savePanel = SavePanelController()
    /// Returns the current mouse pointer location for fallback panel placement. Overridden in tests.
    var pointer: () -> CGPoint? = { NSEvent.mouseLocation }

    /// Activates NativeWarden and displays a focus-taking panel centered on screen. Overridden in tests.
    var present: (NSWindow) -> Void = { window in
        NSApp.activate(ignoringOtherApps: true)
        window.center()
        window.makeKeyAndOrderFront(nil)
    }
    /// Shows a floating panel above other apps without activating NativeWarden. Overridden in tests.
    var float: (NSWindow) -> Void = { window in
        window.orderFrontRegardless()
    }

    /// Active auto-type request ID and the target app that was frontmost when triggered.
    private(set) var target: (request: UInt64, front: TypingFront)?
    /// Request waiting at `.target` for the app to type into, once NativeWarden stepped aside.
    private var aimedAt: UInt64?
    /// The app most recently in front other than NativeWarden, which a login chosen in the main
    /// window is typed into.
    private var lastOther: pid_t?
    /// Request IDs for which the lock screen was already shown or the target app was reactivated.
    private var shownLockFor: UInt64?
    private var gaveBackFor: UInt64?
    /// Last applied settings revision and shortcut so we only re-register when the shortcut changes.
    private var appliedSettings: UInt64?
    private var listenedFor: TypingShortcut??
    /// Whether macOS accepted the global shortcut registration, or `nil` if auto-type is disabled.
    private(set) var listens: Bool?
    /// Per-field global shortcuts currently registered while the auto-type panel is visible.
    private var fieldShortcuts: [Int: TypingShortcut]?
    private var fieldsGiven: Set<Int> = []
    /// Copy/Type global shortcuts currently registered while the verification code panel is visible.
    private var codeShortcuts: [OfferedCode.Use: TypingShortcut]?
    private var codeGiven: Set<OfferedCode.Use> = []
    private static let codeUses: [OfferedCode.Use] = [.type, .copy]

    init(
        core: Core, system: any TypingSystem, clipboard: Clipboard,
        showLockScreen: @escaping () -> Void
    ) {
        self.core = core
        self.system = system
        self.clipboard = clipboard
        self.showLockScreen = showLockScreen
        if isHostingTests {
            present = { _ in }
            float = { _ in }
        }
        chooser.onSearch = { [weak core] in core?.typingSearch($0) }
        chooser.onChoose = { [weak core] in core?.typingChoose(itemID: $0, remember: $1) }
        chooser.onPassword = { [weak core] in core?.typingPassword($0) }
        chooser.onCancel = { [weak core] in core?.typingCancel() }
        chooser.onOpenSettings = { [weak system] in system?.showTrustSettings() }
        panel.onType = { [weak self] in self?.type(field: $0) }
        panel.onClose = { [weak core] in core?.typingCancel() }
        codePanel.code = { [weak core] in core?.offeredCode(offer: $0) }
        codePanel.onType = { [weak self] in self?.useCode(.type) }
        codePanel.onCopy = { [weak self] in self?.useCode(.copy) }
        codePanel.onClose = { [weak core] in core?.dismissCode() }
        savePanel.onSave = { [weak core] password in
            guard let core, let offer = core.snapshot.save?.offer else { return }
            core.saveTyped(offer: offer, password: password)
        }
        savePanel.onAttend = { [weak core] in
            guard let core, let offer = core.snapshot.save?.offer else { return }
            core.attendSave(offer: offer)
        }
        // Open the draft in the main window's editor and bring the window forward.
        savePanel.onEdit = { [weak self] in
            guard let self, let offer = self.core.snapshot.save?.offer else { return }
            if self.core.editTyped(offer: offer) {
                self.showLockScreen()
            }
        }
        savePanel.onNever = { [weak core] in
            guard let core, let offer = core.snapshot.save?.offer else { return }
            core.neverSaveTyped(offer: offer)
        }
        savePanel.onClose = { [weak core] in core?.dismissSave() }
        system.changed = { [weak self] in self?.appsChanged() }
        system.keyboardChanged = { [weak self] in self?.keyboardChanged() }
        core.follow(self) { $0.update() }
        update()
    }

    /// Registers or unregisters the global auto-type shortcut according to current settings.
    func listen() {
        let wanted = core.usesTypingShortcut ? core.typingShortcut : nil
        listenedFor = .some(wanted)
        let isListening = system.listen(for: wanted) { [weak self] in
            self?.shortcutPressed()
        }
        listens = wanted == nil ? nil : isListening
    }

    /// Handles the global auto-type shortcut by querying the frontmost app and notifying the core.
    func shortcutPressed() {
        guard let front = system.front() else { return }
        // Pass Accessibility trust status so the core can route to `.unreachable` if needed.
        let request = core.typeInto(
            title: front.title, program: front.program, reachable: system.isTrusted)
        guard request != 0 else {
            // Either auto-type is unavailable or pressing the shortcut again dismissed the panel.
            update()
            return
        }
        target = (request, front)
        shownLockFor = nil
        gaveBackFor = nil
        update()
    }

    private func update() {
        let snapshot = core.snapshot
        if appliedSettings != snapshot.settingsRevision {
            appliedSettings = snapshot.settingsRevision
            // Re-register only if the auto-type toggle or shortcut actually changed.
            let wanted = core.usesTypingShortcut ? core.typingShortcut : nil
            if listenedFor != .some(wanted) {
                listen()
            }
        }
        // Release code-panel shortcuts before updating typing-panel shortcuts since they share
        // one system registration slot.
        if snapshot.code == nil {
            hideCodePanel()
        }
        updateTyping(snapshot)
        if let offered = snapshot.code {
            showCode(offered)
        }
        // Show or hide the browser save-login panel, avoiding overlap with the code panel.
        if let offered = snapshot.save {
            let wasShown = savePanel.isShown
            savePanel.show(
                offered,
                beside: CodePanelController.clear(
                    of: codePanel.isShown ? codePanel.window.frame : nil, beside: offered.near,
                    main: NSScreen.screens.first?.frame),
                near: pointer())
            if !wasShown {
                float(savePanel.window)
            }
        } else {
            savePanel.hide()
        }
    }

    private func updateTyping(_ snapshot: Snapshot) {
        if let typing = snapshot.typing, typing.stage == .target {
            chooser.hide()
            hidePanel()
            if aimedAt != typing.request {
                aimedAt = typing.request
                target = nil
                // Go back to the app the person came from; without one, the next app they go to
                // is typed into. `appsChanged` reports it once it is in front.
                if let lastOther, system.isRunning(lastOther) {
                    system.bringForward(lastOther)
                }
            }
            return
        }
        // Ignore stale or unrelated typing requests.
        guard let target, let typing = snapshot.typing, typing.request == target.request else {
            // If the chooser was dismissed without proceeding to `.fields` while NativeWarden
            // is still active, return focus to the target app.
            if chooser.isShown, let target, system.front() == nil,
                system.isRunning(target.front.app)
            {
                system.bringForward(target.front.app)
            }
            chooser.hide()
            hidePanel()
            return
        }
        switch typing.stage {
        case .target:
            // Handled above.
            break
        case .unlock:
            chooser.hide()
            hidePanel()
            if shownLockFor != typing.request {
                shownLockFor = typing.request
                showLockScreen()
            }
        case .choose, .password, .unreachable:
            hidePanel()
            let wasShown = chooser.isShown
            chooser.show(typing, isChecking: snapshot.activity == .verifying)
            if !wasShown {
                present(chooser.window)
            }
        case .fields:
            chooser.hide()
            let wasShown = panel.isShown
            panel.show(
                typing, app: target.front.name, canType: system.isInFront(target.front.app),
                shortcuts: listenForFields(of: typing), beside: target.front.windowFrame)
            if !wasShown {
                float(panel.window)
            }
            // Restore focus to the target app after unlocking or picking a login so the user
            // can immediately type into it.
            if gaveBackFor != typing.request {
                gaveBackFor = typing.request
                if !system.isInFront(target.front.app) {
                    system.bringForward(target.front.app)
                }
            }
        }
    }

    /// Updates panel states when another app activates or quits; cancels auto-type if the
    /// target application terminates.
    private func appsChanged() {
        // Only the app is kept; its window is read only for a login waiting for one.
        if let app = system.frontApp() {
            lastOther = app
            if aimedAt != nil, let front = system.front() {
                aim(at: front)
            }
        }
        if codePanel.isShown {
            codePanel.setCanType(system.front() != nil)
        }
        guard let target, core.snapshot.typing?.request == target.request else { return }
        if !system.isRunning(target.front.app) {
            core.typingCancel()
        } else {
            panel.setCanType(system.isInFront(target.front.app))
        }
    }

    /// Reports `front` as the app to type into if a login chosen in the main window waits for one.
    private func aim(at front: TypingFront) {
        guard let request = aimedAt, let typing = core.snapshot.typing,
            typing.request == request, typing.stage == .target
        else { return }
        aimedAt = nil
        target = (request, front)
        shownLockFor = nil
        gaveBackFor = nil
        // Pass Accessibility trust status so the core can route to `.unreachable` if needed.
        core.typingTarget(
            request: request, title: front.title, program: front.program,
            reachable: system.isTrusted)
        update()
    }

    /// Hides the auto-type panel and unregisters its per-field global shortcuts.
    private func hidePanel() {
        panel.hide()
        guard fieldShortcuts != nil else { return }
        fieldShortcuts = nil
        fieldsGiven = []
        _ = system.listen(forFields: [:]) { _ in }
    }

    /// Registers global shortcuts for each field in the active auto-type panel and returns
    /// those that macOS successfully granted.
    private func listenForFields(of typing: Typing) -> [Int: TypingShortcut] {
        var wanted: [Int: TypingShortcut] = [:]
        for field in typing.fields.indices {
            wanted[field] = core.typingFieldShortcut(field)
        }
        if fieldShortcuts != wanted {
            fieldShortcuts = wanted
            fieldsGiven = system.listen(forFields: wanted) { [weak self] in
                self?.type(field: $0)
            }
        }
        return wanted.filter { fieldsGiven.contains($0.key) }
    }

    /// Re-registers active global shortcuts when the user changes keyboard input sources so
    /// physical key codes match the new layout.
    private func keyboardChanged() {
        listen()
        if let fieldShortcuts {
            fieldsGiven = system.listen(forFields: fieldShortcuts) { [weak self] in
                self?.type(field: $0)
            }
        } else if let codeShortcuts {
            listenForCode(codeShortcuts)
        }
        update()
    }

    // MARK: Verification Code Panel

    /// Displays the floating verification code panel and registers its Copy/Type shortcuts.
    private func showCode(_ offered: OfferedCode) {
        let wasShown = codePanel.isShown
        // Place beside the browser's reported form fields, falling back to the Accessibility
        // focused element frame (for system AutoFill) or the pointer, while clearing the save panel.
        let places = codePanel.places(offered.offer)
        codePanel.show(
            offered, shortcuts: listenForCode(of: offered), canType: system.front() != nil,
            beside: places
                ? CodePanelController.clear(
                    of: savePanel.isShown ? savePanel.window.frame : nil,
                    beside: offered.near ?? system.focusedFrame(),
                    main: NSScreen.screens.first?.frame) : nil,
            near: places ? pointer() : nil)
        if !wasShown {
            float(codePanel.window)
        }
    }

    /// Hides the verification code panel and unregisters its global shortcuts.
    private func hideCodePanel() {
        codePanel.hide()
        guard codeShortcuts != nil else { return }
        codeShortcuts = nil
        codeGiven = []
        _ = system.listen(forFields: [:]) { _ in }
    }

    /// Registers global shortcuts for Copy/Type actions on the verification code panel and
    /// returns those that macOS granted.
    private func listenForCode(of offered: OfferedCode) -> [OfferedCode.Use: TypingShortcut] {
        var wanted: [OfferedCode.Use: TypingShortcut] = [:]
        for use in Self.codeUses where use == .copy || offered.types {
            wanted[use] = core.codeShortcut(use)
        }
        if codeShortcuts != wanted {
            codeShortcuts = wanted
            listenForCode(wanted)
        }
        return wanted.filter { codeGiven.contains($0.key) }
    }

    private func listenForCode(_ wanted: [OfferedCode.Use: TypingShortcut]) {
        var byPlace: [Int: TypingShortcut] = [:]
        for (place, use) in Self.codeUses.enumerated() {
            byPlace[place] = wanted[use]
        }
        let given = system.listen(forFields: byPlace) { [weak self] place in
            guard Self.codeUses.indices.contains(place) else { return }
            self?.useCode(Self.codeUses[place])
        }
        codeGiven = Set(given.compactMap { Self.codeUses.indices.contains($0) ? Self.codeUses[$0] : nil })
    }

    /// Copies or auto-types the offered verification code, fetching it from the core only at
    /// the moment it is used.
    private func useCode(_ use: OfferedCode.Use) {
        guard let offered = core.snapshot.code, codePanel.isShown else { return }
        let offer = offered.offer
        switch use {
        case .copy:
            if let code = core.takeCodeToCopy(offer: offer) {
                clipboard.copy(code, isSecret: true)
            }
        case .type:
            guard offered.types else { return }
            // Open Accessibility settings if permission has not been granted yet.
            guard system.isTrusted else { return system.showTrustSettings() }
            // Only type into another app, never into NativeWarden itself.
            guard system.front() != nil else { return codePanel.setCanType(false) }
            // Wait until modifier keys from the shortcut are released before fetching and
            // typing the code, so modifiers don't turn keystrokes into app commands.
            system.whenModifiersAreUp { [weak self] areUp in
                guard areUp, let self, self.system.front() != nil,
                    self.core.snapshot.code?.offer == offer,
                    var text = self.core.takeCodeToType(offer: offer)
                else { return }
                self.system.type(text)
                // Zero the temporary UTF-16 buffer immediately after typing.
                for index in text.indices {
                    text[index] = 0
                }
            }
        }
    }

    /// Waits for modifier keys to be released, then fetches and types the requested field into
    /// the target application.
    private func type(field: Int) {
        guard let target, canType(into: target) else { return }
        let request = target.request
        system.whenModifiersAreUp { [weak self] areUp in
            guard areUp else { return }
            self?.typeNow(request: request, field: field)
        }
    }

    /// Returns `true` if the auto-type request is ready and its target app is currently frontmost.
    private func canType(into target: (request: UInt64, front: TypingFront)) -> Bool {
        guard let typing = core.snapshot.typing, typing.request == target.request,
            typing.stage == .fields
        else { return false }
        guard system.isInFront(target.front.app) else {
            panel.setCanType(false)
            return false
        }
        return true
    }

    /// Re-verifies target focus after modifiers are released, fetches the field value from the
    /// core, types it, and zeros the temporary buffer.
    private func typeNow(request: UInt64, field: Int) {
        guard let target, target.request == request, canType(into: target),
            var text = core.takeTyping(request: request, field: field)
        else { return }
        system.type(text)
        // Zero the temporary UTF-16 buffer immediately after typing.
        for index in text.indices {
            text[index] = 0
        }
    }
}

// MARK: - Labels

extension Typing.Field {
    /// Display title for this field in the auto-type panel.
    var title: String {
        switch kind {
        case .username: String(localized: "Username")
        case .password: String(localized: "Password")
        case .code: String(localized: "Verification Code")
        case .custom: label
        }
    }
}

extension Typing {
    /// Banner shown on the lock screen while an auto-type request is waiting for unlock.
    var waitingNote: String {
        String(localized: "Unlock the vault to auto-type a login into “\(window)”.")
    }
}
