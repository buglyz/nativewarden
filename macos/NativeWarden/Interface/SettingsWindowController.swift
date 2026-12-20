import AppKit

/// The macOS Settings window.
///
/// The core defines the available settings, their current values, and valid options. This
/// window binds native AppKit controls to those settings and forwards changes immediately.
///
/// Settings are grouped into toolbar panes following standard macOS conventions: General,
/// Security, AutoFill, Auto-Type, and SSH Agent. Detailed usage notes live behind each
/// pane's help button so the panes stay concise.
final class SettingsWindowController: NSWindowController, NSToolbarDelegate {
    /// A toolbar pane in the Settings window.
    enum Pane: String, CaseIterable {
        case general, security, autoFill, typing, ssh

        /// The panes shown, in order; a build without Auto-Type (see `NW_AUTOTYPE`) has no
        /// Auto-Type pane.
        static var allCases: [Pane] {
            #if NW_AUTOTYPE
                [.general, .security, .autoFill, .typing, .ssh]
            #else
                [.general, .security, .autoFill, .ssh]
            #endif
        }

        var label: String {
            switch self {
            case .general: String(localized: "General")
            case .security: String(localized: "Security")
            case .autoFill: String(localized: "AutoFill")
            case .typing: String(localized: "Auto-Type")
            case .ssh: String(localized: "SSH Agent")
            }
        }

        fileprivate var symbol: Symbol {
            switch self {
            case .general: .settings
            case .security: .lock
            case .autoFill: .autoFill
            case .typing: .typing
            case .ssh: .sshKeys
            }
        }

        fileprivate var identifier: NSToolbarItem.Identifier {
            NSToolbarItem.Identifier("settings.pane.\(rawValue)")
        }

        /// Detailed usage instructions shown in the pane's help popover, or `nil` if none.
        var help: String? {
            switch self {
            case .general, .security:
                nil
            case .autoFill:
                String(
                    localized:
                        """
                        Safari and native apps use macOS AutoFill to offer NativeWarden logins beneath password fields. Enable it \(AutoFillPlace.words()), and keep NativeWarden running while you use it.

                        Chrome, Edge, Firefox, and other Chromium-based browsers use the NativeWarden browser extension instead. When enabled here, browsers on this Mac are configured to connect to NativeWarden, and the extension receives matching logins for the current page while your vault is unlocked. If “Auto-fill single match immediately” is enabled, triggering the extension on a page with one match fills it right away; trigger it again to pick another login or search.

                        When the extension offers to save a typed login, choosing “Never for This Site” adds the site to the list here. Password updates for already-saved logins are still offered.
                        """)
            case .typing:
                String(
                    localized:
                        """
                        Press the shortcut in another app to open a floating panel listing the fields for the matching login. Place your cursor in each field and click Type, or press the shortcut with the row’s number. Press the shortcut again to dismiss the panel.

                        If no login matches the window, you can choose one and optionally remember it for that window. You can also match windows manually by adding a Website URL starting with apptitle:// followed by text from the window title or app name (for example, apptitle://Remote Desktop).

                        To allow NativeWarden to read window titles and type into other apps, enable it in System Settings under Privacy & Security > Accessibility.
                        """)
            case .ssh:
                String(
                    localized:
                        """
                        Your private keys stay inside the vault. ssh receives the list of public keys and requests a signature each time a key is used, subject to your confirmation setting. Add or remove keys as SSH Key items in NativeWarden rather than using ssh-add.

                        Point ssh to the agent socket using either option above: the shell command applies to programs launched from that shell, while the ~/.ssh/config snippet applies to ssh across all programs.
                        """)
            }
        }
    }

    private let core: Core
    private let deviceUnlocker: any DeviceUnlocker
    private let clipboard: Clipboard
    private let loginItem: any LoginItem
    private let autoFill: any AutoFillSystem
    private let typing: any TypingSystem
    /// Returns whether macOS registered the global auto-type shortcut, or `nil` if auto-type
    /// is disabled.
    private let typingListens: () -> Bool?
    private let typeBox = NSButton()
    private let shortcutBox = NSButton()
    private let shortcutField = ShortcutField()
    private let shortcutNote = NSTextField.paragraph()
    private let trustStatus = NSTextField(labelWithString: "")
    private let trustNote = NSTextField.paragraph()
    private let trustButton = NSButton()
    private let autoFillStatus = NSTextField(labelWithString: "")
    private let autoFillNote = NSTextField.paragraph()
    private let autoFillButton = NSButton()
    private let browserBox = NSButton()
    private let browserOnceBox = NSButton()
    // List of sites excluded from save-login prompts, with a fallback label when empty.
    private let neverSites = NSStackView()
    private let neverNone = NSTextField(labelWithString: "")
    private var shownNeverSites: [String]?
    private var popUps: [Setting: NSPopUpButton] = [:]
    private let iconsBox = NSButton()
    private let updatesBox = NSButton()
    private let statusBox = NSButton()
    private let awayBox = NSButton()
    private let loginBox = NSButton()
    private let loginNote = NSTextField.paragraph()
    private let sshBox = NSButton()
    private let sshAddress = NSTextField(labelWithString: "")
    /// Checkboxes and explanatory notes for each device unlock method (Touch ID, Apple Watch).
    private var proofBoxes: [DeviceProof: NSButton] = [:]
    private var proofNotes: [DeviceProof: NSTextField] = [:]
    /// Last core device-unlock state rendered in the UI.
    private var shownDevice: DeviceState?
    private let problemView = ProblemView(named: "settings.problem")
    private var shownRevision: UInt64?
    /// Last rendered enabled state for settings controls.
    private var shownCanChange: Bool?
    private var panes: [Pane: NSView] = [:]
    /// Currently visible settings pane.
    private(set) var pane = Pane.general

    init(
        core: Core, deviceUnlocker: any DeviceUnlocker, clipboard: Clipboard,
        loginItem: any LoginItem, autoFill: any AutoFillSystem, typing: any TypingSystem,
        typingListens: @escaping () -> Bool? = { nil }
    ) {
        self.core = core
        self.deviceUnlocker = deviceUnlocker
        self.clipboard = clipboard
        self.loginItem = loginItem
        self.autoFill = autoFill
        self.typing = typing
        self.typingListens = typingListens
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 496, height: 300),
            styleMask: [.titled, .closable], backing: .buffered, defer: false)
        window.title = String(localized: "Settings")
        window.isReleasedWhenClosed = false
        window.tabbingMode = .disallowed
        super.init(window: window)

        // Build pop-up menu rows for multi-option settings.
        var rows: [Setting: NSView] = [:]
        for setting in [
            Setting.lockTimeout, .clearClipboard, .syncInterval, .sshAgentAsk,
        ] {
            let popUp = NSPopUpButton()
            popUp.target = self
            popUp.action = #selector(valueChosen(_:))
            popUp.tag = Setting.allCases.firstIndex(of: setting) ?? 0
            popUp.setAccessibilityLabel(setting.label)
            popUp.named("settings.\(setting)")
            popUps[setting] = popUp
            let label = NSTextField(labelWithString: setting.label)
            rows[setting] = row([label, spacer(), popUp])
        }
        func section(_ title: String, _ card: NSView) -> NSView {
            let heading = NSTextField.heading(title)
            let group = NSStackView(views: [heading, card])
            group.orientation = .vertical
            group.alignment = .leading
            group.spacing = 6
            heading.translatesAutoresizingMaskIntoConstraints = false
            card.translatesAutoresizingMaskIntoConstraints = false
            heading.leadingAnchor.constraint(
                equalTo: group.leadingAnchor, constant: Metrics.rowInset
            ).isActive = true
            card.widthAnchor.constraint(equalTo: group.widthAnchor).isActive = true
            return group
        }
        func chosen(_ setting: Setting) -> NSView {
            Self.padded(rows[setting] ?? NSView())
        }
        func note(_ text: String) -> NSTextField {
            let note = NSTextField.paragraph(text)
            note.font = .systemFont(ofSize: 11.5)
            note.textColor = .secondaryLabelColor
            return note
        }
        func box(_ box: NSButton, for setting: Setting, action: Selector) {
            box.setButtonType(.switch)
            box.title = setting.label
            box.target = self
            box.action = action
            box.named("settings.\(setting)")
        }

        // MARK: General

        box(statusBox, for: .statusIcon, action: #selector(statusToggled))
        let statusNote = note(
            String(localized: "Keeps NativeWarden running in the background when its window is closed."))
        loginBox.setButtonType(.switch)
        loginBox.title = String(localized: "Open NativeWarden at login")
        loginBox.target = self
        loginBox.action = #selector(loginToggled)
        loginBox.named("settings.openAtLogin")
        loginNote.font = .systemFont(ofSize: 11)
        loginNote.textColor = .secondaryLabelColor
        loginNote.named("settings.openAtLogin.note")
        let presence = CardView(rows: [
            Self.padded(column([statusBox, statusNote], spacing: 6)),
            Self.padded(column([loginBox, loginNote], spacing: 6)),
        ])
        box(iconsBox, for: .websiteIcons, action: #selector(iconsToggled))
        let iconsNote = note(
            String(localized: "Sends the hostnames of your saved logins to your server to fetch website icons."))
        let vault = CardView(rows: [
            Self.padded(column([iconsBox, iconsNote], spacing: 6)),
            chosen(.syncInterval),
        ])
        #if NW_UPDATES
            box(updatesBox, for: .updateChecks, action: #selector(updatesToggled))
            let updatesNote = note(
                String(localized: "Asks GitHub once a day for a newer version. Nothing is downloaded until you choose to update."))
            let updates = CardView(rows: [Self.padded(column([updatesBox, updatesNote], spacing: 6))])
            panes[.general] = column(
                [
                    section(String(localized: "App"), presence),
                    section(String(localized: "Vault"), vault),
                    section(String(localized: "Updates"), updates),
                ], spacing: 16)
        #else
            panes[.general] = column(
                [
                    section(String(localized: "App"), presence),
                    section(String(localized: "Vault"), vault),
                ], spacing: 16)
        #endif

        // MARK: Security

        // Device unlock enrollment is stored per account in the core and backed by the Secure Enclave.
        var proofs: [NSView] = []
        for (index, proof) in DeviceProof.allCases.enumerated() {
            let box = NSButton()
            box.setButtonType(.switch)
            box.title = String(localized: "Unlock with \(proof.name)")
            box.target = self
            box.action = #selector(proofToggled(_:))
            box.tag = index
            box.named("settings.unlock.\(proof.rawValue)")
            let note = NSTextField.paragraph()
            note.font = .systemFont(ofSize: 11)
            note.textColor = .secondaryLabelColor
            note.named("settings.unlock.\(proof.rawValue).note")
            proofBoxes[proof] = box
            proofNotes[proof] = note
            proofs.append(Self.padded(column([box, note], spacing: 6)))
        }
        box(awayBox, for: .lockWhenAway, action: #selector(awayToggled))
        let locking = CardView(rows: [
            chosen(.lockTimeout), Self.padded(awayBox), chosen(.clearClipboard),
        ])
        panes[.security] = column(
            [
                section(String(localized: "Locking & Clipboard"), locking),
                section(String(localized: "Device Unlock"), CardView(rows: proofs)),
            ], spacing: 16)

        // MARK: AutoFill

        // System AutoFill is configured in System Settings; show its current status and a link there.
        autoFillStatus.textColor = .secondaryLabelColor
        autoFillStatus.named("settings.autoFill.status")
        autoFillNote.font = .systemFont(ofSize: 11)
        autoFillNote.textColor = .secondaryLabelColor
        autoFillNote.named("settings.autoFill.note")
        autoFillButton.bezelStyle = .rounded
        autoFillButton.controlSize = .small
        autoFillButton.target = self
        autoFillButton.action = #selector(autoFillClicked)
        autoFillButton.named("settings.autoFill.open")
        // Hide the button and note until the asynchronous system status query finishes.
        autoFillButton.isHidden = true
        autoFillNote.isHidden = true
        let autoFillLine = row([
            NSTextField(labelWithString: String(localized: "AutoFill in Safari and apps")),
            spacer(), autoFillStatus, autoFillButton,
        ])
        autoFillLine.alignment = .centerY
        // Browser extension integration for Chrome, Edge, Firefox, and other Chromium-based browsers.
        box(browserBox, for: .browser, action: #selector(browserToggled))
        let browserNote = note(
            String(localized: "For Chrome, Edge, Firefox, and Chromium-based browsers."))
        // Immediate single-match auto-fill only applies while the browser extension is enabled.
        box(browserOnceBox, for: .browserFillsAtOnce, action: #selector(browserOnceToggled))
        // Sites where the user clicked "Never for This Site" on a save-login prompt.
        let neverTitle = NSTextField(
            labelWithString: String(localized: "Never offer to save logins for"))
        neverSites.orientation = .vertical
        neverSites.alignment = .leading
        neverSites.spacing = 4
        neverSites.identifier = NSUserInterfaceItemIdentifier("settings.never.sites")
        neverNone.stringValue = String(localized: "No sites")
        neverNone.textColor = .secondaryLabelColor
        neverNone.named("settings.never.none")
        panes[.autoFill] = column(
            [
                section(
                    String(localized: "System AutoFill"),
                    CardView(rows: [Self.padded(column([autoFillLine, autoFillNote], spacing: 6))])),
                section(
                    String(localized: "Browser Extension"),
                    CardView(rows: [
                        Self.padded(column([browserBox, browserNote], spacing: 6)),
                        Self.padded(browserOnceBox),
                        Self.padded(column([neverTitle, neverSites, neverNone], spacing: 6)),
                    ])),
                helpButton(for: .autoFill),
            ], spacing: 16)

        // MARK: Auto-Type

        // Auto-type toggle and shortcut are stored in the core; Accessibility permission is
        // managed by macOS System Settings.
        box(typeBox, for: .autotype, action: #selector(typeToggled))
        let typeNote = note(
            String(
                localized:
                    "Select a login and choose Item > Type into Another App, or press the keyboard shortcut in the app to type into."
            ))
        typeNote.named("settings.autotype.note")
        box(shortcutBox, for: .autotypeByShortcut, action: #selector(shortcutToggled))
        shortcutField.controlSize = .small
        shortcutField.setAccessibilityLabel(String(localized: "Shortcut"))
        shortcutField.named("settings.autotype.shortcut")
        shortcutField.onRecorded = { [weak self] in self?.shortcutRecorded($0) }
        // Resolve pressed key codes using the active keyboard layout.
        shortcutField.keyboard = { [typing] in typing.keyboard }
        shortcutNote.font = .systemFont(ofSize: 11)
        shortcutNote.textColor = .secondaryLabelColor
        shortcutNote.named("settings.autotype.shortcut.note")
        let shortcutLine = row([shortcutBox, spacer(), shortcutField])
        shortcutLine.alignment = .centerY
        trustStatus.textColor = .secondaryLabelColor
        trustStatus.named("settings.autotype.trust.status")
        trustNote.font = .systemFont(ofSize: 11)
        trustNote.textColor = .secondaryLabelColor
        trustNote.named("settings.autotype.trust.note")
        trustButton.title = String(localized: "Open System Settings…")
        trustButton.bezelStyle = .rounded
        trustButton.controlSize = .small
        trustButton.target = self
        trustButton.action = #selector(trustClicked)
        trustButton.named("settings.autotype.trust.open")
        let trustLine = row([
            NSTextField(labelWithString: String(localized: "Accessibility")), spacer(),
            trustStatus, trustButton,
        ])
        trustLine.alignment = .centerY
        panes[.typing] = column(
            [
                CardView(rows: [
                    Self.padded(column([typeBox, typeNote], spacing: 6)),
                    Self.padded(column([shortcutLine, shortcutNote], spacing: 6)),
                    Self.padded(column([trustLine, trustNote], spacing: 6)),
                ]),
                helpButton(for: .typing),
            ], spacing: 14)

        // MARK: SSH Agent

        box(sshBox, for: .sshAgent, action: #selector(sshToggled))
        let sshSetup = note(String(localized: "Agent socket path:"))
        sshAddress.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        sshAddress.textColor = .secondaryLabelColor
        sshAddress.isSelectable = true
        sshAddress.lineBreakMode = .byTruncatingMiddle
        sshAddress.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        sshAddress.named("settings.ssh.address")
        let copyShell = NSButton(
            title: String(localized: "Copy Shell Command"), target: self,
            action: #selector(copySshShell))
        copyShell.controlSize = .small
        copyShell.toolTip = String(
            localized: "Copy an environment variable command so programs started from your shell use the agent")
        copyShell.named("settings.ssh.copyShell")
        let copyConfig = NSButton(
            title: String(localized: "Copy ~/.ssh/config Snippet"), target: self,
            action: #selector(copySshConfig))
        copyConfig.controlSize = .small
        copyConfig.toolTip = String(
            localized: "Copy IdentityAgent lines so ssh uses the agent for all hosts")
        copyConfig.named("settings.ssh.copyConfig")
        panes[.ssh] = column(
            [
                CardView(rows: [
                    Self.padded(sshBox),
                    chosen(.sshAgentAsk),
                    Self.padded(
                        column(
                            [sshSetup, sshAddress, row([copyShell, copyConfig, spacer()])],
                            spacing: 6)),
                ]),
                helpButton(for: .ssh),
            ], spacing: 14)

        // Stack all panes and hide inactive ones so the window resizes cleanly to the active pane.
        let form = column(Pane.allCases.compactMap { panes[$0] } + [problemView], spacing: 14)
        form.translatesAutoresizingMaskIntoConstraints = false
        for view in form.arrangedSubviews {
            view.widthAnchor.constraint(equalTo: form.widthAnchor).isActive = true
        }
        let content = NSView()
        content.addSubview(form)
        NSLayoutConstraint.activate([
            form.topAnchor.constraint(equalTo: content.topAnchor, constant: 20),
            form.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 22),
            form.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -22),
            form.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -18),
            content.widthAnchor.constraint(equalToConstant: 496),
        ])
        window.contentView = content

        let toolbar = NSToolbar(identifier: "SettingsToolbar")
        toolbar.delegate = self
        toolbar.displayMode = .iconAndLabel
        toolbar.allowsUserCustomization = false
        window.toolbar = toolbar
        window.toolbarStyle = .preference
        show(.general)
        window.center()

        core.follow(self) { $0.update() }
        NotificationCenter.default.addObserver(
            self, selector: #selector(windowBecameKey), name: NSWindow.didBecomeKeyNotification,
            object: window)
        update()
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This window controller is created programmatically.")
    }

    /// Wraps a control view with standard card-row padding.
    private static func padded(_ view: NSView) -> NSView {
        let holder = NSView.rowHolding(view, top: 11)
        return holder
    }

    // MARK: Help

    /// Builds the help button displayed at the bottom right of a pane.
    private func helpButton(for pane: Pane) -> NSView {
        let button = NSButton()
        button.bezelStyle = .helpButton
        button.title = ""
        button.target = self
        button.action = #selector(helpClicked(_:))
        button.tag = Pane.allCases.firstIndex(of: pane) ?? 0
        button.setAccessibilityLabel(String(localized: "Help for \(pane.label)"))
        button.named("settings.help.\(pane.rawValue)")
        return row([spacer(), button])
    }

    /// Currently displayed help popover, if any.
    private(set) var helpShown: NSPopover?

    @objc private func helpClicked(_ sender: NSButton) {
        helpShown?.close()
        guard Pane.allCases.indices.contains(sender.tag),
            let words = Pane.allCases[sender.tag].help
        else { return }
        let text = NSTextField.paragraph(words)
        text.named("settings.help.text")
        text.translatesAutoresizingMaskIntoConstraints = false
        let holder = NSView()
        holder.addSubview(text)
        NSLayoutConstraint.activate([
            text.topAnchor.constraint(equalTo: holder.topAnchor, constant: 14),
            text.leadingAnchor.constraint(equalTo: holder.leadingAnchor, constant: 16),
            text.trailingAnchor.constraint(equalTo: holder.trailingAnchor, constant: -16),
            text.bottomAnchor.constraint(equalTo: holder.bottomAnchor, constant: -14),
            holder.widthAnchor.constraint(equalToConstant: 360),
        ])
        let controller = NSViewController()
        controller.view = holder
        let popover = NSPopover()
        popover.behavior = .transient
        popover.contentViewController = controller
        helpShown = popover
        // Skip showing the popover when the window is off-screen (e.g. during unit tests).
        if sender.window?.isVisible == true {
            popover.show(relativeTo: sender.bounds, of: sender, preferredEdge: .minY)
        }
    }

    // MARK: Panes

    /// Switches to the given settings pane and resizes the window to fit its content.
    func show(_ pane: Pane) {
        if pane != self.pane {
            helpShown?.close()
            helpShown = nil
        }
        self.pane = pane
        for (other, view) in panes {
            view.isHidden = other != pane
        }
        window?.toolbar?.selectedItemIdentifier = pane.identifier
        window?.title = pane.label
        fit()
    }

    /// Resizes the window height to match the active pane's current content, keeping the top
    /// edge anchored in place. Called after pane switches and dynamic status updates.
    private func fit() {
        guard let window, let content = window.contentView else { return }
        content.layoutSubtreeIfNeeded()
        let size = content.fittingSize
        guard size != content.frame.size else { return }
        // Keep the top edge fixed while adjusting the bottom edge.
        let top = window.frame.maxY
        window.setContentSize(size)
        window.setFrameTopLeftPoint(NSPoint(x: window.frame.minX, y: top))
    }

    @objc private func paneChosen(_ sender: NSToolbarItem) {
        if let pane = Pane.allCases.first(where: { $0.identifier == sender.itemIdentifier }) {
            show(pane)
        }
    }

    func toolbarAllowedItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        Pane.allCases.map(\.identifier)
    }

    func toolbarDefaultItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        Pane.allCases.map(\.identifier)
    }

    func toolbarSelectableItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        Pane.allCases.map(\.identifier)
    }

    func toolbar(
        _ toolbar: NSToolbar, itemForItemIdentifier itemIdentifier: NSToolbarItem.Identifier,
        willBeInsertedIntoToolbar flag: Bool
    ) -> NSToolbarItem? {
        guard let pane = Pane.allCases.first(where: { $0.identifier == itemIdentifier }) else {
            return nil
        }
        let item = NSToolbarItem(itemIdentifier: itemIdentifier)
        item.label = pane.label
        item.image = pane.symbol.image(pane.label)
        item.target = self
        item.action = #selector(paneChosen(_:))
        return item
    }

    private func update() {
        let snapshot = core.snapshot
        // Display any error from saving a setting.
        problemView.show(shownRevision == nil ? nil : snapshot.problem)
        fit()
        if shownDevice != DeviceState(snapshot) {
            refreshDevice()
        }
        settleAwaited()
        // Settings can only be changed while the vault is unlocked; close the window if the
        // vault locks or logs out.
        let canChange = snapshot.can.contains(.changeSettings)
        guard shownRevision != snapshot.settingsRevision || shownCanChange != canChange else {
            return
        }
        if !canChange, shownCanChange != false {
            window?.close()
        }
        shownRevision = snapshot.settingsRevision
        shownCanChange = canChange
        for box in [iconsBox, updatesBox, statusBox, awayBox, sshBox, browserBox] {
            box.isEnabled = canChange
        }

        for (setting, popUp) in popUps {
            let (value, choices) = core.setting(setting)
            popUp.removeAllItems()
            for choice in choices {
                popUp.addItem(withTitle: setting.valueLabel(choice))
                popUp.lastItem?.representedObject = choice
            }
            popUp.selectItem(at: choices.firstIndex(of: value) ?? 0)
            popUp.isEnabled = canChange
        }
        iconsBox.state = core.setting(.websiteIcons).value != 0 ? .on : .off
        updatesBox.state = core.setting(.updateChecks).value != 0 ? .on : .off
        let answersBrowsers = core.setting(.browser).value != 0
        browserBox.state = answersBrowsers ? .on : .off
        browserOnceBox.state = core.setting(.browserFillsAtOnce).value != 0 ? .on : .off
        // Immediate auto-fill is only relevant while browser extension support is enabled.
        browserOnceBox.isEnabled = answersBrowsers && canChange
        showNeverSites(canChange: canChange)
        awayBox.state = core.setting(.lockWhenAway).value != 0 ? .on : .off
        let hasStatusIcon = core.setting(.statusIcon).value != 0
        statusBox.state = hasStatusIcon ? .on : .off
        refreshLoginItem()
        refreshAutoFill()
        refreshTyping()
        let isAgent = core.setting(.sshAgent).value != 0
        sshBox.state = isAgent ? .on : .off
        // Confirmation frequency is only relevant while the SSH agent is enabled.
        popUps[.sshAgentAsk]?.isEnabled = isAgent && canChange
        sshAddress.stringValue = core.sshSetup.address
    }

    @objc private func valueChosen(_ sender: NSPopUpButton) {
        guard Setting.allCases.indices.contains(sender.tag),
            let value = sender.selectedItem?.representedObject as? UInt64
        else { return }
        core.set(Setting.allCases[sender.tag], to: value)
    }

    // MARK: Device Unlock

    /// Snapshot of core state that affects the device unlock checkboxes. Hardware availability
    /// (such as Apple Watch proximity) is checked separately whenever the window becomes key.
    private struct DeviceState: Equatable {
        let isOpen: Bool
        let isSetUp: Bool

        init(_ snapshot: Snapshot) {
            isOpen = snapshot.screen == .unlocked
            isSetUp = snapshot.deviceUnlock
        }
    }

    /// Device unlock methods currently enrolled for the active account.
    private var enrolledProofs: Set<DeviceProof> {
        guard core.snapshot.deviceUnlock, let handle = core.deviceUnlockHandle else { return [] }
        return deviceUnlocker.proofs(for: handle)
    }

    @objc private func windowBecameKey() {
        refreshDevice()
        refreshLoginItem()
        refreshAutoFill()
        refreshTyping()
    }

    /// Updates the device unlock checkboxes and notes to reflect current enrollment and
    /// hardware availability.
    func refreshDevice() {
        let state = DeviceState(core.snapshot)
        shownDevice = state
        let enrolled = enrolledProofs
        for proof in DeviceProof.allCases {
            guard let box = proofBoxes[proof], let note = proofNotes[proof] else { continue }
            let isOn = enrolled.contains(proof)
            let unavailability = deviceUnlocker.unavailability(of: proof)
            box.state = isOn ? .on : .off
            if isOn {
                // Disabling an enrolled method also requires the vault to be unlocked.
                box.isEnabled = state.isOpen
            } else {
                box.isEnabled = state.isOpen && unavailability == nil
            }
            if let unavailability {
                note.stringValue = unavailability
            } else if state.isOpen {
                note.stringValue = proof.explanation
            } else {
                note.stringValue =
                    isOn
                    ? String(localized: "Unlock the vault to change this setting.")
                    : String(localized: "Unlock the vault to enable this.")
            }
        }
        fit()
    }

    /// Prompts for the master password before modifying device unlock enrollment.
    /// Overridden in tests.
    var askForPassword: (NSWindow, @escaping (String?) -> Void) -> Void = { window, answer in
        let alert = NSAlert.masterPasswordPromptForDeviceUnlock()
        alert.beginSheetModal(for: window) { response in
            let typed = (alert.accessoryView as? NSTextField)?.stringValue
            answer(response == .alertFirstButtonReturn ? typed : nil)
        }
    }

    /// Tracks an in-flight device unlock enrollment update so failures can be displayed
    /// beneath the clicked checkbox.
    private var awaited: (wanted: Set<DeviceProof>, clicked: DeviceProof)?

    @objc private func proofToggled(_ sender: NSButton) {
        guard DeviceProof.allCases.indices.contains(sender.tag) else { return }
        let proof = DeviceProof.allCases[sender.tag]
        let turningOn = sender.state == .on
        var wanted = enrolledProofs
        if turningOn {
            wanted.insert(proof)
        } else {
            wanted.remove(proof)
        }
        if wanted.isEmpty {
            core.disableDeviceUnlock()
            refreshDevice()
            return
        }
        // All enabled device unlock methods share one Secure Enclave key, so changing the set
        // creates a new key and requires master password verification. Revert the checkbox
        // until the change succeeds.
        refreshDevice()
        guard let window else { return }
        askForPassword(window) { [weak self] password in
            guard let self, let password else { return }
            self.change(to: wanted, clicked: proof, turningOn: turningOn, password: password)
        }
    }

    private func change(
        to wanted: Set<DeviceProof>, clicked proof: DeviceProof, turningOn: Bool, password: String
    ) {
        // Per-method error messages to display beneath the relevant checkboxes.
        var failures: [DeviceProof: String] = [:]
        do {
            var (secret, handle) = try deviceUnlocker.enroll(for: wanted)
            awaited = (wanted, proof)
            core.enableDeviceUnlock(secret: secret, handle: handle, password: password)
            secret.resetBytes(in: 0..<secret.count)
        } catch {
            var why = error.localizedDescription
            if case DeviceUnlockError.failed(let reason) = error {
                why = reason
            }
            if turningOn {
                failures[proof] = why
            } else {
                // Never leave an unchecked method active if re-enrolling the remaining methods
                // fails; disable device unlock completely and inform the user.
                core.disableDeviceUnlock()
                for other in wanted {
                    failures[other] = String(
                        localized:
                            "\(other.name) was also turned off because a new key could not be created: \(why)"
                    )
                }
            }
        }
        // Sync checkboxes with the actual state rather than the optimistic click.
        refreshDevice()
        for (proof, failure) in failures {
            proofNotes[proof]?.stringValue = failure
        }
        fit()
        settleAwaited()
    }

    /// Finalizes a pending device unlock change once the core finishes processing it.
    private func settleAwaited() {
        guard let awaited, core.snapshot.activity == .idle else { return }
        self.awaited = nil
        refreshDevice()
        if enrolledProofs != awaited.wanted {
            proofNotes[awaited.clicked]?.stringValue =
                core.snapshot.problem.map { $0.detail ?? $0.summary }
                ?? String(localized: "Could not update \(awaited.clicked.name).")
            fit()
        }
    }

    @objc private func iconsToggled() {
        core.set(.websiteIcons, to: iconsBox.state == .on ? 1 : 0)
    }

    @objc private func updatesToggled() {
        core.set(.updateChecks, to: updatesBox.state == .on ? 1 : 0)
    }

    @objc private func browserToggled() {
        core.set(.browser, to: browserBox.state == .on ? 1 : 0)
    }

    @objc private func browserOnceToggled() {
        core.set(.browserFillsAtOnce, to: browserOnceBox.state == .on ? 1 : 0)
    }

    /// Renders the list of sites excluded from save-login prompts, with a Remove button for each.
    private func showNeverSites(canChange: Bool) {
        let sites = core.neverSavedSites()
        for view in neverSites.arrangedSubviews {
            (view as? NSStackView)?.arrangedSubviews
                .compactMap { $0 as? NSButton }
                .forEach { $0.isEnabled = canChange }
        }
        guard sites != shownNeverSites else { return }
        let hadSome = shownNeverSites != nil
        shownNeverSites = sites
        for view in neverSites.arrangedSubviews {
            neverSites.removeArrangedSubview(view)
            view.removeFromSuperview()
        }
        for (index, site) in sites.enumerated() {
            let name = NSTextField(labelWithString: site)
            name.lineBreakMode = .byTruncatingMiddle
            name.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
            name.named("settings.never.site.\(index)")
            let remove = NSButton(
                title: String(localized: "Remove"), target: self,
                action: #selector(neverSiteRemoved(_:)))
            remove.bezelStyle = .rounded
            remove.controlSize = .small
            remove.tag = index
            remove.isEnabled = canChange
            remove.setAccessibilityLabel(String(localized: "Remove \(site)"))
            remove.named("settings.never.remove.\(index)")
            let line = row([name, spacer(), remove])
            line.alignment = .centerY
            neverSites.addArrangedSubview(line)
            line.widthAnchor.constraint(equalTo: neverSites.widthAnchor).isActive = true
        }
        neverSites.isHidden = sites.isEmpty
        neverNone.isHidden = !sites.isEmpty
        if hadSome {
            fit()
        }
    }

    @objc private func neverSiteRemoved(_ sender: NSButton) {
        guard let sites = shownNeverSites, sites.indices.contains(sender.tag) else { return }
        core.allowSaving(site: sites[sender.tag])
    }

    @objc private func statusToggled() {
        core.set(.statusIcon, to: statusBox.state == .on ? 1 : 0)
    }

    @objc private func awayToggled() {
        core.set(.lockWhenAway, to: awayBox.state == .on ? 1 : 0)
    }

    // MARK: Open at Login

    /// Refreshes the "Open NativeWarden at login" state from macOS Service Management.
    func refreshLoginItem() {
        let unavailability = loginItem.unavailability
        loginBox.state = loginItem.isEnabled ? .on : .off
        // Require an unlocked vault before changing login-item registration.
        loginBox.isEnabled = unavailability == nil && core.snapshot.can.contains(.changeSettings)
        let quiet =
            core.startsQuietly(byTheUser: false)
            ? String(localized: "Starts quietly in the menu bar without opening a window.") : ""
        loginNote.stringValue = unavailability ?? loginItem.note ?? quiet
        loginNote.isHidden = loginNote.stringValue.isEmpty
        fit()
    }

    /// Refreshes macOS AutoFill status from the system credential store.
    func refreshAutoFill() {
        guard autoFill.isAvailable else {
            autoFillStatus.stringValue = String(localized: "Not Available")
            autoFillNote.stringValue = String(
                localized:
                    "This build of NativeWarden does not include AutoFill, which requires a signed app."
            )
            autoFillNote.isHidden = false
            autoFillButton.isHidden = true
            fit()
            return
        }
        if autoFill.isListening == false {
            autoFillStatus.stringValue = String(localized: "Not Working")
            autoFillNote.stringValue = String(
                localized:
                    "NativeWarden could not start listening for its AutoFill extension. Quit and reopen NativeWarden to try again."
            )
            autoFillNote.isHidden = false
            autoFillButton.isHidden = true
            fit()
            return
        }
        Task { [autoFill] in
            let isOn = await autoFill.isEnabled()
            autoFillStatus.stringValue = isOn ? String(localized: "On") : String(localized: "Off")
            autoFillNote.stringValue =
                isOn
                ? String(localized: "Logins are offered while NativeWarden is running.")
                : String(localized: "Turn on NativeWarden \(AutoFillPlace.words()).")
            autoFillNote.isHidden = false
            autoFillButton.title =
                isOn ? String(localized: "AutoFill Settings…") : String(localized: "Turn On…")
            autoFillButton.isHidden = !autoFill.canShowSettings
            fit()
        }
    }

    @objc private func autoFillClicked() {
        autoFill.showSettings()
    }

    // MARK: Auto-Type

    /// Refreshes the Auto-Type controls, hotkey registration status, and Accessibility permission.
    func refreshTyping() {
        let canChange = core.snapshot.can.contains(.changeSettings)
        let isOn = core.setting(.autotype).value != 0
        typeBox.state = isOn ? .on : .off
        typeBox.isEnabled = canChange
        let usesShortcut = core.usesTypingShortcut
        shortcutBox.state = core.setting(.autotypeByShortcut).value != 0 ? .on : .off
        // The shortcut is turned on or off only while Auto-Type is on, and changed only while it
        // is in use.
        shortcutBox.isEnabled = canChange && isOn
        shortcutField.shortcut = core.typingShortcut
        shortcutField.isEnabled = canChange && usesShortcut
        // Warn if another app already holds this global hotkey.
        let isRefused = usesShortcut && typingListens() == false
        shortcutNote.stringValue =
            isRefused
            ? String(
                localized:
                    "macOS could not register this shortcut. Another app may already be using it—try choosing a different one."
            ) : ""
        shortcutNote.isHidden = !isRefused
        let isTrusted = typing.isTrusted
        trustStatus.stringValue =
            isTrusted ? String(localized: "Allowed") : String(localized: "Not Allowed")
        trustNote.stringValue =
            isTrusted
            ? ""
            : String(
                localized:
                    "Allow NativeWarden in System Settings under Privacy & Security > Accessibility.")
        trustNote.isHidden = isTrusted
        trustButton.isHidden = isTrusted
        fit()
    }

    @objc private func typeToggled() {
        let turnsOn = typeBox.state == .on
        core.set(.autotype, to: turnsOn ? 1 : 0)
        // Prompt for macOS Accessibility permission the first time auto-type is enabled.
        if turnsOn, core.setting(.autotype).value != 0, !typing.isTrusted {
            typing.askToBeTrusted()
        }
        refreshTyping()
    }

    @objc private func shortcutToggled() {
        core.set(.autotypeByShortcut, to: shortcutBox.state == .on ? 1 : 0)
        refreshTyping()
    }

    /// Saves a newly recorded auto-type shortcut to the core. Invalid combinations are rejected
    /// by the core and shown in `problemView`.
    private func shortcutRecorded(_ shortcut: TypingShortcut) {
        core.setTypingShortcut(shortcut)
        refreshTyping()
    }

    @objc private func trustClicked() {
        typing.showTrustSettings()
    }

    @objc private func loginToggled() {
        guard core.snapshot.can.contains(.changeSettings) else {
            refreshLoginItem()
            return
        }
        var failure: String?
        do {
            try loginItem.setEnabled(loginBox.state == .on)
        } catch {
            failure = error.localizedDescription
        }
        // Sync checkbox with the actual system state rather than the optimistic click.
        refreshLoginItem()
        if let failure {
            loginNote.stringValue = failure
            loginNote.isHidden = false
        }
    }

    @objc private func sshToggled() {
        core.set(.sshAgent, to: sshBox.state == .on ? 1 : 0)
    }

    @objc private func copySshShell() {
        clipboard.copy(core.sshSetup.shell, isSecret: false)
    }

    @objc private func copySshConfig() {
        clipboard.copy(core.sshSetup.config, isSecret: false)
    }
}

extension DeviceProof {
    /// Explanatory subtitle displayed below each device unlock checkbox.
    fileprivate var explanation: String {
        switch self {
        case .fingerprint:
            return String(
                localized:
                    "The unlock key is stored in this Mac’s Secure Enclave and stops working if fingerprints are added or removed. Your master password always works."
            )
        case .watch:
            return String(
                localized:
                    "Double-click the side button on your unlocked Apple Watch while wearing it. Your master password always works."
            )
        }
    }
}
