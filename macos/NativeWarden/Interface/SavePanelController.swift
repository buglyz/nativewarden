import AppKit

/// Floating panel that offers to save or update a login submitted in a browser.
///
/// Positioned near the submitted form fields without activating NativeWarden or stealing
/// keyboard focus, so the user can keep browsing and either accept or dismiss the prompt.
///
/// When updating a login that requires master password reprompt, the panel displays a
/// master password field and accepts keyboard focus only when the user clicks that field.
/// All offer state and submitted credentials stay in the core; the submitted password is
/// never passed into this UI.
@MainActor
final class SavePanelController {
    let window: NSPanel

    /// Callbacks for user actions: accepting the offer (with optional master password),
    /// interacting with the password field to extend the offer timeout, opening in the editor,
    /// adding the site to the never-save list, and dismissing the offer.
    var onSave: (String?) -> Void = { _ in }
    var onAttend: () -> Void = {}
    var onEdit: () -> Void = {}
    var onNever: () -> Void = {}
    var onClose: () -> Void = {}

    /// Whether the panel is currently displaying an offer.
    private(set) var isShown = false

    /// Fixed width accommodating the Never, Edit, and Save action buttons.
    private static let width: CGFloat = 340

    private let titleLabel = NSTextField(labelWithString: "")
    private let siteLabel = NSTextField(labelWithString: "")
    private let whoseLabel = NSTextField(labelWithString: "")
    private let whatLabel = NSTextField.paragraph()
    private let problemLabel = NSTextField.paragraph()
    // Master password input for updating items that require reprompt.
    private let passwordField = NSSecureTextField()
    private let wrongLabel = NSTextField.paragraph()
    private let saveButton: NSButton
    // Extra actions for new-login offers: open in editor or never prompt for this site.
    private let editButton: NSButton
    private let neverButton: NSButton
    private let busy = NSProgressIndicator()
    private let panel: OfferPanel
    private var asking: NSView?
    private var offer: UInt64?
    private var asksPassword = false
    private var isSaving = false
    private var typing: NSObjectProtocol?

    init() {
        saveButton = NSButton(title: String(localized: "Save"), target: nil, action: nil)
        editButton = NSButton(title: String(localized: "Edit…"), target: nil, action: nil)
        neverButton = NSButton(
            title: String(localized: "Never for This Site"), target: nil, action: nil)
        panel = OfferPanel(
            contentRect: NSRect(x: 0, y: 0, width: Self.width, height: 130),
            styleMask: [.nonactivatingPanel, .titled, .fullSizeContentView], backing: .buffered,
            defer: true)
        window = panel
        window.title = String(localized: "Save Login")
        window.titleVisibility = .hidden
        window.titlebarAppearsTransparent = true
        window.isMovableByWindowBackground = true
        window.isFloatingPanel = true
        window.level = .floating
        window.becomesKeyOnlyIfNeeded = true
        window.hidesOnDeactivate = false
        window.isReleasedWhenClosed = false
        // Follow the user across Spaces and float above full-screen windows.
        window.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        for button in [NSWindow.ButtonType.closeButton, .miniaturizeButton, .zoomButton] {
            window.standardWindowButton(button)?.isHidden = true
        }

        titleLabel.font = .preferredFont(forTextStyle: .subheadline)
        titleLabel.textColor = .secondaryLabelColor
        titleLabel.named("save.panel.title")
        let close = NSButton.symbol(
            .close, described: String(localized: "Not Now"), side: 22, pointSize: 13, target: self,
            action: #selector(closeClicked))
        close.named("save.panel.close")
        let heading = row([titleLabel, spacer(), close])
        heading.alignment = .centerY

        let badge = IconTile(side: 32)
        badge.show(kind: .login, icon: nil)

        siteLabel.font = .systemFont(ofSize: 14.5, weight: .semibold)
        siteLabel.lineBreakMode = .byTruncatingMiddle
        siteLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        siteLabel.named("save.panel.site")
        whoseLabel.font = .systemFont(ofSize: 12.5)
        whoseLabel.lineBreakMode = .byTruncatingMiddle
        whoseLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        whoseLabel.named("save.panel.username")
        let identity = column([siteLabel, whoseLabel], spacing: 2)
        let summary = row([badge, identity], spacing: 10)
        summary.alignment = .centerY

        whatLabel.font = .preferredFont(forTextStyle: .subheadline)
        whatLabel.textColor = .secondaryLabelColor
        // Wrap up to two lines and truncate any overflow on the final line.
        whatLabel.maximumNumberOfLines = 2
        whatLabel.lineBreakMode = .byWordWrapping
        whatLabel.cell?.truncatesLastVisibleLine = true
        whatLabel.named("save.panel.what")
        // Show up to three lines of error text, with full server details in the tooltip.
        problemLabel.font = .preferredFont(forTextStyle: .subheadline)
        problemLabel.textColor = .systemRed
        problemLabel.maximumNumberOfLines = 3
        problemLabel.lineBreakMode = .byWordWrapping
        problemLabel.cell?.truncatesLastVisibleLine = true
        problemLabel.isHidden = true
        problemLabel.named("save.panel.problem")
        let texts = column([summary, whatLabel, problemLabel], spacing: 6)

        // Pressing Return in the password field submits the save/update action.
        passwordField.placeholderString = String(localized: "Master Password")
        passwordField.target = self
        passwordField.action = #selector(saveClicked)
        passwordField.setAccessibilityLabel(String(localized: "Master Password"))
        passwordField.named("save.panel.password")
        wrongLabel.stringValue = String(localized: "Incorrect master password.")
        wrongLabel.textColor = .systemRed
        wrongLabel.font = .preferredFont(forTextStyle: .subheadline)
        wrongLabel.isHidden = true
        wrongLabel.named("save.panel.wrong")
        let asking = column([passwordField, wrongLabel], spacing: 4)
        asking.isHidden = true
        asking.identifier = NSUserInterfaceItemIdentifier("save.panel.asking")
        passwordField.widthAnchor.constraint(equalTo: asking.widthAnchor).isActive = true

        saveButton.target = self
        saveButton.action = #selector(saveClicked)
        saveButton.bezelStyle = .rounded
        saveButton.named("save.panel.save")
        busy.style = .spinning
        busy.controlSize = .small
        busy.isDisplayedWhenStopped = false
        busy.named("save.panel.busy")
        // Secondary actions for new logins: open in the full editor or opt out for this site.
        editButton.target = self
        editButton.action = #selector(editClicked)
        editButton.bezelStyle = .rounded
        editButton.toolTip = String(localized: "Review and edit this login in NativeWarden before saving")
        editButton.named("save.panel.edit")
        neverButton.target = self
        neverButton.action = #selector(neverClicked)
        neverButton.bezelStyle = .rounded
        neverButton.toolTip = String(
            localized: "Stop offering to save logins for this site. You can manage excluded sites in Settings.")
        neverButton.named("save.panel.never")
        let buttons = row([neverButton, spacer(), busy, editButton, saveButton], spacing: 8)
        buttons.alignment = .centerY

        let divider = NSBox()
        divider.boxType = .separator

        let form = column([heading, texts, asking, divider, buttons], spacing: 10)
        form.translatesAutoresizingMaskIntoConstraints = false
        for line in [heading, texts, asking, divider, buttons] {
            line.widthAnchor.constraint(equalTo: form.widthAnchor).isActive = true
        }
        self.asking = asking
        // Enable Save once text is entered, and notify the core on every keystroke so the
        // offer does not time out while the user is typing their master password.
        typing = NotificationCenter.default.addObserver(
            forName: NSControl.textDidChangeNotification, object: passwordField, queue: nil
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.typed()
            }
        }
        // Use standard macOS popover vibrancy for floating panels.
        let backing = NSVisualEffectView()
        backing.material = .popover
        backing.blendingMode = .behindWindow
        backing.state = .active
        backing.addSubview(form)
        NSLayoutConstraint.activate([
            form.topAnchor.constraint(equalTo: backing.topAnchor, constant: 12),
            form.leadingAnchor.constraint(equalTo: backing.leadingAnchor, constant: 16),
            form.trailingAnchor.constraint(equalTo: backing.trailingAnchor, constant: -16),
            form.bottomAnchor.constraint(equalTo: backing.bottomAnchor, constant: -14),
            backing.widthAnchor.constraint(equalToConstant: Self.width),
        ])
        window.contentView = backing
    }

    // MARK: Rendering

    /// Updates and positions the panel for a save offer. `fields` is the submitted form's
    /// bounding box in top-left screen coordinates; `pointer` is the fallback cursor location.
    func show(_ offered: SaveOffer, beside fields: CGRect? = nil, near pointer: CGPoint? = nil) {
        let isAnother = offer != offered.offer || !isShown
        offer = offered.offer
        isShown = true
        asksPassword = offered.asksPassword
        isSaving = offered.isSaving
        // Allow keyboard focus only when a master password is required, and clear stale input
        // whenever switching offers.
        panel.takesKeyboard = offered.asksPassword
        if isAnother || !offered.asksPassword {
            passwordField.stringValue = ""
        }
        siteLabel.stringValue = offered.site
        whoseLabel.stringValue = offered.username ?? String(localized: "No username")
        whoseLabel.textColor = offered.username == nil ? .secondaryLabelColor : .labelColor
        switch offered.kind {
        case .new:
            titleLabel.stringValue = String(localized: "Save this login?")
            whatLabel.stringValue = ""
            saveButton.title = String(localized: "Save")
        case .update:
            titleLabel.stringValue = String(localized: "Update password?")
            let login = offered.login ?? offered.site
            whatLabel.stringValue =
                offered.asksPassword
                ? String(
                    localized:
                        "“\(login)” has a different saved password and requires your master password to update."
                )
                : String(localized: "“\(login)” already has a different saved password.")
            saveButton.title = String(localized: "Update")
        }
        whatLabel.maximumNumberOfLines = offered.asksPassword ? 3 : 2
        whatLabel.isHidden = whatLabel.stringValue.isEmpty
        // Show wrong-password errors inline beneath the password field and clear the field.
        let wasWrong =
            offered.asksPassword && offered.problem?.kind == .wrongPassword && !offered.isSaving
        if wasWrong, wrongLabel.isHidden {
            passwordField.stringValue = ""
        }
        wrongLabel.isHidden = !wasWrong
        asking?.isHidden = !offered.asksPassword
        passwordField.isEnabled = !offered.isSaving
        let problem = wasWrong ? nil : offered.problem
        problemLabel.stringValue =
            problem.map { String(localized: "Could not save: \($0.summary)") } ?? ""
        problemLabel.toolTip = problem?.detail
        problemLabel.isHidden = problemLabel.stringValue.isEmpty
        // Show secondary actions according to core state.
        editButton.isHidden = !offered.canEdit
        neverButton.isHidden = !offered.canNever
        // Disable buttons and show the progress spinner while saving.
        enableSaving()
        if offered.isSaving {
            busy.startAnimation(nil)
        } else {
            busy.stopAnimation(nil)
        }
        if let content = window.contentView {
            content.layoutSubtreeIfNeeded()
            let top = window.frame.maxY
            window.setContentSize(content.fittingSize)
            if isAnother {
                let screens = NSScreen.screens.map { (frame: $0.frame, visible: $0.visibleFrame) }
                if let corner = CodePanelController.corner(
                    for: window.frame.size, beside: fields, near: pointer, screens: screens)
                {
                    window.setFrameTopLeftPoint(corner)
                }
            } else {
                // Keep the top edge anchored if the panel grows or shrinks.
                window.setFrameTopLeftPoint(NSPoint(x: window.frame.minX, y: top))
            }
        }
    }

    /// Hides the panel and clears all offer and password state.
    func hide() {
        guard isShown else { return }
        isShown = false
        offer = nil
        asksPassword = false
        isSaving = false
        // Clear any entered master password and release keyboard eligibility when hidden.
        passwordField.stringValue = ""
        wrongLabel.isHidden = true
        panel.takesKeyboard = false
        busy.stopAnimation(nil)
        window.orderOut(nil)
    }

    /// Updates Save/Update button enabled state based on saving progress and password input.
    private func enableSaving() {
        saveButton.isEnabled =
            !isSaving && (!asksPassword || !passwordField.stringValue.isEmpty)
    }

    private func typed() {
        guard isShown else { return }
        enableSaving()
        onAttend()
    }

    // MARK: User Actions

    @objc private func saveClicked() {
        guard isShown, !isSaving else { return }
        guard asksPassword else { return onSave(nil) }
        // Require non-empty master password before submitting to the core.
        guard !passwordField.stringValue.isEmpty else { return }
        onSave(passwordField.stringValue)
    }

    @objc private func editClicked() {
        guard isShown, !isSaving else { return }
        onEdit()
    }

    @objc private func neverClicked() {
        guard isShown, !isSaving else { return }
        onNever()
    }

    @objc private func closeClicked() {
        onClose()
    }
}

/// Non-activating floating panel that only becomes key when `takesKeyboard` is `true`
/// and the user clicks into its master password field.
private final class OfferPanel: NSPanel {
    var takesKeyboard = false

    override var canBecomeKey: Bool { takesKeyboard }
    override var canBecomeMain: Bool { false }
}
