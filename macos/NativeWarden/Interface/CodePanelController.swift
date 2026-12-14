import AppKit

/// Floating panel displaying a login's TOTP verification code after AutoFill or browser
/// fill completes on a form that has no TOTP field.
///
/// Floats above other windows without activating NativeWarden or taking keyboard focus, so
/// the user's cursor stays in the target app. Displays the current code, a countdown ring,
/// Copy and Type buttons, and any active global shortcut hints provided by `TypingController`.
/// Refreshes automatically when a code period rolls over.
@MainActor
final class CodePanelController {
    let window: NSPanel

    /// Callbacks for typing, copying, or dismissing the verification code.
    var onType: () -> Void = {}
    var onCopy: () -> Void = {}
    var onClose: () -> Void = {}
    /// Fetches the current TOTP code and remaining validity time for an offer ID.
    var code: (UInt64) -> (code: String, secondsLeft: Int, period: Int)? = { _ in nil }

    /// Whether the panel is currently visible for an active offer.
    private(set) var isShown = false

    private let nameLabel = NSTextField(labelWithString: "")
    private let codeLabel = NSTextField(labelWithString: "")
    private let countdownLabel = NSTextField(labelWithString: "")
    private let ring = CountdownRing(side: 22)
    private let copyButton: NSButton
    private let typeButton: NSButton
    private let copyKeys = NSTextField(labelWithString: "")
    private let typeKeys = NSTextField(labelWithString: "")
    private let copyKeycap: KeycapView
    private let typeKeycap: KeycapView
    private var offer: UInt64?
    /// Expiration timestamp and total period (in seconds) of the currently displayed code.
    private var expiry: Date?
    private var period = 30
    private var timer: Timer?

    init() {
        copyButton = NSButton(title: String(localized: "Copy"), target: nil, action: nil)
        typeButton = NSButton(title: String(localized: "Type"), target: nil, action: nil)
        copyKeycap = KeycapView(label: copyKeys)
        typeKeycap = KeycapView(label: typeKeys)
        window = FloatingPanel(
            contentRect: NSRect(x: 0, y: 0, width: 260, height: 120),
            styleMask: [.nonactivatingPanel, .titled, .fullSizeContentView], backing: .buffered,
            defer: true)
        window.title = String(localized: "Verification Code")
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

        nameLabel.font = .preferredFont(forTextStyle: .subheadline)
        nameLabel.textColor = .secondaryLabelColor
        nameLabel.lineBreakMode = .byTruncatingTail
        nameLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        nameLabel.named("code.panel.login")
        let close = NSButton.symbol(
            .close, described: String(localized: "Done"), side: 22, pointSize: 13, target: self,
            action: #selector(closeClicked))
        close.named("code.panel.close")
        let heading = row([nameLabel, spacer(), close])
        heading.alignment = .centerY

        // Use large monospaced digits so the code is easy to read and doesn't jitter on update.
        codeLabel.font = .monospacedDigitSystemFont(ofSize: 30, weight: .semibold)
        codeLabel.setContentCompressionResistancePriority(.required, for: .horizontal)
        codeLabel.named("code.panel.code")
        countdownLabel.font = .monospacedDigitSystemFont(ofSize: 11.5, weight: .medium)
        countdownLabel.textColor = .secondaryLabelColor
        countdownLabel.setContentHuggingPriority(.required, for: .horizontal)
        let shown = row([codeLabel, spacer(), countdownLabel, ring], spacing: 8)
        shown.alignment = .centerY

        for (button, action, name) in [
            (copyButton, #selector(copyClicked), "code.panel.copy"),
            (typeButton, #selector(typeClicked), "code.panel.type"),
        ] {
            button.target = self
            button.action = action
            button.bezelStyle = .rounded
            button.named(name)
        }
        // Display registered shortcut hints beside each action button.
        for (keys, cap, name) in [
            (copyKeys, copyKeycap, "code.panel.copy.key"),
            (typeKeys, typeKeycap, "code.panel.type.key"),
        ] {
            keys.font = .monospacedDigitSystemFont(
                ofSize: NSFont.systemFontSize(for: .small) - 0.5, weight: .medium)
            keys.textColor = .secondaryLabelColor
            keys.setContentCompressionResistancePriority(.required, for: .horizontal)
            keys.setContentHuggingPriority(.required, for: .horizontal)
            keys.isHidden = true
            keys.named(name)
            cap.isHidden = true
        }
        let buttons = row([copyButton, copyKeycap, spacer(), typeKeycap, typeButton], spacing: 6)
        buttons.alignment = .centerY

        let divider = NSBox()
        divider.boxType = .separator

        let form = column([heading, shown, divider, buttons], spacing: 10)
        form.translatesAutoresizingMaskIntoConstraints = false
        for line in [heading, shown, divider, buttons] {
            line.widthAnchor.constraint(equalTo: form.widthAnchor).isActive = true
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
            backing.widthAnchor.constraint(greaterThanOrEqualToConstant: 260),
        ])
        window.contentView = backing
    }

    // MARK: Rendering

    /// Returns `true` if showing `offered` will reposition the panel (i.e. it is a new offer
    /// or the panel is currently hidden). Updates to the same offer preserve the user's position.
    func places(_ offered: UInt64) -> Bool {
        offer != offered || !isShown
    }

    /// Updates and shows the panel for a verification code offer.
    ///
    /// - Parameters:
    ///   - offered: Offer metadata from the core.
    ///   - shortcuts: Active global shortcuts registered for Copy/Type actions.
    ///   - canType: Whether another app is currently frontmost to receive typed input.
    ///   - fields: Bounding rect of the filled form fields in top-left screen coordinates.
    ///   - pointer: Fallback cursor location in AppKit bottom-left coordinates.
    func show(
        _ offered: OfferedCode, shortcuts: [OfferedCode.Use: TypingShortcut] = [:],
        canType: Bool, beside fields: CGRect? = nil, near pointer: CGPoint? = nil
    ) {
        let isAnother = offer != offered.offer || !isShown
        offer = offered.offer
        isShown = true
        nameLabel.stringValue = offered.login
        // Only show the Type button when auto-type is enabled.
        typeButton.isHidden = !offered.types
        draw(shortcuts[.copy], beside: copyButton, in: copyKeys, cap: copyKeycap)
        draw(
            offered.types ? shortcuts[.type] : nil, beside: typeButton, in: typeKeys,
            cap: typeKeycap)
        setCanType(canType)
        if isAnother {
            showCode()
        }
        if timer == nil {
            timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] timer in
                // Stop the timer automatically if the controller is deallocated.
                guard let self else { return timer.invalidate() }
                MainActor.assumeIsolated {
                    self.tick()
                }
            }
        }
        if let content = window.contentView {
            content.layoutSubtreeIfNeeded()
            let top = window.frame.maxY
            window.setContentSize(content.fittingSize)
            if isAnother {
                place(beside: fields, near: pointer)
            } else {
                // Keep the top edge anchored when resizing in place.
                window.setFrameTopLeftPoint(NSPoint(x: window.frame.minX, y: top))
            }
        }
    }

    /// Enables or disables the Type button depending on whether another app is frontmost.
    func setCanType(_ canType: Bool) {
        typeButton.isEnabled = canType
    }

    /// Hides the panel, invalidates the refresh timer, and clears the displayed code.
    func hide() {
        guard isShown else { return }
        isShown = false
        offer = nil
        expiry = nil
        timer?.invalidate()
        timer = nil
        // Clear the code so it does not linger in the hidden window.
        codeLabel.stringValue = ""
        window.orderOut(nil)
    }

    private func draw(
        _ shortcut: TypingShortcut?, beside button: NSButton, in keys: NSTextField,
        cap: KeycapView
    ) {
        let isHidden = shortcut == nil || button.isHidden
        keys.stringValue = shortcut?.written ?? ""
        keys.isHidden = isHidden
        cap.isHidden = isHidden
        keys.setAccessibilityLabel(shortcut.map { String(localized: "Shortcut \($0.written)") })
        button.toolTip = shortcut?.written
    }

    /// Fetches the current code from the core and updates the display and countdown ring.
    private func showCode() {
        guard let offer, let now = code(offer) else {
            codeLabel.stringValue = ""
            countdownLabel.stringValue = ""
            expiry = nil
            return
        }
        expiry = Date().addingTimeInterval(TimeInterval(now.secondsLeft))
        period = max(now.period, 1)
        // Format into grouped digits (e.g. "123 456").
        codeLabel.stringValue = Core.grouped(now.code)
        codeLabel.setAccessibilityLabel(String(localized: "Verification code \(now.code)"))
        updateCountdown(secondsLeft: now.secondsLeft)
    }

    private func updateCountdown(secondsLeft: Int) {
        countdownLabel.stringValue = String(localized: "\(secondsLeft)s")
        countdownLabel.textColor = secondsLeft <= 5 ? .systemRed : .secondaryLabelColor
        ring.show(secondsLeft: secondsLeft, of: period)
    }

    private func tick() {
        guard isShown else { return }
        let secondsLeft = expiry.map { Int($0.timeIntervalSinceNow.rounded(.up)) } ?? 0
        if secondsLeft > 0 {
            updateCountdown(secondsLeft: secondsLeft)
        } else {
            showCode()
        }
    }

    /// Positions the panel beside the filled fields or near the pointer.
    private func place(beside fields: CGRect?, near pointer: CGPoint?) {
        let screens = NSScreen.screens.map { (frame: $0.frame, visible: $0.visibleFrame) }
        guard
            let corner = Self.corner(
                for: window.frame.size, beside: fields, near: pointer, screens: screens)
        else { return }
        window.setFrameTopLeftPoint(corner)
    }

    /// Computes the top-left window origin (in AppKit bottom-left coordinates) for placing a
    /// floating panel beside `fields` without covering them.
    ///
    /// Tries right, left, below, then above `fields` on the display containing most of
    /// `fields`, falling back to placement near `pointer` if no side fits or `fields` is
    /// unavailable.
    ///
    /// - Parameters:
    ///   - panel: Panel size in points.
    ///   - fields: Form bounding rect in top-left screen coordinates (Accessibility / browser).
    ///   - pointer: Cursor location in AppKit bottom-left screen coordinates.
    ///   - screens: Available screens (primary screen first), with full and visible frames.
    static func corner(
        for panel: CGSize, beside fields: CGRect?, near pointer: CGPoint?,
        screens: [(frame: CGRect, visible: CGRect)]
    ) -> CGPoint? {
        let gap: CGFloat = 12
        guard let main = screens.first else { return nil }
        guard let fields, fields.width > 0, fields.height > 0 else {
            return corner(for: panel, near: pointer, screens: screens)
        }
        // Convert from top-left screen coordinates to AppKit bottom-left coordinates.
        let target = CGRect(
            x: fields.minX, y: main.frame.maxY - fields.maxY, width: fields.width,
            height: fields.height)
        // Pick the screen with the largest overlap.
        let best = screens.max { one, other in
            one.frame.intersection(target).area < other.frame.intersection(target).area
        }
        guard let area = best.flatMap({ $0.frame.intersects(target) ? $0.visible : nil }) else {
            return corner(for: panel, near: pointer, screens: screens)
        }
        // Align with the top of `target`, clamped within the visible screen area.
        let level = min(max(target.maxY, area.minY + panel.height), area.maxY)
        if target.maxX + gap + panel.width <= area.maxX {
            return CGPoint(x: target.maxX + gap, y: level)
        }
        if target.minX - gap - panel.width >= area.minX {
            return CGPoint(x: target.minX - gap - panel.width, y: level)
        }
        let left = min(max(target.minX, area.minX), area.maxX - panel.width)
        if target.minY - gap - panel.height >= area.minY {
            return CGPoint(x: left, y: target.minY - gap)
        }
        if target.maxY + gap + panel.height <= area.maxY {
            return CGPoint(x: left, y: target.maxY + gap + panel.height)
        }
        return corner(for: panel, near: pointer, screens: screens)
    }

    /// Expands `fields` (in top-left screen coordinates) to also include an already-visible
    /// floating `panel` (in AppKit bottom-left coordinates) so two simultaneous panels do not
    /// overlap each other or the form fields.
    static func clear(of panel: CGRect?, beside fields: CGRect?, main: CGRect?) -> CGRect? {
        guard let panel, let main, !panel.isEmpty else { return fields }
        let taken = CGRect(
            x: panel.minX, y: main.maxY - panel.maxY, width: panel.width, height: panel.height)
        guard let fields, fields.width > 0, fields.height > 0 else { return taken }
        return fields.union(taken)
    }

    /// Computes a fallback top-left window origin (in AppKit coordinates) near `pointer`,
    /// preferring below-right and flipping left/above as needed to stay on screen. Falls back
    /// to the top-right corner of the primary screen if `pointer` is unavailable.
    static func corner(
        for panel: CGSize, near pointer: CGPoint?, screens: [(frame: CGRect, visible: CGRect)]
    ) -> CGPoint? {
        let away: CGFloat = 14
        let aside: CGFloat = 24
        guard let main = screens.first else { return nil }
        guard let pointer, let area = screens.first(where: { $0.frame.contains(pointer) })?.visible
        else {
            return CGPoint(x: main.visible.maxX - panel.width - aside, y: main.visible.maxY - aside)
        }
        var left = pointer.x + away
        if left + panel.width > area.maxX {
            left = pointer.x - away - panel.width
        }
        var top = pointer.y - away
        if top - panel.height < area.minY {
            top = pointer.y + away + panel.height
        }
        // Clamp fully within the visible screen bounds.
        left = min(max(left, area.minX), area.maxX - panel.width)
        top = min(max(top, area.minY + panel.height), area.maxY)
        return CGPoint(x: left, y: top)
    }

    // MARK: User Actions

    @objc private func copyClicked() {
        guard isShown else { return }
        onCopy()
    }

    @objc private func typeClicked() {
        guard isShown else { return }
        onType()
    }

    @objc private func closeClicked() {
        onClose()
    }
}

extension CGRect {
    /// Area of the rectangle, or `0` if null or empty.
    fileprivate var area: CGFloat {
        isNull || isEmpty ? 0 : width * height
    }
}
