import AppKit

/// Non-activating floating panel whose controls respond on the first click without stealing
/// keyboard focus from the target application.
final class FloatingPanel: NSPanel {
    override var canBecomeKey: Bool { false }
    override var canBecomeMain: Bool { false }
}

/// Floating panel for auto-typing a login's fields one at a time into another application.
///
/// Floats above other windows without activating NativeWarden or taking keyboard focus, so
/// the cursor stays in the target app. Clicking a field's Type button—or pressing the
/// field's registered global shortcut—types that field at the current cursor position.
/// Secret values are never rendered here; concealed fields are displayed as fixed-length dots.
@MainActor
final class TypingPanelController {
    let window: NSPanel

    /// Callbacks when the user triggers typing a field by index or closes the panel.
    var onType: (Int) -> Void = { _ in }
    var onClose: () -> Void = {}

    /// Whether the panel is currently shown for an active auto-type request.
    private(set) var isShown = false

    private let nameLabel = NSTextField(labelWithString: "")
    private let intoLabel = NSTextField(labelWithString: "")
    // Status banner showing whether the login was remembered for this window (or why not).
    private let rememberedLabel = NSTextField.paragraph()
    private let rememberedDetail = NSTextField.paragraph()
    private var remembering = NSView()
    private var heading = NSView()
    private var form = NSStackView()
    private let rows = NSStackView()
    private var buttons: [NSButton] = []
    private var fields: [Typing.Field] = []
    /// Active global shortcuts mapped by field index.
    private var shortcuts: [Int: TypingShortcut] = [:]
    private var request: UInt64?
    private var app = ""
    private var canType = false

    init() {
        window = FloatingPanel(
            contentRect: NSRect(x: 0, y: 0, width: 300, height: 200),
            styleMask: [.nonactivatingPanel, .titled, .fullSizeContentView], backing: .buffered,
            defer: true)
        window.title = String(localized: "Auto-Type Login")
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

        nameLabel.font = .systemFont(ofSize: 13, weight: .semibold)
        nameLabel.lineBreakMode = .byTruncatingTail
        nameLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        nameLabel.named("typing.panel.login")
        intoLabel.font = .preferredFont(forTextStyle: .subheadline)
        intoLabel.textColor = .secondaryLabelColor
        intoLabel.lineBreakMode = .byTruncatingMiddle
        intoLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        intoLabel.named("typing.panel.into")
        let close = NSButton.symbol(
            .close, described: String(localized: "Done"), side: 22, pointSize: 13, target: self,
            action: #selector(closeClicked))
        close.named("typing.panel.close")
        let names = NSStackView(views: [nameLabel, intoLabel])
        names.orientation = .vertical
        names.alignment = .leading
        names.spacing = 1
        let heading = row([names, spacer(), close])
        heading.alignment = .top
        self.heading = heading

        rememberedLabel.font = .preferredFont(forTextStyle: .subheadline)
        rememberedLabel.textColor = .secondaryLabelColor
        rememberedLabel.named("typing.panel.remembered")
        rememberedDetail.font = .systemFont(ofSize: 11)
        rememberedDetail.textColor = .tertiaryLabelColor
        // Show up to two lines of error detail, with the full text in the tooltip.
        rememberedDetail.maximumNumberOfLines = 2
        rememberedDetail.lineBreakMode = .byTruncatingTail
        rememberedDetail.isHidden = true
        rememberedDetail.named("typing.panel.remembered.detail")
        // Shown beneath the heading only when there is a remember-window status to report.
        remembering = column([rememberedLabel, rememberedDetail], spacing: 2)
        remembering.isHidden = true

        rows.orientation = .vertical
        rows.alignment = .leading
        rows.spacing = 8

        let divider = NSBox()
        divider.boxType = .separator

        form = column([heading, remembering, divider, rows], spacing: 11)
        form.setCustomSpacing(10, after: divider)
        form.translatesAutoresizingMaskIntoConstraints = false
        // Use standard macOS popover vibrancy for floating panels.
        let backing = NSVisualEffectView()
        backing.material = .popover
        backing.blendingMode = .behindWindow
        backing.state = .active
        backing.addSubview(form)
        NSLayoutConstraint.activate([
            form.topAnchor.constraint(equalTo: backing.topAnchor, constant: 14),
            form.leadingAnchor.constraint(equalTo: backing.leadingAnchor, constant: 16),
            form.trailingAnchor.constraint(equalTo: backing.trailingAnchor, constant: -16),
            form.bottomAnchor.constraint(equalTo: backing.bottomAnchor, constant: -14),
            backing.widthAnchor.constraint(equalToConstant: 300),
        ])
        window.contentView = backing
    }

    // MARK: Rendering

    /// Updates the panel for an active auto-type request.
    ///
    /// - Parameters:
    ///   - typing: Auto-type state from the core.
    ///   - app: Display name of the target application.
    ///   - canType: Whether `app` is currently frontmost.
    ///   - shortcuts: Active global shortcuts by field index.
    ///   - beside: Target window frame in top-left screen coordinates for initial placement.
    func show(
        _ typing: Typing, app: String, canType: Bool, shortcuts: [Int: TypingShortcut] = [:],
        beside: CGRect? = nil
    ) {
        let isAnother = request != typing.request || !isShown
        request = typing.request
        isShown = true
        self.app = app
        nameLabel.stringValue = typing.login ?? ""
        // Report whether remembering this login for the window succeeded or failed.
        if let words = typing.remembered {
            rememberedLabel.stringValue = String(
                localized: "Remembered for windows with “\(words)” in their title.")
            rememberedDetail.stringValue = ""
        } else if let problem = typing.rememberProblem {
            rememberedLabel.stringValue = String(
                localized: "Could not remember for this window: \(problem.summary)")
            rememberedDetail.stringValue = problem.detail ?? ""
        } else {
            rememberedLabel.stringValue = ""
            rememberedDetail.stringValue = ""
        }
        remembering.isHidden = rememberedLabel.stringValue.isEmpty
        rememberedDetail.isHidden = rememberedDetail.stringValue.isEmpty
        rememberedDetail.toolTip = rememberedDetail.isHidden ? nil : rememberedDetail.stringValue
        // Keep the status line visually tighter to the heading than to the field rows.
        form.setCustomSpacing(
            remembering.isHidden ? NSStackView.useDefaultSpacing : 6, after: heading)
        if fields != typing.fields || self.shortcuts != shortcuts || isAnother {
            fields = typing.fields
            self.shortcuts = shortcuts
            drawRows()
        }
        setCanType(canType)
        if let content = window.contentView {
            content.layoutSubtreeIfNeeded()
            let top = window.frame.maxY
            window.setContentSize(content.fittingSize)
            if isAnother {
                place(beside: beside)
            } else {
                // Keep the top edge anchored when resizing in place.
                window.setFrameTopLeftPoint(NSPoint(x: window.frame.minX, y: top))
            }
        }
    }

    /// Updates Type button enabled states and subtitle based on whether the target app is active.
    func setCanType(_ canType: Bool) {
        self.canType = canType
        for button in buttons {
            button.isEnabled = canType
        }
        intoLabel.stringValue =
            canType
            ? String(localized: "Typing into “\(app)”")
            : String(localized: "Click “\(app)” to type there")
    }

    /// Hides the panel and clears displayed field state.
    func hide() {
        guard isShown else { return }
        isShown = false
        request = nil
        fields = []
        shortcuts = [:]
        drawRows()
        window.orderOut(nil)
    }

    private func drawRows() {
        for view in rows.arrangedSubviews {
            rows.removeArrangedSubview(view)
            view.removeFromSuperview()
        }
        buttons = []
        for (index, field) in fields.enumerated() {
            let label = NSTextField.caption(field.title)
            label.lineBreakMode = .byTruncatingTail
            label.named("typing.field.\(index).label")
            // Mask concealed values with fixed-length bullets so secret length is not revealed.
            let value = NSTextField(labelWithString: field.shown ?? "••••••••")
            value.lineBreakMode = .byTruncatingMiddle
            value.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
            if field.shown == nil {
                value.textColor = .secondaryLabelColor
                value.setAccessibilityLabel(String(localized: "Hidden"))
            }
            value.named("typing.field.\(index).value")
            let texts = NSStackView(views: [label, value])
            texts.orientation = .vertical
            texts.alignment = .leading
            texts.spacing = 1
            let button = NSButton(
                title: String(localized: "Type"), target: self, action: #selector(typeClicked(_:)))
            button.bezelStyle = .rounded
            button.controlSize = .small
            button.tag = index
            button.isEnabled = canType
            button.setAccessibilityLabel(String(localized: "Type \(field.title)"))
            button.named("typing.field.\(index).type")
            buttons.append(button)
            var parts: [NSView] = [texts, spacer(), button]
            // Display the field's registered keyboard shortcut next to its Type button.
            if let shortcut = shortcuts[index] {
                let keys = NSTextField(labelWithString: shortcut.written)
                keys.font = .monospacedDigitSystemFont(
                    ofSize: NSFont.systemFontSize(for: .small) - 0.5, weight: .medium)
                keys.textColor = .secondaryLabelColor
                keys.setContentCompressionResistancePriority(.required, for: .horizontal)
                keys.setContentHuggingPriority(.required, for: .horizontal)
                keys.setAccessibilityLabel(String(localized: "Shortcut \(shortcut.written)"))
                keys.named("typing.field.\(index).key")
                button.toolTip = shortcut.written
                parts.insert(KeycapView(label: keys), at: 2)
            }
            let line = row(parts)
            line.alignment = .centerY
            if index > 0 {
                let rule = NSBox()
                rule.boxType = .separator
                rows.addArrangedSubview(rule)
                rule.widthAnchor.constraint(equalTo: rows.widthAnchor).isActive = true
            }
            rows.addArrangedSubview(line)
            line.widthAnchor.constraint(equalTo: rows.widthAnchor).isActive = true
        }
    }

    /// Positions the panel beside the target application's window.
    private func place(beside: CGRect?) {
        let screens = NSScreen.screens.map { (frame: $0.frame, visible: $0.visibleFrame) }
        let main = (NSScreen.main ?? NSScreen.screens.first).map {
            (frame: $0.frame, visible: $0.visibleFrame)
        }
        guard
            let corner = Self.corner(
                for: window.frame.size, beside: beside, screens: screens, main: main)
        else { return }
        window.setFrameTopLeftPoint(corner)
    }

    /// Computes the top-left window origin (in AppKit bottom-left coordinates) beside `beside`
    /// (in Accessibility top-left coordinates), preferring right, then left, and falling back
    /// to the top-right corner of the screen.
    static func corner(
        for panel: CGSize, beside: CGRect?,
        screens: [(frame: CGRect, visible: CGRect)], main: (frame: CGRect, visible: CGRect)?
    ) -> CGPoint? {
        let gap: CGFloat = 10
        let aside: CGFloat = 24
        guard let primary = screens.first, let main = main ?? screens.first else { return nil }
        let inTheCorner = { (area: CGRect) in
            CGPoint(x: area.maxX - panel.width - aside, y: area.maxY - aside)
        }
        guard let beside else { return inTheCorner(main.visible) }
        // Convert from top-left Accessibility coordinates to AppKit bottom-left coordinates.
        let target = CGRect(
            x: beside.minX, y: primary.frame.maxY - beside.maxY, width: beside.width,
            height: beside.height)
        // Pick the screen with the largest overlap.
        let area =
            screens.max { one, other in
                one.frame.intersection(target).area < other.frame.intersection(target).area
            }
            .flatMap { $0.frame.intersects(target) ? $0.visible : nil } ?? main.visible
        // Align with the window's top edge, clamped within the visible screen area.
        let top = min(max(target.maxY, area.minY + panel.height), area.maxY)
        if target.maxX + gap + panel.width <= area.maxX {
            return CGPoint(x: target.maxX + gap, y: top)
        }
        if target.minX - gap - panel.width >= area.minX {
            return CGPoint(x: target.minX - gap - panel.width, y: top)
        }
        return inTheCorner(area)
    }

    // MARK: User Actions

    @objc private func typeClicked(_ sender: NSButton) {
        guard isShown, fields.indices.contains(sender.tag) else { return }
        onType(sender.tag)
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
