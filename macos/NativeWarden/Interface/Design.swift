import AppKit

// Shared UI building blocks: item icon tiles, rounded card containers, and supporting helpers.

/// Shared layout metrics.
enum Metrics {
    /// Maximum width of the item detail/editor column regardless of window width.
    static let contentWidth: CGFloat = 660
    /// Horizontal padding between a pane edge and its content.
    static let margin: CGFloat = 28
    /// Corner radius for grouped field cards.
    static let cardRadius: CGFloat = 12
    /// Horizontal inset between a card edge and its row content.
    static let rowInset: CGFloat = 16
}

extension NSView {
    /// Whether the view is currently using a dark appearance.
    var isDark: Bool {
        effectiveAppearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
    }
}

/// Displays an item's website icon, or falls back to a tinted SF Symbol tile for its item type.
final class IconTile: NSView {
    private let side: CGFloat
    private let imageView = NSImageView()
    private var tint: NSColor = .systemGray
    private var showsIcon = false

    init(side: CGFloat) {
        self.side = side
        super.init(frame: NSRect(x: 0, y: 0, width: side, height: side))
        wantsLayer = true
        layer?.cornerRadius = (side * 0.24).rounded()
        layer?.cornerCurve = .continuous
        layer?.masksToBounds = true
        layer?.borderWidth = 0.5

        imageView.imageScaling = .scaleProportionallyUpOrDown
        imageView.translatesAutoresizingMaskIntoConstraints = false
        addSubview(imageView)
        translatesAutoresizingMaskIntoConstraints = false
        setContentHuggingPriority(.required, for: .horizontal)
        setContentHuggingPriority(.required, for: .vertical)
        NSLayoutConstraint.activate([
            widthAnchor.constraint(equalToConstant: side),
            heightAnchor.constraint(equalToConstant: side),
            imageView.centerXAnchor.constraint(equalTo: centerXAnchor),
            imageView.centerYAnchor.constraint(equalTo: centerYAnchor),
            imageView.widthAnchor.constraint(lessThanOrEqualTo: widthAnchor),
            imageView.heightAnchor.constraint(lessThanOrEqualTo: heightAnchor),
        ])
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view is created programmatically.")
    }

    override var wantsUpdateLayer: Bool { true }

    /// Displays the website icon if available, or falls back to the item type's symbol.
    func show(kind: ItemKind, icon: NSImage?) {
        tint = kind.tint
        showsIcon = icon != nil
        if let icon {
            // Leave breathing room around website icons, and avoid upscaling tiny ones too aggressively.
            let room = (side * 0.62).rounded()
            let longest = max(icon.size.width, icon.size.height, 1)
            let scale = min(room / longest, longest < 24 ? 1.5 : room / longest)
            imageView.image = icon
            imageView.symbolConfiguration = nil
            imageView.contentTintColor = nil
            imageView.setFrameSize(
                NSSize(width: icon.size.width * scale, height: icon.size.height * scale))
            sizeConstraints(
                width: (icon.size.width * scale).rounded(),
                height: (icon.size.height * scale).rounded())
        } else {
            imageView.image = kind.symbol
            imageView.symbolConfiguration = NSImage.SymbolConfiguration(
                pointSize: (side * 0.44).rounded(), weight: .medium)
            imageView.contentTintColor = .white
            sizeConstraints(width: nil, height: nil)
        }
        needsDisplay = true
    }

    private var pictureSize: [NSLayoutConstraint] = []

    private func sizeConstraints(width: CGFloat?, height: CGFloat?) {
        NSLayoutConstraint.deactivate(pictureSize)
        pictureSize = []
        if let width, let height {
            pictureSize = [
                imageView.widthAnchor.constraint(equalToConstant: width),
                imageView.heightAnchor.constraint(equalToConstant: height),
            ]
            NSLayoutConstraint.activate(pictureSize)
        }
    }

    override func updateLayer() {
        guard let layer else { return }
        if showsIcon {
            // Website icons are generally designed for light backgrounds.
            layer.backgroundColor = NSColor(white: isDark ? 0.96 : 1, alpha: 1).cgColor
            layer.borderColor =
                (isDark
                ? NSColor.white.withAlphaComponent(0.14) : NSColor.black.withAlphaComponent(0.1))
                .cgColor
            layer.sublayers?.removeAll { $0.name == "gradient" }
        } else {
            layer.backgroundColor = tint.cgColor
            layer.borderColor =
                (isDark
                ? NSColor.white.withAlphaComponent(0.18) : NSColor.black.withAlphaComponent(0.08))
                .cgColor
            // Soft top highlight and bottom shade matching modern macOS icon tiles.
            let gradient =
                layer.sublayers?.first { $0.name == "gradient" } as? CAGradientLayer
                ?? {
                    let made = CAGradientLayer()
                    made.name = "gradient"
                    layer.insertSublayer(made, at: 0)
                    return made
                }()
            gradient.frame = layer.bounds
            gradient.colors = [
                NSColor.white.withAlphaComponent(0.24).cgColor,
                NSColor.clear.cgColor,
                NSColor.black.withAlphaComponent(0.14).cgColor,
            ]
            gradient.locations = [0, 0.55, 1]
        }
    }

    override func layout() {
        super.layout()
        layer?.sublayers?.first { $0.name == "gradient" }?.frame = bounds
    }
}

/// A rounded container that stacks rows vertically with hairline separators between them.
final class CardView: NSView {
    private let stack = NSStackView()

    init(rows: [NSView] = []) {
        super.init(frame: .zero)
        wantsLayer = true
        layer?.cornerRadius = Metrics.cardRadius
        layer?.cornerCurve = .continuous
        layer?.borderWidth = 0.5
        layer?.masksToBounds = true

        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 0
        addSubview(stack)
        stack.pinEdges(to: self)
        translatesAutoresizingMaskIntoConstraints = false
        for row in rows {
            add(row)
        }
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view is created programmatically.")
    }

    override var wantsUpdateLayer: Bool { true }

    override func updateLayer() {
        layer?.backgroundColor =
            (isDark
            ? NSColor.white.withAlphaComponent(0.058) : NSColor.white.withAlphaComponent(0.96))
            .cgColor
        layer?.borderColor =
            (isDark ? NSColor.white.withAlphaComponent(0.11) : NSColor.black.withAlphaComponent(0.075))
            .cgColor
    }

    /// Appends a full-width row to the card, adding a separator if needed.
    func add(_ row: NSView) {
        if !stack.arrangedSubviews.isEmpty {
            let line = NSBox()
            line.boxType = .separator
            let holder = NSView()
            holder.addSubview(line)
            line.translatesAutoresizingMaskIntoConstraints = false
            holder.translatesAutoresizingMaskIntoConstraints = false
            NSLayoutConstraint.activate([
                line.leadingAnchor.constraint(
                    equalTo: holder.leadingAnchor, constant: Metrics.rowInset),
                line.trailingAnchor.constraint(equalTo: holder.trailingAnchor),
                line.topAnchor.constraint(equalTo: holder.topAnchor),
                line.bottomAnchor.constraint(equalTo: holder.bottomAnchor),
            ])
            stack.addArrangedSubview(holder)
            holder.widthAnchor.constraint(equalTo: stack.widthAnchor).isActive = true
        }
        stack.addArrangedSubview(row)
        row.translatesAutoresizingMaskIntoConstraints = false
        row.widthAnchor.constraint(equalTo: stack.widthAnchor).isActive = true
    }
}

extension NSTextField {
    /// Section heading displayed above a group of fields.
    static func heading(_ text: String) -> NSTextField {
        let label = NSTextField(labelWithString: text)
        label.font = .systemFont(ofSize: 12, weight: .semibold)
        label.textColor = .secondaryLabelColor
        label.setAccessibilityRole(.staticText)
        return label
    }

    /// Small tertiary caption used for metadata footnotes.
    static func footnote(_ text: String = "") -> NSTextField {
        let label = NSTextField(labelWithString: text)
        label.font = .systemFont(ofSize: 11)
        label.textColor = .tertiaryLabelColor
        label.lineBreakMode = .byTruncatingTail
        return label
    }
}

/// Centered placeholder view shown when a pane has no content to display.
final class EmptyStateView: NSView {
    private let badge = NSView()
    private let imageView = NSImageView()
    private let titleLabel = NSTextField(labelWithString: "")
    private let messageLabel = NSTextField.paragraph()

    /// - Parameter name: Accessibility identifier for the title label.
    init(named name: String) {
        super.init(frame: .zero)
        badge.wantsLayer = true
        badge.layer?.cornerRadius = 16
        badge.layer?.cornerCurve = .continuous
        badge.translatesAutoresizingMaskIntoConstraints = false

        imageView.symbolConfiguration = NSImage.SymbolConfiguration(pointSize: 28, weight: .light)
        imageView.contentTintColor = .secondaryLabelColor
        imageView.translatesAutoresizingMaskIntoConstraints = false
        badge.addSubview(imageView)
        NSLayoutConstraint.activate([
            badge.widthAnchor.constraint(equalToConstant: 60),
            badge.heightAnchor.constraint(equalToConstant: 60),
            imageView.centerXAnchor.constraint(equalTo: badge.centerXAnchor),
            imageView.centerYAnchor.constraint(equalTo: badge.centerYAnchor),
        ])

        titleLabel.font = .systemFont(ofSize: 15, weight: .semibold)
        titleLabel.textColor = .secondaryLabelColor
        titleLabel.alignment = .center
        titleLabel.lineBreakMode = .byTruncatingTail
        titleLabel.named(name)
        messageLabel.font = .systemFont(ofSize: 12)
        messageLabel.textColor = .tertiaryLabelColor
        messageLabel.alignment = .center

        let stack = NSStackView(views: [badge, titleLabel, messageLabel])
        stack.orientation = .vertical
        stack.alignment = .centerX
        stack.spacing = 6
        stack.setCustomSpacing(14, after: badge)
        addSubview(stack)
        stack.translatesAutoresizingMaskIntoConstraints = false
        translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            stack.centerXAnchor.constraint(equalTo: centerXAnchor),
            stack.centerYAnchor.constraint(equalTo: centerYAnchor),
            stack.leadingAnchor.constraint(greaterThanOrEqualTo: leadingAnchor, constant: 16),
            stack.trailingAnchor.constraint(lessThanOrEqualTo: trailingAnchor, constant: -16),
            messageLabel.widthAnchor.constraint(lessThanOrEqualToConstant: 260),
        ])
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view is created programmatically.")
    }

    override var wantsUpdateLayer: Bool { true }

    override func updateLayer() {
        badge.layer?.backgroundColor =
            (isDark
            ? NSColor.white.withAlphaComponent(0.05) : NSColor.black.withAlphaComponent(0.04))
            .cgColor
        badge.layer?.borderWidth = 0.5
        badge.layer?.borderColor =
            (isDark
            ? NSColor.white.withAlphaComponent(0.08) : NSColor.black.withAlphaComponent(0.06))
            .cgColor
    }

    func show(_ symbol: Symbol, title: String, message: String = "") {
        imageView.image = symbol.image(title)
        titleLabel.stringValue = title
        messageLabel.stringValue = message
        messageLabel.isHidden = message.isEmpty
    }
}

/// Circular progress ring showing remaining time for a verification code.
final class CountdownRing: NSView {
    private let track = CAShapeLayer()
    private let ring = CAShapeLayer()
    private let side: CGFloat

    init(side: CGFloat = 18) {
        self.side = side
        super.init(frame: NSRect(x: 0, y: 0, width: side, height: side))
        wantsLayer = true
        for shape in [track, ring] {
            shape.fillColor = nil
            shape.lineWidth = side >= 20 ? 2.75 : 2.5
            shape.lineCap = .round
            layer?.addSublayer(shape)
        }
        translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            widthAnchor.constraint(equalToConstant: side),
            heightAnchor.constraint(equalToConstant: side),
        ])
        setAccessibilityElement(false)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view is created programmatically.")
    }

    override func layout() {
        super.layout()
        // Draw clockwise starting from 12 o'clock.
        let path = CGMutablePath()
        path.addArc(
            center: CGPoint(x: bounds.midX, y: bounds.midY), radius: bounds.width / 2 - 2,
            startAngle: .pi / 2, endAngle: .pi / 2 - 2 * .pi, clockwise: true)
        for shape in [track, ring] {
            shape.frame = bounds
            shape.path = path
        }
    }

    override var wantsUpdateLayer: Bool { true }

    private var isUrgent = false

    override func updateLayer() {
        track.strokeColor = NSColor.tertiaryLabelColor.withAlphaComponent(0.25).cgColor
        ring.strokeColor = (isUrgent ? NSColor.systemRed : NSColor.controlAccentColor).cgColor
    }

    /// Updates the ring progress and highlights it in red when time is almost up.
    func show(secondsLeft: Int, of period: Int) {
        isUrgent = secondsLeft <= 5
        ring.strokeEnd = CGFloat(max(0, min(1, Double(secondsLeft) / Double(max(period, 1)))))
        needsDisplay = true
    }
}

/// App emblem shown on login and lock screens, using the real NativeWarden app icon with an
/// optional lock badge on the lock screen (falling back to an SF Symbol tile if unavailable).
final class Emblem: NSView {
    private let imageView = NSImageView()
    private let gradient = CAGradientLayer()
    private var lockBadge: NSView?
    private let isMuted: Bool
    private let usesAppIcon: Bool
    private static let side: CGFloat = 76

    /// - Parameter isMuted: Whether to display the lock badge (used on the lock screen).
    init(symbol: Symbol, described description: String, isMuted: Bool = false) {
        self.isMuted = isMuted
        let appIcon = NSImage(named: NSImage.applicationIconName) ?? NSApp?.applicationIconImage
        self.usesAppIcon = appIcon != nil
        super.init(frame: NSRect(x: 0, y: 0, width: Self.side, height: Self.side))
        wantsLayer = true
        translatesAutoresizingMaskIntoConstraints = false

        if let appIcon {
            imageView.image = appIcon
            imageView.imageScaling = .scaleProportionallyUpOrDown
            imageView.setAccessibilityLabel(description)
            imageView.translatesAutoresizingMaskIntoConstraints = false
            addSubview(imageView)
            NSLayoutConstraint.activate([
                widthAnchor.constraint(equalToConstant: Self.side),
                heightAnchor.constraint(equalToConstant: Self.side),
                imageView.leadingAnchor.constraint(equalTo: leadingAnchor),
                imageView.trailingAnchor.constraint(equalTo: trailingAnchor),
                imageView.topAnchor.constraint(equalTo: topAnchor),
                imageView.bottomAnchor.constraint(equalTo: bottomAnchor),
            ])
            if isMuted {
                let badge = NSView()
                badge.wantsLayer = true
                badge.layer?.cornerRadius = 13
                badge.layer?.masksToBounds = true
                badge.translatesAutoresizingMaskIntoConstraints = false
                let lockIcon = NSImageView()
                lockIcon.image = Symbol.locked.image(description)
                lockIcon.symbolConfiguration = NSImage.SymbolConfiguration(
                    pointSize: 12, weight: .semibold)
                lockIcon.contentTintColor = .labelColor
                lockIcon.translatesAutoresizingMaskIntoConstraints = false
                badge.addSubview(lockIcon)
                addSubview(badge)
                NSLayoutConstraint.activate([
                    badge.widthAnchor.constraint(equalToConstant: 26),
                    badge.heightAnchor.constraint(equalToConstant: 26),
                    badge.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -2),
                    badge.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -2),
                    lockIcon.centerXAnchor.constraint(equalTo: badge.centerXAnchor),
                    lockIcon.centerYAnchor.constraint(equalTo: badge.centerYAnchor),
                ])
                lockBadge = badge
            }
        } else {
            layer?.cornerRadius = 18
            layer?.cornerCurve = .continuous
            layer?.masksToBounds = true
            layer?.addSublayer(gradient)

            imageView.image = symbol.image(description)
            imageView.symbolConfiguration = NSImage.SymbolConfiguration(
                pointSize: 34, weight: .medium)
            imageView.contentTintColor = .white
            imageView.translatesAutoresizingMaskIntoConstraints = false
            addSubview(imageView)
            NSLayoutConstraint.activate([
                widthAnchor.constraint(equalToConstant: Self.side),
                heightAnchor.constraint(equalToConstant: Self.side),
                imageView.centerXAnchor.constraint(equalTo: centerXAnchor),
                imageView.centerYAnchor.constraint(equalTo: centerYAnchor),
            ])
        }
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view is created programmatically.")
    }

    override var wantsUpdateLayer: Bool { true }

    override func updateLayer() {
        if usesAppIcon {
            if let badgeLayer = lockBadge?.layer {
                badgeLayer.backgroundColor =
                    (isDark
                    ? NSColor(white: 0.18, alpha: 0.96) : NSColor(white: 0.99, alpha: 0.98))
                    .cgColor
                badgeLayer.borderWidth = 1
                badgeLayer.borderColor =
                    (isDark
                    ? NSColor.white.withAlphaComponent(0.18)
                    : NSColor.black.withAlphaComponent(0.12))
                    .cgColor
            }
            return
        }
        let base: NSColor = isMuted ? .systemGray : .controlAccentColor
        layer?.backgroundColor = base.cgColor
        gradient.colors = [
            NSColor.white.withAlphaComponent(0.28).cgColor,
            NSColor.clear.cgColor,
            NSColor.black.withAlphaComponent(0.12).cgColor,
        ]
    }

    override func layout() {
        super.layout()
        gradient.frame = bounds
    }
}

/// Elevated rounded container card for centered authentication forms (login and unlock).
final class AuthCardView: NSView {
    private let card = NSView()

    init(content: NSView, width: CGFloat = 396) {
        super.init(frame: .zero)
        wantsLayer = true
        translatesAutoresizingMaskIntoConstraints = false

        card.wantsLayer = true
        card.layer?.cornerRadius = 16
        card.layer?.cornerCurve = .continuous
        card.layer?.borderWidth = 0.5
        card.layer?.masksToBounds = true
        card.translatesAutoresizingMaskIntoConstraints = false

        card.addSubview(content)
        addSubview(card)
        content.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            widthAnchor.constraint(equalToConstant: width),
            card.leadingAnchor.constraint(equalTo: leadingAnchor),
            card.trailingAnchor.constraint(equalTo: trailingAnchor),
            card.topAnchor.constraint(equalTo: topAnchor),
            card.bottomAnchor.constraint(equalTo: bottomAnchor),
            content.topAnchor.constraint(equalTo: card.topAnchor, constant: 28),
            content.leadingAnchor.constraint(equalTo: card.leadingAnchor, constant: 28),
            content.trailingAnchor.constraint(equalTo: card.trailingAnchor, constant: -28),
            content.bottomAnchor.constraint(equalTo: card.bottomAnchor, constant: -26),
        ])
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view is created programmatically.")
    }

    override var wantsUpdateLayer: Bool { true }

    override func updateLayer() {
        card.layer?.backgroundColor =
            (isDark
            ? NSColor(white: 0.165, alpha: 1) : NSColor(white: 0.99, alpha: 1))
            .cgColor
        card.layer?.borderColor =
            (isDark
            ? NSColor.white.withAlphaComponent(0.11) : NSColor.black.withAlphaComponent(0.08))
            .cgColor
        layer?.shadowColor = NSColor.black.cgColor
        layer?.shadowOpacity = isDark ? 0.32 : 0.08
        layer?.shadowOffset = CGSize(width: 0, height: isDark ? -6 : -4)
        layer?.shadowRadius = isDark ? 18 : 12
        layer?.shadowPath = CGPath(
            roundedRect: bounds, cornerWidth: 16, cornerHeight: 16, transform: nil)
    }

    override func layout() {
        super.layout()
        layer?.shadowPath = CGPath(
            roundedRect: bounds, cornerWidth: 16, cornerHeight: 16, transform: nil)
    }
}

/// Borderless icon-only `NSButton` with a tactile rounded hover and press highlight.
final class IconActionButton: NSButton {
    private var isHovered = false { didSet { needsDisplay = true } }
    private let side: CGFloat

    /// Background tint shown while highlighted as a transient confirmation (such as Copied).
    var confirmationTint: NSColor? {
        didSet { needsDisplay = true }
    }

    init(
        symbol: Symbol, described description: String, side: CGFloat = 26,
        pointSize: CGFloat = 13, weight: NSFont.Weight = .regular,
        target: AnyObject?, action: Selector
    ) {
        self.side = side
        super.init(frame: NSRect(x: 0, y: 0, width: side, height: side))
        image = symbol.image(description)
        symbolConfiguration = NSImage.SymbolConfiguration(pointSize: pointSize, weight: weight)
        isBordered = false
        imagePosition = .imageOnly
        toolTip = description
        setAccessibilityLabel(description)
        contentTintColor = .secondaryLabelColor
        self.target = target
        self.action = action
        wantsLayer = true
        layer?.cornerRadius = 6
        layer?.cornerCurve = .continuous
        translatesAutoresizingMaskIntoConstraints = false
        setContentHuggingPriority(.required, for: .horizontal)
        setContentCompressionResistancePriority(.required, for: .horizontal)
        NSLayoutConstraint.activate([
            widthAnchor.constraint(equalToConstant: side),
            heightAnchor.constraint(equalToConstant: side),
        ])
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view is created programmatically.")
    }

    override var wantsUpdateLayer: Bool { true }

    override func updateTrackingAreas() {
        super.updateTrackingAreas()
        for area in trackingAreas {
            removeTrackingArea(area)
        }
        addTrackingArea(
            NSTrackingArea(
                rect: bounds, options: [.mouseEnteredAndExited, .activeInKeyWindow, .inVisibleRect],
                owner: self))
    }

    override func mouseEntered(with event: NSEvent) {
        isHovered = isEnabled
    }

    override func mouseExited(with event: NSEvent) {
        isHovered = false
    }

    override func updateLayer() {
        guard let layer else { return }
        if let tint = confirmationTint {
            layer.backgroundColor = tint.withAlphaComponent(isDark ? 0.2 : 0.14).cgColor
        } else if isHighlighted, isEnabled {
            layer.backgroundColor = NSColor.labelColor.withAlphaComponent(isDark ? 0.16 : 0.11).cgColor
        } else if isHovered, isEnabled {
            layer.backgroundColor = NSColor.labelColor.withAlphaComponent(isDark ? 0.09 : 0.06).cgColor
        } else {
            layer.backgroundColor = NSColor.clear.cgColor
        }
    }
}

/// Subtle macOS keycap pill wrapping a keyboard shortcut label inside floating panels.
final class KeycapView: NSView {
    let label: NSTextField

    init(label: NSTextField) {
        self.label = label
        super.init(frame: .zero)
        wantsLayer = true
        layer?.cornerRadius = 5
        layer?.cornerCurve = .continuous
        layer?.borderWidth = 0.5
        translatesAutoresizingMaskIntoConstraints = false
        setContentHuggingPriority(.required, for: .horizontal)
        setContentCompressionResistancePriority(.required, for: .horizontal)

        label.translatesAutoresizingMaskIntoConstraints = false
        addSubview(label)
        NSLayoutConstraint.activate([
            label.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 6),
            label.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -6),
            label.topAnchor.constraint(equalTo: topAnchor, constant: 2),
            label.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -2),
        ])
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view is created programmatically.")
    }

    override var wantsUpdateLayer: Bool { true }

    override func updateLayer() {
        layer?.backgroundColor =
            (isDark
            ? NSColor.white.withAlphaComponent(0.08) : NSColor.black.withAlphaComponent(0.05))
            .cgColor
        layer?.borderColor =
            (isDark
            ? NSColor.white.withAlphaComponent(0.14) : NSColor.black.withAlphaComponent(0.12))
            .cgColor
    }
}

/// Soft pill surface used for subtle callouts and account identity headers.
final class PillView: NSView {
    private let tint: NSColor?

    init(content: NSView, tint: NSColor? = nil, horizontal: CGFloat = 12, vertical: CGFloat = 8) {
        self.tint = tint
        super.init(frame: .zero)
        wantsLayer = true
        layer?.cornerRadius = 8
        layer?.cornerCurve = .continuous
        layer?.borderWidth = 0.5
        translatesAutoresizingMaskIntoConstraints = false
        addSubview(content)
        content.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            content.leadingAnchor.constraint(equalTo: leadingAnchor, constant: horizontal),
            content.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -horizontal),
            content.topAnchor.constraint(equalTo: topAnchor, constant: vertical),
            content.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -vertical),
        ])
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view is created programmatically.")
    }

    override var wantsUpdateLayer: Bool { true }

    override func updateLayer() {
        if let tint {
            layer?.backgroundColor = tint.withAlphaComponent(isDark ? 0.14 : 0.09).cgColor
            layer?.borderColor = tint.withAlphaComponent(isDark ? 0.28 : 0.2).cgColor
        } else {
            layer?.backgroundColor =
                (isDark
                ? NSColor.white.withAlphaComponent(0.045) : NSColor.black.withAlphaComponent(0.035))
                .cgColor
            layer?.borderColor =
                (isDark
                ? NSColor.white.withAlphaComponent(0.08) : NSColor.black.withAlphaComponent(0.06))
                .cgColor
        }
    }
}

/// Wraps a view so it stays centered at its intrinsic width inside a full-width column.
@MainActor
func centered(_ view: NSView) -> NSView {
    let holder = NSView()
    holder.addSubview(view)
    view.translatesAutoresizingMaskIntoConstraints = false
    NSLayoutConstraint.activate([
        view.centerXAnchor.constraint(equalTo: holder.centerXAnchor),
        view.topAnchor.constraint(equalTo: holder.topAnchor),
        view.bottomAnchor.constraint(equalTo: holder.bottomAnchor),
        view.leadingAnchor.constraint(greaterThanOrEqualTo: holder.leadingAnchor),
    ])
    return holder
}

extension NSView {
    /// Embeds `inner` as a card row with standard horizontal insets and `top`/`bottom` vertical
    /// padding (defaulting `bottom` to `top`). When `fills` is `false`, `inner` keeps its
    /// intrinsic width instead of stretching to the trailing edge.
    func holdAsRow(_ inner: NSView, top: CGFloat, bottom: CGFloat? = nil, fills: Bool = true) {
        addSubview(inner)
        inner.translatesAutoresizingMaskIntoConstraints = false
        let far = -Metrics.rowInset
        NSLayoutConstraint.activate([
            inner.leadingAnchor.constraint(equalTo: leadingAnchor, constant: Metrics.rowInset),
            fills
                ? inner.trailingAnchor.constraint(equalTo: trailingAnchor, constant: far)
                : inner.trailingAnchor.constraint(lessThanOrEqualTo: trailingAnchor, constant: far),
            inner.topAnchor.constraint(equalTo: topAnchor, constant: top),
            inner.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -(bottom ?? top)),
        ])
    }

    /// Creates a container view holding `inner` using `holdAsRow(_:top:bottom:fills:)`.
    static func rowHolding(
        _ inner: NSView, top: CGFloat, bottom: CGFloat? = nil, fills: Bool = true
    ) -> NSView {
        let holder = NSView()
        holder.holdAsRow(inner, top: top, bottom: bottom, fills: fills)
        return holder
    }
}

extension NSButton {
    /// Updates a reveal/hide button's icon, tooltip, and accessibility label for the current state.
    func showReveals(_ isRevealed: Bool) {
        let description = isRevealed ? String(localized: "Hide") : String(localized: "Show")
        image = (isRevealed ? Symbol.hide : Symbol.show).image(description)
        toolTip = description
        setAccessibilityLabel(description)
    }
}
