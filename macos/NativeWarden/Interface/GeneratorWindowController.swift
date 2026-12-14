import AppKit

/// Standalone Password Generator window showing a generated password with a copy button
/// and the shared generator options (`GeneratorOptionsView`) below it.
final class GeneratorWindowController: NSWindowController {
    private let core: Core
    private let clipboard: Clipboard

    private let passwordLabel = NSTextField(wrappingLabelWithString: "")
    private let copyButton = NSButton()
    /// The currently displayed password.
    private(set) var password = ""

    init(core: Core, clipboard: Clipboard) {
        self.core = core
        self.clipboard = clipboard
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 440, height: 300),
            styleMask: [.titled, .closable], backing: .buffered, defer: false)
        window.title = String(localized: "Password Generator")
        window.isReleasedWhenClosed = false
        window.tabbingMode = .disallowed
        super.init(window: window)

        // Use a non-selectable label so text selection does not override syntax coloring; the
        // Copy button copies the full password.
        passwordLabel.isSelectable = false
        passwordLabel.maximumNumberOfLines = 0
        // Let the label absorb available width so the regenerate button stays pinned to the trailing edge.
        passwordLabel.setContentHuggingPriority(.init(1), for: .horizontal)
        passwordLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        passwordLabel.named("generator.password")

        let again = NSButton.symbol(
            .generate, described: String(localized: "Generate New Password"), side: 28,
            pointSize: 13.5, weight: .medium, target: self, action: #selector(generateAgain))
        again.named("generator.again")
        copyButton.title = String(localized: "Copy")
        copyButton.image = Symbol.copy.image(String(localized: "Copy"))
        copyButton.imagePosition = .imageLeading
        copyButton.bezelStyle = .rounded
        copyButton.keyEquivalent = "\r"
        copyButton.target = self
        copyButton.action = #selector(copyPassword)
        copyButton.named("generator.copy")

        let line = row([passwordLabel, again], spacing: 12)
        line.alignment = .centerY
        let holder = NSView.rowHolding(line, top: 16)
        let preview = CardView(rows: [holder])

        let options = GeneratorOptionsView(core: core)
        // Regenerate the preview whenever generator options change.
        options.changed = { [weak self] in self?.generateAgain() }

        let note = NSTextField.paragraph(
            String(localized: "Passwords generated in the item editor use these same settings."))
        note.font = .systemFont(ofSize: 11)
        note.textColor = .tertiaryLabelColor

        let form = column([preview, options, row([note, spacer(), copyButton])], spacing: 14)
        form.translatesAutoresizingMaskIntoConstraints = false
        let content = NSView()
        content.addSubview(form)
        NSLayoutConstraint.activate([
            form.topAnchor.constraint(equalTo: content.topAnchor, constant: 20),
            form.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 22),
            form.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -22),
            form.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -18),
            content.widthAnchor.constraint(equalToConstant: 440),
        ])
        window.contentView = content
        // Pressing Return copies the password since no text fields are focused.
        window.initialFirstResponder = copyButton
        generateAgain()
        window.center()
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This window controller is created programmatically.")
    }

    /// Generates and displays a new password with color-coded digits and symbols.
    @objc func generateAgain() {
        password = core.generatePassword() ?? ""
        passwordLabel.attributedStringValue = Self.displayed(password)
        passwordLabel.setAccessibilityValue(password)
        copyButton.isEnabled = !password.isEmpty
        fitWindow()
    }

    /// Formats a password with syntax coloring and character-level wrapping so lines wrap evenly.
    static func displayed(_ password: String) -> NSAttributedString {
        let font = NSFont.monospacedSystemFont(ofSize: 17, weight: .medium)
        let text = NSMutableAttributedString(
            attributedString: FieldRowView.colored(password, font: font))
        let paragraph = NSMutableParagraphStyle()
        paragraph.lineBreakMode = .byCharWrapping
        paragraph.lineSpacing = 3
        text.addAttribute(
            .paragraphStyle, value: paragraph, range: NSRange(location: 0, length: text.length))
        return text
    }

    /// Resizes the window height to fit its content while keeping its top edge fixed.
    private func fitWindow() {
        guard let window, let content = window.contentView else { return }
        content.layoutSubtreeIfNeeded()
        let top = window.frame.maxY
        window.setContentSize(content.fittingSize)
        window.setFrameTopLeftPoint(NSPoint(x: window.frame.minX, y: top))
    }

    /// Copies the current password to the clipboard as a secret.
    @objc func copyPassword() {
        guard !password.isEmpty else { return }
        clipboard.copy(password, isSecret: true)
    }
}
