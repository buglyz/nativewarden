import AppKit

/// Lets the user drag out an area of the screen, as the system's own screenshot selection does:
/// every display is dimmed, the pointer is a crosshair, and the area being dragged out shows
/// through undimmed. Escape cancels, as does leaving NativeWarden for another app.
///
/// NativeWarden's own windows are put out of sight for as long as the selection and the capture
/// that follows it take, because the page that shows a QR code is usually right underneath them.
/// They are made see-through rather than closed, so nothing in them is torn down.
@MainActor
final class ScreenAreaPicker {
    /// One window over each display.
    private var overlays: [NSWindow] = []
    /// The windows put out of sight, and how opaque each was.
    private var hidden: [(window: NSWindow, alpha: CGFloat)] = []
    /// The window that had the keyboard before, which gets it back.
    private weak var keyWindow: NSWindow?
    private var chosen: ((ScreenArea?) -> Void)?
    private var leaving: (any NSObjectProtocol)?

    /// Begins a selection. `chosen` is called once, with the area or with `nil` if the user
    /// cancelled. NativeWarden's windows stay out of sight until `end()`.
    func begin(_ chosen: @escaping (ScreenArea?) -> Void) {
        self.chosen = chosen
        keyWindow = NSApp.keyWindow
        // Ordinary windows and floating panels, not the menu bar's status item.
        let own = NSApp.windows.filter { window in
            window.isVisible && window.level.rawValue < NSWindow.Level.mainMenu.rawValue
        }
        for window in own {
            hidden.append((window, window.alphaValue))
            window.alphaValue = 0
        }
        for screen in NSScreen.screens {
            guard let display = screen.display else { continue }
            let overlay = ScreenAreaWindow(over: screen)
            let view = ScreenAreaView(frame: NSRect(origin: .zero, size: screen.frame.size))
            view.chosen = { [weak self] rect in
                self?.finish(rect.map { ScreenArea(display: display, rect: $0) })
            }
            overlay.contentView = view
            overlay.orderFrontRegardless()
            overlays.append(overlay)
        }
        // The display the pointer is on takes the keyboard, for Escape.
        let pointer = NSEvent.mouseLocation
        (overlays.first { $0.frame.contains(pointer) } ?? overlays.first)?.makeKey()
        leaving = NotificationCenter.default.addObserver(
            forName: NSApplication.didResignActiveNotification, object: nil, queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated { self?.cancel() }
        }
        if overlays.isEmpty {
            finish(nil)
        }
    }

    /// Ends the selection as if the user had pressed Escape.
    func cancel() {
        finish(nil)
    }

    /// Brings NativeWarden's windows back into sight, once the selected area has been captured.
    func end() {
        finish(nil)
        for (window, alpha) in hidden {
            window.alphaValue = alpha
        }
        hidden = []
        keyWindow?.makeKeyAndOrderFront(nil)
    }

    private func finish(_ area: ScreenArea?) {
        guard let chosen else { return }
        self.chosen = nil
        if let leaving {
            NotificationCenter.default.removeObserver(leaving)
        }
        leaving = nil
        for overlay in overlays {
            overlay.close()
        }
        overlays = []
        chosen(area)
    }
}

extension NSScreen {
    /// The display this screen is, as Core Graphics and ScreenCaptureKit know it.
    var display: CGDirectDisplayID? {
        deviceDescription[NSDeviceDescriptionKey("NSScreenNumber")] as? CGDirectDisplayID
    }
}

/// A see-through window that covers one display, above everything else on it.
private final class ScreenAreaWindow: NSWindow {
    init(over screen: NSScreen) {
        super.init(
            contentRect: screen.frame, styleMask: .borderless, backing: .buffered, defer: false)
        setFrame(screen.frame, display: false)
        isOpaque = false
        backgroundColor = .clear
        hasShadow = false
        isReleasedWhenClosed = false
        // Above the menu bar and the Dock, on every Space, and over an app in full screen.
        level = .screenSaver
        collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .stationary, .ignoresCycle]
        acceptsMouseMovedEvents = true
    }

    // A window without a title bar does not take the keyboard unless it says it can.
    override var canBecomeKey: Bool { true }
}

/// Draws the dimmed display and the area being dragged out, and follows the pointer. Its
/// coordinates are the display's, in points from the top left corner.
final class ScreenAreaView: NSView {
    /// Called with the area the user dragged out, or with `nil` on Escape.
    var chosen: ((CGRect?) -> Void)?

    /// Where the drag began, while there is one.
    private var anchor: CGPoint?
    /// The area dragged out so far.
    private(set) var selection: CGRect?
    private let hint = NSVisualEffectView()

    /// The smallest side an area can have, in points. A press that is let go where it began
    /// selects nothing, and the user goes on selecting.
    static let smallest: CGFloat = 8

    override init(frame: NSRect) {
        super.init(frame: frame)
        let words = NSTextField(
            labelWithString: String(localized: "Drag over the QR code. Press Esc to cancel."))
        words.font = .systemFont(ofSize: 15, weight: .medium)
        words.textColor = .white
        words.translatesAutoresizingMaskIntoConstraints = false
        hint.material = .hudWindow
        hint.blendingMode = .behindWindow
        hint.state = .active
        hint.appearance = NSAppearance(named: .vibrantDark)
        hint.wantsLayer = true
        hint.layer?.cornerRadius = 12
        hint.layer?.masksToBounds = true
        hint.translatesAutoresizingMaskIntoConstraints = false
        hint.addSubview(words)
        addSubview(hint)
        NSLayoutConstraint.activate([
            words.leadingAnchor.constraint(equalTo: hint.leadingAnchor, constant: 18),
            words.trailingAnchor.constraint(equalTo: hint.trailingAnchor, constant: -18),
            words.topAnchor.constraint(equalTo: hint.topAnchor, constant: 10),
            words.bottomAnchor.constraint(equalTo: hint.bottomAnchor, constant: -10),
            hint.centerXAnchor.constraint(equalTo: centerXAnchor),
            hint.topAnchor.constraint(equalTo: topAnchor, constant: 96),
        ])
        hint.named("scan.hint")
        addTrackingArea(
            NSTrackingArea(
                rect: .zero, options: [.mouseEnteredAndExited, .activeAlways, .inVisibleRect],
                owner: self))
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view is created programmatically.")
    }

    override var isFlipped: Bool { true }
    override var acceptsFirstResponder: Bool { true }
    // A press on a display whose window does not have the keyboard begins a drag all the same.
    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }

    override func resetCursorRects() {
        addCursorRect(bounds, cursor: .crosshair)
    }

    // The crosshair only shows over the window that has the keyboard, so each display's window
    // takes it as the pointer arrives.
    override func mouseEntered(with event: NSEvent) {
        window?.makeKey()
    }

    override func draw(_ dirtyRect: NSRect) {
        NSColor.black.withAlphaComponent(0.35).setFill()
        bounds.fill()
        guard let selection else { return }
        NSColor.clear.setFill()
        selection.fill(using: .copy)
        NSColor.white.setStroke()
        let edge = NSBezierPath(rect: selection.insetBy(dx: -0.5, dy: -0.5))
        edge.lineWidth = 1
        edge.stroke()
    }

    // MARK: Dragging

    /// Begins dragging out an area at `point`.
    func press(at point: CGPoint) {
        anchor = point
        selection = nil
        hint.isHidden = true
        needsDisplay = true
    }

    /// Stretches the area to `point`, kept within the display.
    func drag(to point: CGPoint) {
        guard let anchor else { return }
        let corner = CGPoint(
            x: min(max(point.x, bounds.minX), bounds.maxX),
            y: min(max(point.y, bounds.minY), bounds.maxY))
        selection = CGRect(
            x: min(anchor.x, corner.x), y: min(anchor.y, corner.y),
            width: abs(corner.x - anchor.x), height: abs(corner.y - anchor.y))
        needsDisplay = true
    }

    /// Ends the drag. An area large enough to hold a code is the one chosen; anything smaller
    /// was a slip, and the user goes on selecting.
    func release() {
        defer { needsDisplay = true }
        anchor = nil
        // Whole points, so that the picture has whole pixels at its edges.
        guard let area = selection?.integral,
            area.width >= Self.smallest, area.height >= Self.smallest
        else {
            selection = nil
            hint.isHidden = false
            return
        }
        chosen?(area)
    }

    override func mouseDown(with event: NSEvent) {
        press(at: convert(event.locationInWindow, from: nil))
    }

    override func mouseDragged(with event: NSEvent) {
        drag(to: convert(event.locationInWindow, from: nil))
    }

    override func mouseUp(with event: NSEvent) {
        release()
    }

    override func keyDown(with event: NSEvent) {
        // Escape.
        if event.keyCode == 53 {
            chosen?(nil)
        } else {
            super.keyDown(with: event)
        }
    }

    override func cancelOperation(_ sender: Any?) {
        chosen?(nil)
    }
}
