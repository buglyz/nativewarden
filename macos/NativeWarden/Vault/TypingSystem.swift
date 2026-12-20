import AppKit
import ApplicationServices
import Carbon.HIToolbox

/// The frontmost application and its focused window when the auto-type shortcut was pressed.
struct TypingFront: Equatable, Sendable {
    /// Process ID of the frontmost app.
    let app: pid_t
    /// Localized display name of the app.
    let name: String
    /// Path to the app's executable, if available.
    let program: String?
    /// Title of the focused window, or `nil` if unavailable or Accessibility permission is not
    /// granted.
    let windowTitle: String?
    /// Screen frame of the focused window in Accessibility coordinates (origin at top-left of the
    /// main screen, Y downward), or `nil` if unavailable. Used to position the floating panel.
    var windowFrame: CGRect? = nil

    /// Combined window title passed to the core. Because macOS window titles do not include the
    /// app name, we append it (or use the app name alone if the window has no title).
    var title: String {
        Self.title(window: windowTitle, app: name)
    }

    static func title(window: String?, app: String) -> String {
        let window = window?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return window.isEmpty ? app : "\(window) - \(app)"
    }
}

/// Platform interface for auto-type: global hotkeys, Accessibility permissions, frontmost window
/// inspection, and synthesized keyboard events.
///
/// Login matching, prompts, and field selection live in the core. Tests supply a mock
/// implementation so they never register hotkeys, request permissions, or send synthetic input.
@MainActor
protocol TypingSystem: AnyObject {
    /// Whether Accessibility permission is granted in System Settings > Privacy & Security.
    /// Without it, synthetic keystrokes and window titles are blocked by macOS.
    var isTrusted: Bool { get }
    /// Shows the macOS Accessibility permission prompt. Call only in response to a user action.
    func askToBeTrusted()
    /// Opens System Settings to Privacy & Security > Accessibility.
    func showTrustSettings()
    /// Registers a global hotkey, replacing any previous one (or unregisters when `nil`).
    /// `pressed` runs on the main thread. Returns whether registration succeeded.
    func listen(for shortcut: TypingShortcut?, pressed: @escaping @MainActor () -> Void) -> Bool
    /// Registers temporary global hotkeys for individual fields in the auto-type panel, replacing
    /// any previous field hotkeys. Pass an empty dictionary to unregister them. Returns the set
    /// of field indices that registered successfully.
    func listen(
        forFields shortcuts: [Int: TypingShortcut], pressed: @escaping @MainActor (Int) -> Void
    ) -> Set<Int>
    /// Current keyboard layout mapping characters to physical key codes.
    var keyboard: KeyboardLayout { get }
    /// Invoked on the main thread when the active keyboard layout changes so hotkeys can be
    /// re-registered at their new physical positions.
    var keyboardChanged: (@MainActor () -> Void)? { get set }
    /// Returns the frontmost non-self application and focused window, or `nil`.
    func front() -> TypingFront?
    /// Returns the frontmost application other than NativeWarden, without reading its windows.
    func frontApp() -> pid_t?
    /// Screen frame of the currently focused UI element in Accessibility coordinates (origin at
    /// top-left of the main screen, Y downward), or `nil` if unavailable. Used to position the
    /// offered verification code panel.
    func focusedFrame() -> CGRect?
    /// Whether `app` is currently the frontmost application.
    func isInFront(_ app: pid_t) -> Bool
    /// Whether `app` is still running.
    func isRunning(_ app: pid_t) -> Bool
    /// Restores focus to `app` after NativeWarden showed a prompt.
    func bringForward(_ app: pid_t)
    /// Waits for Control, Option, Shift, and Command to be released before calling `then(true)`
    /// on the main thread (immediately if none are held). Prevents typed characters from being
    /// interpreted as shortcuts by the target app. Calls `then(false)` if modifiers remain held
    /// past the timeout.
    func whenModifiersAreUp(_ then: @escaping @MainActor (Bool) -> Void)
    /// Synthesizes keystrokes for UTF-16 `text` into the currently focused field.
    func type(_ text: [UInt16])
    /// Invoked on the main thread when another app activates or terminates.
    var changed: (@MainActor () -> Void)? { get set }
}

extension TypingShortcut {
    /// Physical key code for this shortcut's key on `keyboard`.
    func keyCode(on keyboard: KeyboardLayout) -> Int? {
        keyboard.keyCode(for: key)
    }

    /// Carbon modifier bitmask for `RegisterEventHotKey`.
    var carbonModifiers: Int {
        (control ? controlKey : 0) | (option ? optionKey : 0) | (shift ? shiftKey : 0)
            | (command ? cmdKey : 0)
    }

    /// Creates a shortcut from a key event's physical key code and modifier flags using `keyboard`.
    /// Returns `nil` if the key does not map to a letter or digit; modifier validity is checked by
    /// the core.
    init?(keyCode: Int, flags: NSEvent.ModifierFlags, on keyboard: KeyboardLayout) {
        guard let key = keyboard.character(for: keyCode) else { return nil }
        self.init(
            control: flags.contains(.control), option: flags.contains(.option),
            shift: flags.contains(.shift), command: flags.contains(.command), key: key)
    }
}

/// Carbon hotkey signature ("NWty") and IDs for the main trigger and per-field shortcuts.
private let hotKeySignature: OSType = 0x4E57_7479
private let mainHotKey: UInt32 = 1
private let firstFieldHotKey: UInt32 = 100

/// Live `TypingSystem` implementation using Carbon hotkeys, Accessibility APIs, and CGEvents.
///
/// All system interactions are no-ops while running as an XCTest host so tests can never affect
/// the user's desktop. A build without `NW_AUTOTYPE` (the Mac App Store's) has no Accessibility
/// or key-posting code at all: it is never trusted, reads no other app, and types nothing, while
/// its hotkeys and the frontmost app still serve the code panel.
@MainActor
final class SystemTyping: TypingSystem {
    var changed: (@MainActor () -> Void)?
    var keyboardChanged: (@MainActor () -> Void)?

    private var hotKey: EventHotKeyRef?
    private var fieldHotKeys: [EventHotKeyRef] = []
    private var handler: EventHandlerRef?
    private var pressed: (@MainActor () -> Void)?
    private var fieldPressed: (@MainActor (Int) -> Void)?
    private var isWatching = false
    /// Keyboard layout active when shortcuts were last registered.
    private var listenedOn: KeyboardLayout?
    /// Callbacks queued while waiting for modifier keys to be released.
    private var waiting: [@MainActor (Bool) -> Void] = []

    /// Maximum wait time and poll interval for modifier key release.
    private static let longestHeld: TimeInterval = 3
    private static let looksEvery: TimeInterval = 0.02

    var isTrusted: Bool {
        #if NW_AUTOTYPE
            guard !isHostingTests else { return false }
            return AXIsProcessTrusted()
        #else
            return false
        #endif
    }

    func askToBeTrusted() {
        #if NW_AUTOTYPE
            guard !isHostingTests else { return }
            // Prompt the user via the system Accessibility dialog if not yet trusted.
            let asking = ["AXTrustedCheckOptionPrompt": true] as CFDictionary
            _ = AXIsProcessTrustedWithOptions(asking)
        #endif
    }

    func showTrustSettings() {
        #if NW_AUTOTYPE
            guard !isHostingTests,
                let place = URL(
                    string:
                        "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"
                )
            else { return }
            NSWorkspace.shared.open(place)
        #endif
    }

    func listen(for shortcut: TypingShortcut?, pressed: @escaping @MainActor () -> Void) -> Bool {
        guard !isHostingTests else { return false }
        if let hotKey {
            UnregisterEventHotKey(hotKey)
            self.hotKey = nil
        }
        self.pressed = pressed
        watch()
        guard let shortcut else {
            // Clear the tracked layout once no hotkeys remain registered.
            if fieldHotKeys.isEmpty {
                listenedOn = nil
            }
            return false
        }
        let keyboard = self.keyboard
        listenedOn = keyboard
        guard let keyCode = shortcut.keyCode(on: keyboard), handles() else { return false }
        let name = EventHotKeyID(signature: hotKeySignature, id: mainHotKey)
        let status = RegisterEventHotKey(
            UInt32(keyCode), UInt32(shortcut.carbonModifiers), name, GetApplicationEventTarget(),
            0, &hotKey)
        return status == noErr && hotKey != nil
    }

    func listen(
        forFields shortcuts: [Int: TypingShortcut], pressed: @escaping @MainActor (Int) -> Void
    ) -> Set<Int> {
        guard !isHostingTests else { return [] }
        for hotKey in fieldHotKeys {
            UnregisterEventHotKey(hotKey)
        }
        fieldHotKeys = []
        fieldPressed = shortcuts.isEmpty ? nil : pressed
        guard !shortcuts.isEmpty, handles() else { return [] }
        watch()
        let keyboard = self.keyboard
        listenedOn = keyboard
        var given: Set<Int> = []
        for (field, shortcut) in shortcuts.sorted(by: { $0.key < $1.key }) {
            guard field >= 0, let keyCode = shortcut.keyCode(on: keyboard) else { continue }
            var hotKey: EventHotKeyRef?
            let name = EventHotKeyID(
                signature: hotKeySignature, id: firstFieldHotKey + UInt32(field))
            let status = RegisterEventHotKey(
                UInt32(keyCode), UInt32(shortcut.carbonModifiers), name,
                GetApplicationEventTarget(), 0, &hotKey)
            if status == noErr, let hotKey {
                fieldHotKeys.append(hotKey)
                given.insert(field)
            }
        }
        return given
    }

    /// Installs the Carbon hotkey event handler if needed and returns whether it is installed.
    private func handles() -> Bool {
        guard handler == nil else { return true }
        var kind = EventTypeSpec(
            eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyPressed))
        // Carbon invokes this callback on the main event loop; `self` lives for the lifetime of
        // the app.
        let status = InstallEventHandler(
            GetApplicationEventTarget(),
            { _, event, context in
                guard let event, let context else { return OSStatus(eventNotHandledErr) }
                var name = EventHotKeyID()
                let status = GetEventParameter(
                    event, EventParamName(kEventParamDirectObject),
                    EventParamType(typeEventHotKeyID), nil, MemoryLayout<EventHotKeyID>.size,
                    nil, &name)
                guard status == noErr, name.signature == hotKeySignature else {
                    return OSStatus(eventNotHandledErr)
                }
                let which = name.id
                let typing = Unmanaged<SystemTyping>.fromOpaque(context).takeUnretainedValue()
                MainActor.assumeIsolated {
                    typing.hotKeyPressed(which)
                }
                return noErr
            }, 1, &kind, Unmanaged.passUnretained(self).toOpaque(), &handler)
        return status == noErr && handler != nil
    }

    private func hotKeyPressed(_ which: UInt32) {
        if which == mainHotKey {
            pressed?()
        } else if which >= firstFieldHotKey {
            fieldPressed?(Int(which - firstFieldHotKey))
        }
    }

    var keyboard: KeyboardLayout {
        KeyboardLayout.current()
    }

    /// Starts observing app activation/termination and keyboard layout changes.
    private func watch() {
        guard !isWatching else { return }
        isWatching = true
        let center = NSWorkspace.shared.notificationCenter
        for name in [
            NSWorkspace.didActivateApplicationNotification,
            NSWorkspace.didTerminateApplicationNotification,
        ] {
            center.addObserver(self, selector: #selector(appsChanged), name: name, object: nil)
        }
        // System-wide notification fired when the active keyboard input source changes.
        DistributedNotificationCenter.default().addObserver(
            self, selector: #selector(inputSourceChanged),
            name: Notification.Name(kTISNotifySelectedKeyboardInputSourceChanged as String),
            object: nil)
    }

    @objc private func appsChanged() {
        changed?()
    }

    /// Notifies `keyboardChanged` only when the physical letter/digit key mapping actually differs
    /// from the layout used when shortcuts were registered.
    @objc private func inputSourceChanged() {
        guard let listenedOn, keyboard != listenedOn else { return }
        keyboardChanged?()
    }

    func frontApp() -> pid_t? {
        guard !isHostingTests,
            let app = NSWorkspace.shared.frontmostApplication?.processIdentifier,
            app != ProcessInfo.processInfo.processIdentifier
        else { return nil }
        return app
    }

    func front() -> TypingFront? {
        guard !isHostingTests, let app = NSWorkspace.shared.frontmostApplication,
            app.processIdentifier != ProcessInfo.processInfo.processIdentifier
        else { return nil }
        let window = Self.window(of: app.processIdentifier)
        return TypingFront(
            app: app.processIdentifier,
            name: app.localizedName ?? app.executableURL?.lastPathComponent ?? "",
            program: app.executableURL?.path, windowTitle: window.title,
            windowFrame: window.frame)
    }

    /// Queries the focused window's title and frame via Accessibility, with a short timeout to
    /// avoid stalling on unresponsive apps.
    private static func window(of app: pid_t) -> (title: String?, frame: CGRect?) {
        #if NW_AUTOTYPE
            return focusedWindow(of: app)
        #else
            return (nil, nil)
        #endif
    }

    #if NW_AUTOTYPE
    private static func focusedWindow(of app: pid_t) -> (title: String?, frame: CGRect?) {
        guard AXIsProcessTrusted() else { return (nil, nil) }
        let element = AXUIElementCreateApplication(app)
        AXUIElementSetMessagingTimeout(element, 0.5)
        var window: CFTypeRef?
        guard
            AXUIElementCopyAttributeValue(element, kAXFocusedWindowAttribute as CFString, &window)
                == .success,
            let window, CFGetTypeID(window) == AXUIElementGetTypeID()
        else { return (nil, nil) }
        // Type verified via CFGetTypeID above.
        let focused = window as! AXUIElement
        var title: CFTypeRef?
        let hasTitle =
            AXUIElementCopyAttributeValue(focused, kAXTitleAttribute as CFString, &title)
            == .success
        return (hasTitle ? title as? String : nil, frame(of: focused))
    }
    #endif

    func focusedFrame() -> CGRect? {
        #if NW_AUTOTYPE
            return Self.focusedElementFrame()
        #else
            return nil
        #endif
    }

    #if NW_AUTOTYPE
    private static func focusedElementFrame() -> CGRect? {
        guard !isHostingTests, AXIsProcessTrusted() else { return nil }
        let everything = AXUIElementCreateSystemWide()
        // Use a short timeout to avoid stalling on unresponsive apps.
        AXUIElementSetMessagingTimeout(everything, 0.3)
        var focused: CFTypeRef?
        guard
            AXUIElementCopyAttributeValue(
                everything, kAXFocusedUIElementAttribute as CFString, &focused) == .success,
            let focused, CFGetTypeID(focused) == AXUIElementGetTypeID()
        else { return nil }
        // Type verified via CFGetTypeID above.
        return frame(of: focused as! AXUIElement)
    }

    /// Reads an `AXUIElement`'s position and size attributes into a `CGRect`.
    private static func frame(of window: AXUIElement) -> CGRect? {
        var position: CFTypeRef?
        var size: CFTypeRef?
        guard
            AXUIElementCopyAttributeValue(window, kAXPositionAttribute as CFString, &position)
                == .success,
            AXUIElementCopyAttributeValue(window, kAXSizeAttribute as CFString, &size) == .success,
            let position, let size,
            CFGetTypeID(position) == AXValueGetTypeID(), CFGetTypeID(size) == AXValueGetTypeID()
        else { return nil }
        var origin = CGPoint.zero
        var extent = CGSize.zero
        // Types verified via CFGetTypeID above.
        guard AXValueGetValue(position as! AXValue, .cgPoint, &origin),
            AXValueGetValue(size as! AXValue, .cgSize, &extent),
            extent.width > 0, extent.height > 0
        else { return nil }
        return CGRect(origin: origin, size: extent)
    }
    #endif

    func isInFront(_ app: pid_t) -> Bool {
        guard !isHostingTests else { return false }
        return NSWorkspace.shared.frontmostApplication?.processIdentifier == app
    }

    func isRunning(_ app: pid_t) -> Bool {
        guard !isHostingTests else { return false }
        return NSRunningApplication(processIdentifier: app).map { !$0.isTerminated } ?? false
    }

    func bringForward(_ app: pid_t) {
        guard !isHostingTests else { return }
        NSRunningApplication(processIdentifier: app)?.activate(options: [])
    }

    func whenModifiersAreUp(_ then: @escaping @MainActor (Bool) -> Void) {
        guard !isHostingTests else {
            then(false)
            return
        }
        // Preserve FIFO order if a poll loop is already running.
        guard waiting.isEmpty else {
            waiting.append(then)
            return
        }
        guard Self.modifiersAreDown else {
            then(true)
            return
        }
        waiting.append(then)
        look(until: Date().addingTimeInterval(Self.longestHeld))
    }

    /// Whether any hardware modifier key (Control, Option, Shift, Command) is currently pressed.
    private static var modifiersAreDown: Bool {
        let held = CGEventSource.flagsState(.hidSystemState)
        return !held.isDisjoint(with: [.maskControl, .maskAlternate, .maskShift, .maskCommand])
    }

    /// Polls hardware modifier state until all modifiers are released or `deadline` expires, then
    /// notifies all queued callbacks.
    private func look(until deadline: Date) {
        let areUp = !Self.modifiersAreDown
        guard areUp || Date() >= deadline else {
            let timer = Timer(timeInterval: Self.looksEvery, repeats: false) { [weak self] _ in
                MainActor.assumeIsolated {
                    self?.look(until: deadline)
                }
            }
            // Schedule in `.common` modes so polling continues while menus or sheets are active.
            RunLoop.main.add(timer, forMode: .common)
            return
        }
        let waited = waiting
        waiting = []
        for then in waited {
            then(areUp)
        }
    }

    func type(_ text: [UInt16]) {
        #if NW_AUTOTYPE
            post(text)
        #endif
    }

    #if NW_AUTOTYPE
    private func post(_ text: [UInt16]) {
        guard !isHostingTests, !text.isEmpty else { return }
        let source = CGEventSource(stateID: .combinedSessionState)
        // Post one character (or UTF-16 surrogate pair) per key-down/key-up pair; some apps only
        // read the first character if multiple characters are attached to a single CGEvent.
        var at = 0
        while at < text.count {
            let isPair = UTF16.isLeadSurrogate(text[at]) && at + 1 < text.count
            let length = isPair ? 2 : 1
            text[at..<(at + length)].withUnsafeBufferPointer { units in
                for isDown in [true, false] {
                    guard
                        let event = CGEvent(
                            keyboardEventSource: source, virtualKey: 0, keyDown: isDown)
                    else { continue }
                    // Clear modifier flags so physical modifier state cannot affect typed input.
                    event.flags = []
                    event.keyboardSetUnicodeString(
                        stringLength: units.count, unicodeString: units.baseAddress)
                    event.post(tap: .cghidEventTap)
                }
            }
            at += length
            // Brief delay so the target app processes each character in order.
            usleep(1_500)
        }
    }
    #endif
}
