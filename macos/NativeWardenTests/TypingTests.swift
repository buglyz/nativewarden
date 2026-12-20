import AppKit
import Carbon.HIToolbox
import XCTest

@testable import NativeWarden

/// Tests for Auto-Type (global hotkey, login chooser, floating typing panel, Settings),
/// the post-fill verification code panel, and the browser save-login prompt panel.
///
/// System hotkeys, Accessibility APIs, and keystroke injection are faked via `FakeTyping`,
/// so tests never register real shortcuts, prompt for permissions, or emit real keystrokes.
@MainActor
final class TypingTests: XCTestCase {
    private var core: Core!
    private var system: FakeTyping!
    private var controller: TypingController!
    /// Number of times the controller requested bringing the main window to its lock screen.
    private var lockScreensShown = 0
    /// Isolated test pasteboard (never touches the user's general pasteboard).
    private var pasteboard: NSPasteboard!
    /// Temporary AutoFill IPC socket used by tests that simulate filling a login.
    private var socket: URL?

    private func clipboard() -> Clipboard {
        pasteboard = NSPasteboard(name: NSPasteboard.Name("nativewarden-tests-\(UUID().uuidString)"))
        return Clipboard(pasteboard: pasteboard, clearsAfter: nil)
    }

    private let terminal = TypingFront(
        app: 4242, name: "Terminal",
        program: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
        windowTitle: "ssh example")
    private let other = TypingFront(app: 77, name: "Notes", program: nil, windowTitle: nil)

    /// Opens a test vault with AutoFill login fixtures, enables Auto-Type, and sets Terminal
    /// as the simulated frontmost app.
    private func open() throws {
        core = try makeUnlockedCore(in: self, withFillLogins: true)
        system = FakeTyping()
        lockScreensShown = 0
        controller = TypingController(core: core, system: system, clipboard: clipboard()) {
            [weak self] in
            self?.lockScreensShown += 1
        }
        // Provide a deterministic pointer position instead of querying the real mouse cursor.
        controller.pointer = { CGPoint(x: 400, y: 300) }
        core.set(.autotype, to: 1)
        system.bring(terminal)
    }

    override func tearDown() async throws {
        controller?.chooser.window.close()
        controller?.panel.window.close()
        controller?.codePanel.window.close()
        controller?.savePanel.window.close()
        controller = nil
        system = nil
        pasteboard?.releaseGlobally()
        pasteboard = nil
        if let socket {
            try? FileManager.default.removeItem(at: socket)
        }
        socket = nil
        core = nil
    }

    /// Simulates an AutoFill password fill over the IPC socket so the core offers the
    /// login's TOTP verification code.
    private func fillIn(_ record: String = FillLogins.example) throws {
        if socket == nil {
            let socket = FileManager.default.temporaryDirectory
                .appendingPathComponent("nwt-\(UUID().uuidString.prefix(8)).sock")
            self.socket = socket
            XCTAssertTrue(core.serveFills(at: socket, allowing: nil))
            waitUntil("AutoFill socket is listening") { FileManager.default.fileExists(atPath: socket.path) }
        }
        let filler = try XCTUnwrap(Filler(socket: try XCTUnwrap(socket).path, peers: nil))
        let before = core.snapshot.code?.offer ?? 0
        Task { _ = await filler.credential(id: record, wanted: .password) }
        waitUntil("verification code offered") { (self.core.snapshot.code?.offer ?? 0) > before }
    }

    private func offered<View: NSView>(_ name: String, as type: View.Type = View.self) -> View? {
        find(name, in: controller.codePanel.window, as: type)
    }

    private func isCode(_ text: String?) -> Bool {
        text?.count == 6 && text?.allSatisfy(\.isNumber) == true
    }

    private func find<View: NSView>(_ name: String, in window: NSWindow, as type: View.Type) -> View? {
        func search(_ view: NSView) -> View? {
            if view.isHidden { return nil }
            if view.identifier?.rawValue == name, let match = view as? View { return match }
            for subview in view.subviews {
                if let match = search(subview) { return match }
            }
            return nil
        }
        return window.contentView.flatMap(search)
    }

    private func asked<View: NSView>(_ name: String, as type: View.Type = View.self) -> View? {
        find(name, in: controller.chooser.window, as: type)
    }

    private func listed<View: NSView>(_ name: String, as type: View.Type = View.self) -> View? {
        find(name, in: controller.panel.window, as: type)
    }

    private var stage: Typing.Stage? { core.snapshot.typing?.stage }

    /// Types a search query into the Auto-Type chooser's search field.
    private func look(for text: String) throws {
        let field = try XCTUnwrap(asked("typing.search", as: NSSearchField.self))
        field.stringValue = text
        _ = field.sendAction(field.action, to: field.target)
    }

    /// Triggers the Auto-Type shortcut, searches for `text`, and selects the first match.
    private func choose(lookingFor text: String) throws {
        system.press()
        XCTAssertEqual(stage, .choose)
        try look(for: text)
        try XCTUnwrap(asked("typing.choose", as: NSButton.self)).performClick(nil)
    }

    // MARK: Global shortcut

    func testTheShortcutIsListenedForWhileTheSettingsSaySoAndIsTheOneTheyHave() throws {
        core = try makeUnlockedCore(in: self, withFillLogins: true)
        system = FakeTyping()
        controller = TypingController(core: core, system: system, clipboard: clipboard()) {}
        let usual = TypingShortcut(control: true, option: true, key: "B")

        // Auto-Type is disabled by default: no global hotkey is registered.
        XCTAssertEqual(system.shortcuts.last, .some(nil))
        XCTAssertNil(controller.listens)
        system.bring(terminal)
        system.press()
        XCTAssertNil(core.snapshot.typing)

        // Enabling Auto-Type registers the default shortcut (`⌃⌥B`).
        core.set(.autotype, to: 1)
        XCTAssertEqual(core.typingShortcut, usual)
        XCTAssertEqual(system.shortcuts.last, .some(usual))
        XCTAssertEqual(controller.listens, true)
        // Changing unrelated settings should not re-register the global hotkey.
        let asked = system.shortcuts.count
        core.set(.websiteIcons, to: 0)
        XCTAssertEqual(system.shortcuts.count, asked)

        // Updating the shortcut re-registers immediately.
        let chosen = TypingShortcut(shift: true, command: true, key: "7")
        core.setTypingShortcut(chosen)
        XCTAssertEqual(core.typingShortcut, chosen)
        XCTAssertEqual(system.shortcuts.last, .some(chosen))
        // Shortcuts without a valid modifier combination are rejected by the core.
        core.setTypingShortcut(TypingShortcut(key: "K"))
        XCTAssertEqual(core.snapshot.problem?.kind, .invalidInput)
        XCTAssertEqual(core.typingShortcut, chosen)

        // Reflect registration failure if macOS refuses the hotkey (e.g., conflict).
        system.givesShortcut = false
        core.setTypingShortcut(usual)
        XCTAssertEqual(controller.listens, false)
        system.givesShortcut = true
        controller.listen()
        XCTAssertEqual(controller.listens, true)

        // Turning the shortcut off unregisters it while Auto-Type stays on; turning it on again
        // registers it again.
        core.set(.autotypeByShortcut, to: 0)
        XCTAssertEqual(core.setting(.autotype).value, 1)
        XCTAssertFalse(core.usesTypingShortcut)
        XCTAssertEqual(system.shortcuts.last, .some(nil))
        XCTAssertNil(controller.listens)
        system.press()
        XCTAssertNil(core.snapshot.typing)
        core.set(.autotypeByShortcut, to: 1)
        XCTAssertEqual(system.shortcuts.last, .some(usual))
        XCTAssertEqual(controller.listens, true)

        // Disabling Auto-Type unregisters the global hotkey.
        core.set(.autotype, to: 0)
        XCTAssertEqual(system.shortcuts.last, .some(nil))
        XCTAssertNil(controller.listens)
        // Turning Auto-Type on again turns its shortcut on with it.
        core.set(.autotypeByShortcut, to: 0)
        core.set(.autotype, to: 1)
        XCTAssertEqual(core.setting(.autotypeByShortcut).value, 1)
        XCTAssertEqual(system.shortcuts.last, .some(usual))
    }

    func testAShortcutIsItsKeyAndTheKeysHeldWithItAsTheCoreAndTheSystemCountThem() {
        let usual = TypingShortcut(control: true, option: true, key: "B")
        // Core encoding: ASCII key in the low byte, modifier flags in bits 8–11.
        XCTAssertEqual(usual.number, 0x100 | 0x200 | UInt32(UInt8(ascii: "B")))
        XCTAssertEqual(TypingShortcut(number: usual.number), usual)
        let all = TypingShortcut(control: true, option: true, shift: true, command: true, key: "9")
        XCTAssertEqual(all.number, 0xF00 | UInt32(UInt8(ascii: "9")))
        XCTAssertEqual(TypingShortcut(number: all.number), all)

        // Carbon virtual key codes and modifier masks on a US ANSI layout.
        let american = KeyboardLayout.american
        XCTAssertEqual(usual.keyCode(on: american), kVK_ANSI_B)
        XCTAssertEqual(usual.carbonModifiers, controlKey | optionKey)
        XCTAssertEqual(all.keyCode(on: american), kVK_ANSI_9)
        XCTAssertEqual(all.carbonModifiers, controlKey | optionKey | shiftKey | cmdKey)
        XCTAssertEqual(TypingShortcut(key: "A").keyCode(on: american), kVK_ANSI_A)
        XCTAssertEqual(TypingShortcut(key: "Z").keyCode(on: american), kVK_ANSI_Z)
        XCTAssertEqual(TypingShortcut(key: "0").keyCode(on: american), kVK_ANSI_0)
        XCTAssertNil(TypingShortcut(key: "-").keyCode(on: american))
        // All 36 alphanumeric characters map to distinct key codes.
        XCTAssertEqual(american.keyCodes.count, 36)
        XCTAssertEqual(Set(american.keyCodes.values).count, 36)

        // Round-trip from an NSEvent key code and modifier flags.
        XCTAssertEqual(
            TypingShortcut(keyCode: kVK_ANSI_K, flags: [.control, .shift], on: american),
            TypingShortcut(control: true, shift: true, key: "K"))
        XCTAssertNil(TypingShortcut(keyCode: kVK_Return, flags: [.command], on: american))

        // Human-readable macOS shortcut notation.
        XCTAssertEqual(usual.written, "⌃⌥B")
        XCTAssertEqual(usual.held, "⌃⌥")
        XCTAssertEqual(all.written, "⌃⌥⇧⌘9")
    }

    /// Simulated French AZERTY layout: A/Q and Z/W swapped, M on the ANSI semicolon key,
    /// and digits on the number row requiring Shift.
    private static let french = KeyboardLayout.reading { key, withShift in
        switch key {
        case kVK_ANSI_A: return "Q"
        case kVK_ANSI_Q: return "A"
        case kVK_ANSI_Z: return "W"
        case kVK_ANSI_W: return "Z"
        case kVK_ANSI_Semicolon: return "M"
        case kVK_ANSI_M: return withShift ? "?" : ","
        default:
            guard let character = KeyboardLayout.american.character(for: key) else { return nil }
            if character.isNumber {
                return withShift ? character : "&"
            }
            return character
        }
    }

    func testTheKeyForALetterIsWhereTheKeyboardHasIt() throws {
        // Letters map to their physical key on the active layout (not US ANSI positions).
        let french = Self.french
        XCTAssertEqual(french.keyCode(for: "A"), kVK_ANSI_Q)
        XCTAssertEqual(french.keyCode(for: "Q"), kVK_ANSI_A)
        XCTAssertEqual(french.keyCode(for: "Z"), kVK_ANSI_W)
        XCTAssertEqual(french.keyCode(for: "W"), kVK_ANSI_Z)
        XCTAssertEqual(french.keyCode(for: "M"), kVK_ANSI_Semicolon)
        XCTAssertEqual(french.keyCode(for: "B"), kVK_ANSI_B)
        // Digits requiring Shift still resolve to their printed number-row keys.
        XCTAssertEqual(french.keyCode(for: "1"), kVK_ANSI_1)
        XCTAssertEqual(french.keyCode(for: "0"), kVK_ANSI_0)
        // Reverse lookup maps physical keys back to characters (and nil for non-alphanumeric keys).
        XCTAssertEqual(french.character(for: kVK_ANSI_Q), "A")
        XCTAssertEqual(french.character(for: kVK_ANSI_Semicolon), "M")
        XCTAssertEqual(french.character(for: kVK_ANSI_1), "1")
        XCTAssertNil(french.character(for: kVK_ANSI_M))
        XCTAssertNil(french.character(for: kVK_Return))
        XCTAssertNil(french.keyCode(for: "-"))
        XCTAssertEqual(
            TypingShortcut(control: true, option: true, key: "A").keyCode(on: french), kVK_ANSI_Q)
        XCTAssertEqual(
            TypingShortcut(keyCode: kVK_ANSI_Q, flags: [.control, .option], on: french),
            TypingShortcut(control: true, option: true, key: "A"))
        XCTAssertNil(TypingShortcut(keyCode: kVK_ANSI_M, flags: [.control, .option], on: french))

        // Fall back to US ANSI mappings when a layout omits characters or cannot be read.
        XCTAssertEqual(KeyboardLayout.reading { _, _ in nil }, .american)
        let withoutDigits = KeyboardLayout.reading { key, _ in
            KeyboardLayout.american.character(for: key).flatMap { $0.isNumber ? nil : $0 }
        }
        XCTAssertEqual(withoutDigits, .american)
        // If two keys produce the same character, prefer the US ANSI key position.
        let twice = KeyboardLayout.reading { key, _ in
            key == kVK_ANSI_Grave ? "B" : KeyboardLayout.american.character(for: key)
        }
        XCTAssertEqual(twice.keyCode(for: "B"), kVK_ANSI_B)

        // Verify against macOS's built-in French input source (read-only; does not switch layouts).
        let wanted = [kTISPropertyInputSourceID as String: "com.apple.keylayout.French"]
        if let sources = TISCreateInputSourceList(wanted as CFDictionary, true)?
            .takeRetainedValue() as? [TISInputSource], let source = sources.first
        {
            XCTAssertEqual(KeyboardLayout.reading(source), french)
        }

        // Every layout must provide a complete, bijective mapping for all 36 characters.
        for keyboard in [french, .american, KeyboardLayout.current()] {
            XCTAssertEqual(keyboard.keyCodes.count, 36)
            XCTAssertEqual(Set(keyboard.keyCodes.values).count, 36)
            for character in KeyboardLayout.characters {
                let key = try XCTUnwrap(keyboard.keyCode(for: character), "\(character)")
                XCTAssertEqual(keyboard.character(for: key), character)
                XCTAssertTrue(KeyboardLayout.keys.contains(key), "\(character) mapped to unexpected key \(key)")
            }
        }
    }

    func testTheRecorderTakesTheLetterTheKeyboardHasOnTheKeyThatWasPressed() throws {
        let field = ShortcutField()
        var recorded: [TypingShortcut] = []
        field.onRecorded = { recorded.append($0) }
        field.keyboard = { Self.french }
        func press(_ key: Int, _ held: NSEvent.ModifierFlags) throws -> NSEvent {
            try XCTUnwrap(
                NSEvent.keyEvent(
                    with: .keyDown, location: .zero, modifierFlags: held, timestamp: 0,
                    windowNumber: 0, context: nil, characters: "",
                    charactersIgnoringModifiers: "", isARepeat: false, keyCode: UInt16(key)))
        }
        // Pressing the ANSI Q key on French AZERTY records "A".
        field.startRecording()
        XCTAssertTrue(field.take(try press(kVK_ANSI_Q, [.control, .option])))
        XCTAssertEqual(recorded, [TypingShortcut(control: true, option: true, key: "A")])
        // Pressing a number-row key on French AZERTY records its digit even without Shift.
        field.startRecording()
        XCTAssertTrue(field.take(try press(kVK_ANSI_7, [.option, .command])))
        XCTAssertEqual(recorded.last, TypingShortcut(option: true, command: true, key: "7"))
        // Non-alphanumeric keys (like ANSI M, which is comma on AZERTY) are ignored while recording.
        field.startRecording()
        XCTAssertFalse(field.take(try press(kVK_ANSI_M, [.control, .option])))
        XCTAssertTrue(field.isRecording)
        XCTAssertEqual(recorded.count, 2)
    }

    func testTheTitleTheCoreIsToldIsTheWindowsWithTheAppsNameAfterIt() {
        XCTAssertEqual(TypingFront.title(window: "Inbox", app: "Mail"), "Inbox - Mail")
        // Fall back to the app name alone when the window title is missing or blank.
        XCTAssertEqual(TypingFront.title(window: nil, app: "Mail"), "Mail")
        XCTAssertEqual(TypingFront.title(window: "", app: "Mail"), "Mail")
        XCTAssertEqual(TypingFront.title(window: "  \n", app: "Mail"), "Mail")
        XCTAssertEqual(terminal.title, "ssh example - Terminal")
        XCTAssertEqual(other.title, "Notes")
    }

    /// Positions the floating typing panel beside the target window (right, then left, then
    /// screen corner fallback), clamped inside the visible frame of the window's display.
    func testThePanelIsPutNextToTheWindowThatIsTypedInto() {
        // Two displays: 1440×900 main display (25 pt menu bar) and 1920×1080 secondary display to its right.
        let first = (
            frame: CGRect(x: 0, y: 0, width: 1440, height: 900),
            visible: CGRect(x: 0, y: 0, width: 1440, height: 875)
        )
        let second = (
            frame: CGRect(x: 1440, y: 0, width: 1920, height: 1080),
            visible: CGRect(x: 1440, y: 0, width: 1920, height: 1055)
        )
        let panel = CGSize(width: 300, height: 200)
        // Target window frames use top-left (CG) coordinates; returned panel corners use bottom-left (AppKit) coordinates.
        let corner = { (window: CGRect?) in
            TypingPanelController.corner(
                for: panel, beside: window, screens: [first, second], main: first)
        }
        // Right of the target window, aligned with its top edge.
        XCTAssertEqual(
            corner(CGRect(x: 100, y: 100, width: 600, height: 400)), CGPoint(x: 710, y: 800))
        // Not enough space on the right: place on the left.
        XCTAssertEqual(
            corner(CGRect(x: 1000, y: 100, width: 420, height: 400)), CGPoint(x: 690, y: 800))
        // No room on either side: fall back to top-right corner below the menu bar.
        XCTAssertEqual(
            corner(CGRect(x: 20, y: 60, width: 1400, height: 700)), CGPoint(x: 1116, y: 851))
        // Target window top under the menu bar: clamp panel below the menu bar.
        XCTAssertEqual(
            corner(CGRect(x: 100, y: 0, width: 600, height: 400)), CGPoint(x: 710, y: 875))
        // Target window near the bottom edge: clamp panel so it stays on screen.
        XCTAssertEqual(
            corner(CGRect(x: 100, y: 800, width: 600, height: 90)), CGPoint(x: 710, y: 200))
        // Target window on the secondary display: position panel on that display.
        XCTAssertEqual(
            corner(CGRect(x: 1600, y: 50, width: 800, height: 600)), CGPoint(x: 2410, y: 850))
        // Unknown target window frame: fall back to the active screen's top-right corner.
        XCTAssertEqual(corner(nil), CGPoint(x: 1116, y: 851))
        XCTAssertEqual(
            TypingPanelController.corner(
                for: panel, beside: nil, screens: [first, second], main: second),
            CGPoint(x: 3036, y: 1031))
        // Return `nil` when no displays are available.
        XCTAssertNil(
            TypingPanelController.corner(
                for: panel, beside: CGRect(x: 0, y: 0, width: 10, height: 10), screens: [],
                main: nil))
    }

    // MARK: Choosing and typing a login

    func testAWindowThereIsNoLoginForAsksWhichAndThatLoginIsTypedOneThingAtATime() throws {
        try open()

        // Pressing the shortcut in Terminal opens the chooser with the combined window title.
        system.press()
        let typing = try XCTUnwrap(core.snapshot.typing)
        XCTAssertEqual(typing.stage, .choose)
        XCTAssertEqual(typing.window, "ssh example - Terminal")
        XCTAssertTrue(controller.chooser.isShown)
        XCTAssertFalse(controller.panel.isShown)
        XCTAssertEqual(
            asked("typing.into", as: NSTextField.self)?.stringValue,
            "Into “ssh example - Terminal”")
        XCTAssertNil(asked("typing.caution", as: NSTextField.self))
        XCTAssertEqual(
            asked("typing.empty", as: NSTextField.self)?.stringValue,
            "No login matches this window. Search for one to auto-type.")
        XCTAssertEqual(asked("typing.choose", as: NSButton.self)?.isEnabled, false)
        XCTAssertNil(asked("typing.password", as: NSSecureTextField.self))
        render(controller.chooser.window, as: "typing-none")

        // Searching finds non-trashed logins anywhere in the vault.
        try look(for: "no such login anywhere")
        XCTAssertEqual(asked("typing.empty", as: NSTextField.self)?.stringValue, "No matching logins found.")
        try look(for: "example")
        let table = try XCTUnwrap(asked("typing.logins", as: NSTableView.self))
        let found = try XCTUnwrap(core.snapshot.typing?.logins.map(\.name))
        XCTAssertTrue(found.contains("Example") && found.contains("Example Admin"), "\(found)")
        XCTAssertFalse(found.contains("Old Example"), "trashed logins should not appear in search")
        XCTAssertEqual(table.numberOfRows, found.count)
        XCTAssertEqual(table.selectedRow, 0)
        XCTAssertNil(asked("typing.empty", as: NSTextField.self))
        render(controller.chooser.window, as: "typing-choose")

        // Up/Down arrow keys navigate the results list from the search field and clamp at ends.
        let search = try XCTUnwrap(asked("typing.search", as: NSSearchField.self))
        let down = #selector(NSResponder.moveDown(_:))
        let up = #selector(NSResponder.moveUp(_:))
        XCTAssertTrue(controller.chooser.control(search, textView: NSTextView(), doCommandBy: down))
        XCTAssertEqual(table.selectedRow, 1)
        XCTAssertTrue(controller.chooser.control(search, textView: NSTextView(), doCommandBy: up))
        XCTAssertTrue(controller.chooser.control(search, textView: NSTextView(), doCommandBy: up))
        XCTAssertEqual(table.selectedRow, 0)
        // Narrow to a single result and choose it.
        try look(for: "example admin")
        XCTAssertEqual(core.snapshot.typing?.logins.map(\.name), ["Example Admin"])
        XCTAssertEqual(table.numberOfRows, 1)
        // NativeWarden is frontmost while the chooser is open.
        system.bring(nil)
        try XCTUnwrap(asked("typing.choose", as: NSButton.self)).performClick(nil)

        // Chooser closes, floating typing panel opens with the login's fields, and Terminal is reactivated.
        XCTAssertEqual(stage, .fields)
        XCTAssertFalse(controller.chooser.isShown)
        XCTAssertTrue(controller.panel.isShown)
        XCTAssertEqual(system.broughtForward, [terminal.app])
        XCTAssertEqual(
            listed("typing.panel.login", as: NSTextField.self)?.stringValue, "Example Admin")
        XCTAssertEqual(listed("typing.field.0.label", as: NSTextField.self)?.stringValue, "Username")
        XCTAssertEqual(listed("typing.field.0.value", as: NSTextField.self)?.stringValue, "admin")
        XCTAssertEqual(listed("typing.field.1.label", as: NSTextField.self)?.stringValue, "Password")
        // Password always displays fixed-length dots so its actual length is not leaked.
        XCTAssertEqual(
            listed("typing.field.1.value", as: NSTextField.self)?.stringValue, "••••••••")
        XCTAssertNil(listed("typing.field.2.type", as: NSButton.self))
        // Floating panel is non-activating so it never steals keyboard focus.
        XCTAssertFalse(controller.panel.window.canBecomeKey)
        XCTAssertFalse(controller.panel.window.canBecomeMain)
        XCTAssertTrue(controller.panel.window.styleMask.contains(.nonactivatingPanel))
        XCTAssertTrue(controller.panel.window.isFloatingPanel)

        // Typing is disabled while the target app is not frontmost.
        let username = try XCTUnwrap(listed("typing.field.0.type", as: NSButton.self))
        let password = try XCTUnwrap(listed("typing.field.1.type", as: NSButton.self))
        XCTAssertFalse(username.isEnabled)
        // Status line prompts the user to click back into Terminal.
        XCTAssertEqual(
            listed("typing.panel.into", as: NSTextField.self)?.stringValue,
            "Click “Terminal” to type there")
        XCTAssertNil(listed("typing.panel.note", as: NSTextField.self))
        controller.panel.onType(1)
        XCTAssertEqual(system.typed, [])
        render(controller.panel.window, as: "typing-panel-waiting")

        // Once Terminal is frontmost, each field button types its value on demand, in any order.
        system.bring(terminal)
        XCTAssertTrue(username.isEnabled)
        XCTAssertEqual(
            listed("typing.panel.into", as: NSTextField.self)?.stringValue,
            "Typing into “Terminal”")
        XCTAssertNil(listed("typing.panel.note", as: NSTextField.self))
        // No "remembered" banner appears unless the user opted to remember the window.
        XCTAssertNil(listed("typing.panel.remembered", as: NSTextField.self))
        render(controller.panel.window, as: "typing-panel")
        password.performClick(nil)
        XCTAssertEqual(system.typed, ["admin-password"])
        username.performClick(nil)
        username.performClick(nil)
        XCTAssertEqual(system.typed, ["admin-password", "admin", "admin"])
        XCTAssertEqual(stage, .fields)

        // Switching to a different app disables the buttons and blocks typing.
        system.bring(other)
        XCTAssertFalse(password.isEnabled)
        controller.panel.onType(1)
        XCTAssertEqual(system.typed.count, 3)

        // Closing the panel ends the Auto-Type session.
        try XCTUnwrap(listed("typing.panel.close", as: NSButton.self)).performClick(nil)
        XCTAssertNil(core.snapshot.typing)
        XCTAssertFalse(controller.panel.isShown)
        controller.panel.onType(0)
        XCTAssertEqual(system.typed.count, 3)
    }

    func testALoginsVerificationCodeIsTypedAsTheOneForTheMoment() throws {
        try open()
        try choose(lookingFor: "me@example.com")
        XCTAssertEqual(stage, .fields)
        XCTAssertEqual(core.snapshot.typing?.fields.map(\.kind), [.username, .password, .code])
        XCTAssertEqual(
            listed("typing.field.2.label", as: NSTextField.self)?.stringValue, "Verification Code")
        XCTAssertEqual(
            listed("typing.field.2.value", as: NSTextField.self)?.stringValue, "••••••••")
        try XCTUnwrap(listed("typing.field.2.type", as: NSButton.self)).performClick(nil)
        let code = try XCTUnwrap(system.typed.last)
        XCTAssertTrue(matches(code, "[0-9]{6}"), code)
        // Matches the current TOTP code generated by the core.
        XCTAssertEqual(code, core.authenticatorCode(itemID: FillLogins.example)?.code)
    }

    func testALoginWithNoUsernameHasOnlyItsPasswordToType() throws {
        try open()
        try choose(lookingFor: "router")
        XCTAssertEqual(core.snapshot.typing?.fields.map(\.kind), [.password])
        XCTAssertEqual(listed("typing.field.0.label", as: NSTextField.self)?.stringValue, "Password")
        XCTAssertNil(listed("typing.field.1.type", as: NSButton.self))
        try XCTUnwrap(listed("typing.field.0.type", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(system.typed, ["router-password"])
    }

    func testALoginThatAsksForTheMasterPasswordIsAskedForItBeforeItIsTyped() throws {
        try open()
        try choose(lookingFor: "guarded")

        // The chooser transitions to the master password prompt before opening the typing panel.
        XCTAssertEqual(stage, .password)
        XCTAssertTrue(controller.chooser.isShown)
        XCTAssertFalse(controller.panel.isShown)
        XCTAssertEqual(
            asked("typing.asks", as: NSTextField.self)?.stringValue,
            "“Guarded” requires your master password before auto-typing.")
        XCTAssertNil(asked("typing.search", as: NSSearchField.self))
        XCTAssertNil(asked("typing.wrong", as: NSTextField.self))
        render(controller.chooser.window, as: "typing-password")

        // Submitting an empty password is a no-op; a wrong password shows an error and clears the field.
        let field = try XCTUnwrap(asked("typing.password", as: NSSecureTextField.self))
        let submit = try XCTUnwrap(asked("typing.submit", as: NSButton.self))
        submit.performClick(nil)
        XCTAssertEqual(core.snapshot.activity, .idle, "empty password should not be submitted")
        field.stringValue = "not the master password"
        submit.performClick(nil)
        wait(for: core, toShow: "wrong master password error") { snapshot in
            snapshot.typing?.wasWrong == true && snapshot.activity == .idle
        }
        XCTAssertEqual(
            asked("typing.wrong", as: NSTextField.self)?.stringValue,
            "Incorrect master password.")
        XCTAssertEqual(field.stringValue, "")
        XCTAssertEqual(stage, .password)

        // Entering the correct master password opens the floating typing panel.
        field.stringValue = try Vector(named: Vector.classic).password
        submit.performClick(nil)
        wait(for: core, toShow: "typing panel after password verification") { $0.typing?.stage == .fields }
        XCTAssertFalse(controller.chooser.isShown)
        XCTAssertTrue(controller.panel.isShown)
        XCTAssertEqual(listed("typing.panel.login", as: NSTextField.self)?.stringValue, "Guarded")
        try XCTUnwrap(listed("typing.field.1.type", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(system.typed, ["guarded-password"])
    }

    func testEscapeAndGoingToAnotherAppTakeTheQuestionAway() throws {
        try open()
        system.press()
        XCTAssertTrue(controller.chooser.isShown)
        // Pressing Escape dismisses the chooser regardless of focused control.
        controller.chooser.window.cancelOperation(nil)
        XCTAssertNil(core.snapshot.typing)
        XCTAssertFalse(controller.chooser.isShown)

        // Clicking Cancel dismisses the chooser and restores focus to the target app.
        system.press()
        system.bring(nil)
        XCTAssertEqual(system.broughtForward, [])
        XCTAssertEqual(asked("typing.cancel", as: NSButton.self)?.title, "Cancel")
        try XCTUnwrap(asked("typing.cancel", as: NSButton.self)).performClick(nil)
        XCTAssertNil(core.snapshot.typing)
        XCTAssertEqual(system.broughtForward, [terminal.app])
        system.bring(terminal)

        // Switching to another app dismisses the chooser without stealing focus back.
        system.press()
        XCTAssertTrue(controller.chooser.isShown)
        system.bring(other)
        NotificationCenter.default.post(
            name: NSApplication.didResignActiveNotification, object: NSApp)
        XCTAssertNil(core.snapshot.typing)
        XCTAssertFalse(controller.chooser.isShown)
        // Leave focus with whichever app the user switched to.
        XCTAssertEqual(system.broughtForward, [terminal.app])
        system.bring(terminal)

        // Pressing the shortcut again starts a new request targeting the new frontmost app.
        system.press()
        let first = try XCTUnwrap(core.snapshot.typing?.request)
        system.bring(other)
        system.press()
        XCTAssertEqual(core.snapshot.typing?.request, first + 1)
        XCTAssertEqual(core.snapshot.typing?.window, "Notes")
        XCTAssertEqual(controller.target?.front, other)
    }

    func testABrowsersWindowIsSaidToBeOneWhereTheLoginIsChosen() throws {
        try open()
        system.bring(
            TypingFront(
                app: 9, name: "Safari",
                program: "/Applications/Safari.app/Contents/MacOS/Safari", windowTitle: "Sign In"))
        system.press()
        XCTAssertEqual(stage, .choose)
        XCTAssertEqual(core.snapshot.typing?.isBrowser, true)
        XCTAssertEqual(
            asked("typing.caution", as: NSTextField.self)?.stringValue,
            "This is a web browser. NativeWarden cannot verify which website is open, so make sure you are on the right page."
        )
        render(controller.chooser.window, as: "typing-browser")
    }

    // MARK: Remembering a login for a window

    func testALoginThatIsChosenCanBeRememberedForTheWindowByWordsOfItsTitle() throws {
        try open()
        // Spy on `onChoose` while still forwarding calls to the controller.
        var chosen: [(id: String, remember: String?)] = []
        let passOn = controller.chooser.onChoose
        controller.chooser.onChoose = { id, remember in
            chosen.append((id, remember))
            passOn(id, remember)
        }

        // Unrelated app-level errors must not leak into the Auto-Type chooser.
        core.setTypingShortcut(TypingShortcut(key: "K"))
        XCTAssertEqual(core.snapshot.problem?.kind, .invalidInput)

        // The core suggests remembering the window by its app name; the checkbox starts
        // unchecked and the text field stays disabled until checked.
        system.press()
        XCTAssertEqual(core.snapshot.problem?.kind, .invalidInput)
        XCTAssertEqual(core.snapshot.typing?.remember, "Terminal")
        var box = try XCTUnwrap(asked("typing.remember", as: NSButton.self))
        var words = try XCTUnwrap(asked("typing.remember.words", as: NSTextField.self))
        XCTAssertEqual(box.title, "Remember this login for windows whose title contains:")
        XCTAssertEqual(box.state, .off)
        XCTAssertEqual(words.stringValue, "Terminal")
        XCTAssertFalse(words.isEnabled)
        XCTAssertNil(asked("typing.problem", as: NSTextField.self))
        render(controller.chooser.window, as: "typing-remember")

        // Choosing while unchecked passes `remember: nil` and shows no status line in the panel.
        try look(for: "router")
        try XCTUnwrap(asked("typing.choose", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(stage, .fields)
        XCTAssertEqual(chosen.last?.id, FillLogins.router)
        XCTAssertNil(chosen.last?.remember)
        XCTAssertNil(core.snapshot.typing?.rememberProblem)
        XCTAssertNil(listed("typing.panel.remembered", as: NSTextField.self))
        try XCTUnwrap(listed("typing.panel.close", as: NSButton.self)).performClick(nil)

        // Reopening resets the checkbox to unchecked with the suggested title text.
        system.press()
        box = try XCTUnwrap(asked("typing.remember", as: NSButton.self))
        words = try XCTUnwrap(asked("typing.remember.words", as: NSTextField.self))
        XCTAssertEqual(box.state, .off)
        XCTAssertEqual(words.stringValue, "Terminal")
        box.performClick(nil)
        XCTAssertEqual(box.state, .on)
        XCTAssertTrue(words.isEnabled)

        // Entering text that does not appear in the current window title is rejected by the
        // core; the chooser stays open with the validation error and preserves the input.
        try look(for: "router")
        words.stringValue = "Remote Desktop"
        try XCTUnwrap(asked("typing.choose", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(chosen.last?.remember, "Remote Desktop")
        XCTAssertEqual(stage, .choose)
        XCTAssertTrue(controller.chooser.isShown)
        XCTAssertFalse(controller.panel.isShown)
        let refused = try XCTUnwrap(core.snapshot.typing?.rememberProblem)
        XCTAssertEqual(refused.kind, .invalidInput)
        XCTAssertNil(core.snapshot.problem, "validation error should be scoped to typing request")
        XCTAssertEqual(
            asked("typing.problem", as: NSTextField.self)?.stringValue,
            "Please check the information you entered.")
        XCTAssertNotNil(refused.detail)
        XCTAssertEqual(
            asked("typing.problemDetail", as: NSTextField.self)?.stringValue, refused.detail)
        XCTAssertEqual(words.stringValue, "Remote Desktop")
        XCTAssertEqual(box.state, .on)
        XCTAssertEqual(system.typed, [])
        render(controller.chooser.window, as: "typing-remember-refused")
        // Blank text is also rejected.
        words.stringValue = "  "
        try XCTUnwrap(asked("typing.choose", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(stage, .choose)
        XCTAssertNotNil(asked("typing.problem", as: NSTextField.self))

        // Valid substring proceeds immediately to the typing panel while saving in the
        // background; with no server running, the panel reports the network error cleanly
        // without blocking typing.
        words.stringValue = "ssh example"
        try XCTUnwrap(asked("typing.choose", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(chosen.last?.id, FillLogins.router)
        XCTAssertEqual(chosen.last?.remember, "ssh example")
        XCTAssertEqual(stage, .fields)
        XCTAssertFalse(controller.chooser.isShown)
        XCTAssertTrue(controller.panel.isShown)
        XCTAssertNotEqual(
            core.snapshot.typing?.rememberProblem?.kind, .invalidInput,
            "prior validation error should be cleared")
        wait(for: core, toShow: "remember-window save result") {
            $0.typing?.rememberProblem != nil || $0.typing?.remembered != nil
        }
        XCTAssertNil(core.snapshot.typing?.remembered)
        let problem = try XCTUnwrap(core.snapshot.typing?.rememberProblem)
        XCTAssertEqual(problem.kind, .network)
        XCTAssertEqual(
            listed("typing.panel.remembered", as: NSTextField.self)?.stringValue,
            "Could not remember for this window: Could not reach the server.")
        XCTAssertEqual(
            listed("typing.panel.remembered.detail", as: NSTextField.self)?.stringValue,
            problem.detail)
        XCTAssertNil(core.snapshot.problem, "remember failure should not set global app error")
        render(controller.panel.window, as: "typing-panel-not-remembered")
        // Typing still works even if saving the window match failed.
        XCTAssertEqual(stage, .fields)
        try XCTUnwrap(listed("typing.field.0.type", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(system.typed, ["router-password"])
    }

    /// End-to-end live test: remembering a login for a window saves the `apptitle://` URI on
    /// the server and auto-selects that login on subsequent presses. Skipped without `NW_TEST_SERVER`.
    func testALoginIsRememberedOnAServerAndIsTheOneForItsWindowFromThenOn() throws {
        let environment = ProcessInfo.processInfo.environment
        guard let server = environment["NW_TEST_SERVER"],
            let email = environment["NW_TEST_TYPING_EMAIL"],
            let password = environment["NW_TEST_TYPING_PASSWORD"]
        else {
            throw XCTSkip("requires a live test server and account; run via macos/live-tests.sh")
        }
        core = try makeCore(in: self)
        system = FakeTyping()
        controller = TypingController(core: core, system: system, clipboard: clipboard()) {}
        core.login(server: server, email: email, password: password)
        wait(for: core, toShow: "vault unlocked", timeout: 60) { snapshot in
            snapshot.screen == .unlocked && snapshot.activity == .idle
        }
        core.set(.autotype, to: 1)
        system.bring(terminal)

        // No login matches Terminal yet; search for GitHub and choose it with Remember checked.
        system.press()
        XCTAssertEqual(stage, .choose)
        XCTAssertEqual(core.snapshot.typing?.logins.map(\.name), [])
        try look(for: "GitHub")
        XCTAssertEqual(core.snapshot.typing?.logins.map(\.name), ["GitHub"])
        let box = try XCTUnwrap(asked("typing.remember", as: NSButton.self))
        box.performClick(nil)
        XCTAssertEqual(asked("typing.remember.words", as: NSTextField.self)?.stringValue, "Terminal")
        try XCTUnwrap(asked("typing.choose", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(stage, .fields)
        XCTAssertNil(asked("typing.problem", as: NSTextField.self))

        // Wait for the server save to finish and confirm the panel displays the status.
        wait(for: core, toShow: "remember-window save complete", timeout: 60) {
            $0.typing?.rememberProblem != nil || $0.typing?.remembered != nil
        }
        XCTAssertNil(core.snapshot.typing?.rememberProblem)
        XCTAssertEqual(core.snapshot.typing?.remembered, "Terminal")
        XCTAssertEqual(
            listed("typing.panel.remembered", as: NSTextField.self)?.stringValue,
            "Remembered for windows with “Terminal” in their title.")
        XCTAssertNil(listed("typing.panel.remembered.detail", as: NSTextField.self))
        XCTAssertNil(core.snapshot.problem)
        try XCTUnwrap(listed("typing.panel.close", as: NSButton.self)).performClick(nil)
        XCTAssertNil(stage)

        // Pressing the shortcut in Terminal again skips the chooser and opens the panel directly.
        system.press()
        XCTAssertEqual(stage, .fields)
        XCTAssertEqual(core.snapshot.typing?.login, "GitHub")
        XCTAssertFalse(controller.chooser.isShown)
        XCTAssertTrue(controller.panel.isShown)
        XCTAssertNil(listed("typing.panel.remembered", as: NSTextField.self))
    }

    func testNothingIsOfferedToRememberABrowsersWindowBy() throws {
        try open()
        system.bring(
            TypingFront(
                app: 9, name: "Safari",
                program: "/Applications/Safari.app/Contents/MacOS/Safari", windowTitle: "Sign In"))
        system.press()
        XCTAssertEqual(stage, .choose)
        // Browser windows are never matched by title, so the remember controls stay hidden.
        XCTAssertNil(core.snapshot.typing?.remember)
        XCTAssertNil(asked("typing.remember", as: NSButton.self))
        XCTAssertNil(asked("typing.remember.words", as: NSTextField.self))
        var remembered: [String?] = []
        let passOn = controller.chooser.onChoose
        controller.chooser.onChoose = { id, remember in
            remembered.append(remember)
            passOn(id, remember)
        }
        try look(for: "router")
        try XCTUnwrap(asked("typing.choose", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(remembered, [nil])
        XCTAssertEqual(stage, .fields)
        XCTAssertNil(listed("typing.panel.remembered", as: NSTextField.self))
    }

    func testThePanelSaysWhatTheLoginIsRememberedByOnceItHasBeen() throws {
        // Unit-test the panel's remembered/error banner layout directly without a server.
        let panel = TypingPanelController()
        defer { panel.window.close() }
        let field = Typing.Field(kind: .password, label: "", shown: nil)
        func typing(remembered: String?, problem: Problem?) -> Typing {
            Typing(
                request: 1, window: "ssh example - Terminal", stage: .fields, isBrowser: false,
                search: "", logins: [], login: "Router", wasWrong: false, fields: [field],
                remember: nil, remembered: remembered, rememberProblem: problem)
        }
        func said(_ name: String) -> NSTextField? {
            find(name, in: panel.window, as: NSTextField.self)
        }
        panel.show(typing(remembered: nil, problem: nil), app: "Terminal", canType: true)
        XCTAssertNil(said("typing.panel.remembered"))
        let height = panel.window.frame.height
        panel.show(typing(remembered: "Terminal", problem: nil), app: "Terminal", canType: true)
        XCTAssertEqual(
            said("typing.panel.remembered")?.stringValue,
            "Remembered for windows with “Terminal” in their title.")
        XCTAssertNil(said("typing.panel.remembered.detail"))
        // Adding the banner grows the panel height without obscuring field rows.
        XCTAssertGreaterThan(panel.window.frame.height, height)
        XCTAssertNotNil(find("typing.field.0.type", in: panel.window, as: NSButton.self))
        render(panel.window, as: "typing-panel-remembered")
        // On save failure, display both the localized problem headline and core detail.
        panel.show(
            typing(
                remembered: nil,
                problem: Problem(kind: .server, detail: "the server answered 400: no")),
            app: "Terminal", canType: true)
        XCTAssertEqual(
            said("typing.panel.remembered")?.stringValue,
            "Could not remember for this window: The server rejected the request.")
        XCTAssertEqual(
            said("typing.panel.remembered.detail")?.stringValue, "the server answered 400: no")
    }

    // MARK: Floating panel keyboard shortcuts

    func testWhileThePanelIsUpAShortcutTypesEachOfItsRows() throws {
        try open()
        let held = { (key: Character) in TypingShortcut(control: true, option: true, key: key) }
        // Per-row shortcuts are only registered while the floating typing panel is shown.
        system.press()
        XCTAssertEqual(system.listenedForFields, [:])
        XCTAssertFalse(system.press(held("1")))
        system.letGo()

        // Once the panel opens, register shortcuts 1–N using the Auto-Type modifiers.
        try look(for: "me@example.com")
        try XCTUnwrap(asked("typing.choose", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(stage, .fields)
        XCTAssertEqual(core.typingFieldShortcut(0), held("1"))
        XCTAssertEqual(core.typingFieldShortcut(2), held("3"))
        XCTAssertNil(core.typingFieldShortcut(9), "only rows 1–9 receive digit shortcuts")
        XCTAssertEqual(system.listenedForFields, [0: held("1"), 1: held("2"), 2: held("3")])
        // Each row displays its full shortcut in `.secondaryLabelColor` and sets a tooltip.
        for (row, keys) in ["⌃⌥1", "⌃⌥2", "⌃⌥3"].enumerated() {
            let label = try XCTUnwrap(listed("typing.field.\(row).key", as: NSTextField.self))
            XCTAssertEqual(label.stringValue, keys)
            XCTAssertEqual(label.textColor, NSColor.secondaryLabelColor)
            XCTAssertEqual(
                listed("typing.field.\(row).type", as: NSButton.self)?.toolTip, keys)
        }
        render(controller.panel.window, as: "typing-panel-keys")

        // Wait until the user releases modifier keys before typing so modifiers don't
        // corrupt the injected characters.
        XCTAssertTrue(system.press(held("2")))
        XCTAssertEqual(system.typed, [])
        system.letGo()
        XCTAssertEqual(system.typed.count, 1)
        let password = try XCTUnwrap(system.typed.last)
        XCTAssertTrue(system.press(held("1")))
        system.letGo()
        XCTAssertEqual(system.typed, [password, "me@example.com"])
        XCTAssertNotEqual(password, "me@example.com")
        XCTAssertTrue(system.press(held("3")))
        system.letGo()
        XCTAssertEqual(system.typed.last, core.authenticatorCode(itemID: FillLogins.example)?.code)
        // Clicking the button produces the same output as its shortcut.
        try XCTUnwrap(listed("typing.field.1.type", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(system.typed.last, password)
        XCTAssertEqual(system.typed.count, 4)
        // Unregistered shortcuts are ignored.
        XCTAssertFalse(system.press(held("4")))
        XCTAssertFalse(system.press(TypingShortcut(control: true, key: "1")))
        system.letGo()
        XCTAssertEqual(system.typed.count, 4)

        // If modifiers stay held past the timeout, abort without typing.
        XCTAssertTrue(system.press(held("1")))
        system.holdTooLong()
        system.letGo()
        XCTAssertEqual(system.typed.count, 4)

        // Shortcuts only type when the target app is frontmost.
        system.bring(other)
        XCTAssertTrue(system.press(held("1")))
        system.letGo()
        XCTAssertEqual(system.typed.count, 4)
        XCTAssertEqual(
            listed("typing.panel.into", as: NSTextField.self)?.stringValue,
            "Click “Terminal” to type there")
        // Abort if focus switches to another app before modifiers are released.
        system.bring(terminal)
        XCTAssertTrue(system.press(held("1")))
        system.bring(other)
        system.letGo()
        XCTAssertEqual(system.typed.count, 4)
        system.bring(terminal)

        // Closing the panel unregisters all per-row shortcuts.
        try XCTUnwrap(listed("typing.panel.close", as: NSButton.self)).performClick(nil)
        XCTAssertFalse(controller.panel.isShown)
        XCTAssertEqual(system.listenedForFields, [:])
        XCTAssertEqual(system.fieldShortcuts.last, [:])
        XCTAssertFalse(system.press(held("1")))
        system.letGo()
        XCTAssertEqual(system.typed.count, 4)
    }

    func testARowHasNoNumberWhereItsShortcutIsNotToBeHad() throws {
        try open()
        // If macOS refuses a row's shortcut, hide its badge while keeping other rows' badges.
        system.refusedFields = [1]
        try choose(lookingFor: "me@example.com")
        XCTAssertEqual(Set(system.listenedForFields.keys), [0, 2])
        XCTAssertEqual(listed("typing.field.0.key", as: NSTextField.self)?.stringValue, "⌃⌥1")
        XCTAssertNil(listed("typing.field.1.key", as: NSTextField.self))
        XCTAssertEqual(listed("typing.field.2.key", as: NSTextField.self)?.stringValue, "⌃⌥3")
        XCTAssertFalse(system.press(TypingShortcut(control: true, option: true, key: "2")))
        system.letGo()
        XCTAssertEqual(system.typed, [])
        // The row's Type button still works normally.
        try XCTUnwrap(listed("typing.field.1.type", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(system.typed.count, 1)
        try XCTUnwrap(listed("typing.panel.close", as: NSButton.self)).performClick(nil)

        // If all row shortcuts are refused, no row displays a shortcut badge.
        system.refusedFields = [0, 1, 2]
        try choose(lookingFor: "me@example.com")
        XCTAssertEqual(system.listenedForFields, [:])
        for row in 0..<3 {
            XCTAssertNil(listed("typing.field.\(row).key", as: NSTextField.self))
        }
        try XCTUnwrap(listed("typing.panel.close", as: NSButton.self)).performClick(nil)
        system.refusedFields = []

        // If the main shortcut uses a digit (e.g., ⌃⌥2), skip that row's shortcut to avoid conflict.
        let second = TypingShortcut(control: true, option: true, key: "2")
        core.setTypingShortcut(second)
        XCTAssertEqual(system.listenedFor, second)
        try choose(lookingFor: "me@example.com")
        XCTAssertNil(core.typingFieldShortcut(1))
        XCTAssertEqual(
            system.listenedForFields,
            [
                0: TypingShortcut(control: true, option: true, key: "1"),
                2: TypingShortcut(control: true, option: true, key: "3"),
            ])
        XCTAssertNil(listed("typing.field.1.key", as: NSTextField.self))
        XCTAssertEqual(listed("typing.field.0.key", as: NSTextField.self)?.stringValue, "⌃⌥1")
    }

    func testTheShortcutAgainInTheSameWindowPutsThePanelAway() throws {
        try open()
        try choose(lookingFor: "router")
        XCTAssertTrue(controller.panel.isShown)
        XCTAssertFalse(system.listenedForFields.isEmpty)
        let first = try XCTUnwrap(core.snapshot.typing?.request)

        // Pressing the shortcut again in the same window dismisses the panel and clears shortcuts.
        system.press()
        XCTAssertNil(core.snapshot.typing)
        XCTAssertFalse(controller.panel.isShown)
        XCTAssertFalse(controller.chooser.isShown)
        XCTAssertEqual(system.listenedForFields, [:])
        controller.panel.onType(0)
        XCTAssertEqual(system.typed, [])

        // Pressing it again starts a fresh Auto-Type request.
        system.press()
        XCTAssertEqual(stage, .choose)
        XCTAssertTrue(controller.chooser.isShown)
        XCTAssertGreaterThan(try XCTUnwrap(core.snapshot.typing?.request), first)
        try look(for: "router")
        try XCTUnwrap(asked("typing.choose", as: NSButton.self)).performClick(nil)
        XCTAssertTrue(controller.panel.isShown)

        // Pressing the shortcut in a different app replaces the panel with a request for that app.
        system.bring(other)
        system.press()
        XCTAssertEqual(stage, .choose)
        XCTAssertEqual(core.snapshot.typing?.window, "Notes")
        XCTAssertFalse(controller.panel.isShown)
        XCTAssertEqual(system.listenedForFields, [:])
    }

    func testAKeyboardThatIsLaidOutOtherwiseHasTheShortcutsListenedForAnew() throws {
        try open()
        let usual = TypingShortcut(control: true, option: true, key: "B")
        XCTAssertEqual(system.shortcuts.last, .some(usual))
        // Switching keyboard layouts re-registers the global shortcut using the new key codes.
        let asked = system.shortcuts.count
        system.layOut(Self.french)
        XCTAssertEqual(system.shortcuts.count, asked + 1)
        XCTAssertEqual(system.shortcuts.last, .some(usual))
        XCTAssertEqual(controller.listens, true)
        XCTAssertEqual(system.fieldShortcuts.count, 0, "no row shortcuts should register without a panel")

        // While the panel is open, switching layouts also re-registers row shortcuts.
        try choose(lookingFor: "me@example.com")
        let rows = system.listenedForFields
        XCTAssertEqual(rows.count, 3)
        let askedForRows = system.fieldShortcuts.count
        system.layOut(.american)
        XCTAssertEqual(system.shortcuts.count, asked + 2)
        XCTAssertEqual(system.fieldShortcuts.count, askedForRows + 1)
        XCTAssertEqual(system.fieldShortcuts.last, rows)
        XCTAssertEqual(listed("typing.field.0.key", as: NSTextField.self)?.stringValue, "⌃⌥1")
        // If re-registration refuses a row shortcut on the new layout, hide its badge.
        system.refusedFields = [2]
        system.layOut(Self.french)
        XCTAssertEqual(Set(system.listenedForFields.keys), [0, 1])
        XCTAssertNil(listed("typing.field.2.key", as: NSTextField.self))
        XCTAssertTrue(controller.panel.isShown)

        // When Auto-Type is disabled, layout changes do not register any shortcuts.
        try XCTUnwrap(listed("typing.panel.close", as: NSButton.self)).performClick(nil)
        core.set(.autotype, to: 0)
        system.layOut(.american)
        XCTAssertEqual(system.shortcuts.last, .some(nil))
        XCTAssertNil(controller.listens)
    }

    // MARK: Locked vault and missing Accessibility permission

    func testALockedVaultIsUnlockedAtTheAppsOwnLockScreenWhichSaysWhatWaits() throws {
        try open()
        let app = Stage(core: core)
        defer { app.close() }
        core.lock()
        wait(for: core, toShow: "vault locked") { $0.screen == .locked }

        // Pressing the shortcut while locked brings up the main lock screen once with a notice.
        system.press()
        XCTAssertEqual(stage, .unlock)
        XCTAssertEqual(lockScreensShown, 1)
        XCTAssertFalse(controller.chooser.isShown)
        XCTAssertFalse(controller.panel.isShown)
        XCTAssertEqual(
            app.text("unlock.typing"),
            "Unlock the vault to auto-type a login into “ssh example - Terminal”.")
        app.render(as: "typing-waiting")
        // Subsequent snapshot updates do not re-activate the lock screen.
        core.typingSearch("anything")
        XCTAssertEqual(lockScreensShown, 1)

        // Unlocking automatically resumes the pending Auto-Type request.
        core.unlock(password: try Vector(named: Vector.classic).password)
        wait(for: core, toShow: "vault unlocked") { $0.screen == .unlocked && $0.activity == .idle }
        XCTAssertEqual(stage, .choose)
        XCTAssertTrue(controller.chooser.isShown)

        // Locking while the typing panel is open cancels the session and closes the panel.
        try look(for: "router")
        try XCTUnwrap(asked("typing.choose", as: NSButton.self)).performClick(nil)
        XCTAssertTrue(controller.panel.isShown)
        core.lock()
        wait(for: core, toShow: "vault locked") { $0.screen == .locked }
        XCTAssertNil(core.snapshot.typing)
        XCTAssertFalse(controller.panel.isShown)
        XCTAssertNil(app.text("unlock.typing"))
        controller.panel.onType(0)
        XCTAssertEqual(system.typed, [])
    }

    func testWithoutTheSystemsLeaveTheAppSaysSoAndShowsWhereItIsGiven() throws {
        try open()
        system.isTrusted = false
        system.press()

        // Without Accessibility permission, show instructions and a button to open System Settings.
        XCTAssertEqual(stage, .unreachable)
        XCTAssertTrue(controller.chooser.isShown)
        XCTAssertEqual(
            asked("typing.unreachable", as: NSTextField.self)?.stringValue,
            "NativeWarden needs Accessibility permission to read window titles and type into other apps. Allow NativeWarden in System Settings under Privacy & Security > Accessibility, then press the shortcut again."
        )
        XCTAssertNil(asked("typing.search", as: NSSearchField.self))
        XCTAssertNil(asked("typing.choose", as: NSButton.self))
        XCTAssertEqual(asked("typing.cancel", as: NSButton.self)?.title, "Close")
        XCTAssertEqual(system.trustAsked, 0)
        render(controller.chooser.window, as: "typing-unreachable")
        try XCTUnwrap(asked("typing.openSettings", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(system.trustSettingsShown, 1)
        try XCTUnwrap(asked("typing.cancel", as: NSButton.self)).performClick(nil)
        XCTAssertNil(core.snapshot.typing)
        XCTAssertFalse(controller.chooser.isShown)
        XCTAssertEqual(system.typed, [])
    }

    func testTheAppThatIsTypedIntoQuittingEndsTheRequest() throws {
        try open()
        try choose(lookingFor: "router")
        XCTAssertTrue(controller.panel.isShown)
        // An unrelated app quitting leaves the typing session intact.
        system.bring(other)
        system.quit(other.app)
        XCTAssertEqual(stage, .fields)
        system.quit(terminal.app)
        XCTAssertNil(core.snapshot.typing)
        XCTAssertFalse(controller.panel.isShown)
    }

    // MARK: Post-fill verification code panel

    func testTheCodeOfALoginThatWasFilledInIsShownInAPanelThatCopiesIt() throws {
        try open()
        let held = { (key: Character) in TypingShortcut(control: true, option: true, key: key) }
        XCTAssertFalse(controller.codePanel.isShown)
        XCTAssertEqual(system.listenedForFields, [:])

        // After AutoFill fills a login with TOTP, display the floating verification code panel.
        try fillIn()
        XCTAssertTrue(controller.codePanel.isShown)
        XCTAssertEqual(offered("code.panel.login", as: NSTextField.self)?.stringValue, "Example")
        let shown = try XCTUnwrap(offered("code.panel.code", as: NSTextField.self)).stringValue
        XCTAssertEqual(shown.count, 7)
        XCTAssertTrue(isCode(shown.replacingOccurrences(of: " ", with: "")), shown)
        XCTAssertEqual(offered("code.panel.copy", as: NSButton.self)?.title, "Copy")
        XCTAssertEqual(offered("code.panel.type", as: NSButton.self)?.title, "Type")
        // Register global shortcuts (Auto-Type modifiers + V to type, + C to copy) since the
        // panel never takes keyboard focus, and display them beside each button.
        XCTAssertEqual(core.codeShortcut(.type), held("V"))
        XCTAssertEqual(core.codeShortcut(.copy), held("C"))
        XCTAssertEqual(system.listenedForFields, [0: held("V"), 1: held("C")])
        for (name, keys) in [("copy", "⌃⌥C"), ("type", "⌃⌥V")] {
            let label = try XCTUnwrap(offered("code.panel.\(name).key", as: NSTextField.self))
            XCTAssertEqual(label.stringValue, keys)
            XCTAssertEqual(label.textColor, NSColor.secondaryLabelColor)
            XCTAssertEqual(offered("code.panel.\(name)", as: NSButton.self)?.toolTip, keys)
        }
        XCTAssertFalse(controller.codePanel.window.canBecomeKey, "code panel should not steal focus")
        render(controller.codePanel.window, as: "code-panel")

        // Clicking Copy puts the code on the clipboard as a secret, dismisses the panel, and unregisters shortcuts.
        try XCTUnwrap(offered("code.panel.copy", as: NSButton.self)).performClick(nil)
        XCTAssertTrue(isCode(pasteboard.string(forType: .string)))
        XCTAssertNotNil(pasteboard.string(forType: .concealed))
        XCTAssertNil(core.snapshot.code)
        XCTAssertFalse(controller.codePanel.isShown)
        XCTAssertEqual(system.listenedForFields, [:])
        XCTAssertEqual(system.typed, [])

        // The Copy shortcut performs the same action as the Copy button.
        pasteboard.clearContents()
        try fillIn()
        XCTAssertTrue(system.press(held("C")))
        XCTAssertTrue(isCode(pasteboard.string(forType: .string)))
        XCTAssertFalse(controller.codePanel.isShown)
        system.letGo()

        // Clicking Close dismisses the offer without copying or typing anything.
        pasteboard.clearContents()
        try fillIn()
        try XCTUnwrap(offered("code.panel.close", as: NSButton.self)).performClick(nil)
        XCTAssertNil(core.snapshot.code)
        XCTAssertFalse(controller.codePanel.isShown)
        XCTAssertNil(pasteboard.string(forType: .string))
    }

    func testTheOfferedCodeIsTypedWhereTheCursorIsInTheAppInFront() throws {
        try open()
        let typeIt = TypingShortcut(control: true, option: true, key: "V")

        // Clicking Type injects the TOTP code into the frontmost app and dismisses the panel.
        try fillIn()
        let button = try XCTUnwrap(offered("code.panel.type", as: NSButton.self))
        XCTAssertTrue(button.isEnabled)
        button.performClick(nil)
        XCTAssertEqual(system.typed.count, 1)
        XCTAssertTrue(isCode(system.typed.last))
        XCTAssertNil(core.snapshot.code)
        XCTAssertFalse(controller.codePanel.isShown)
        XCTAssertNil(pasteboard.string(forType: .string), "typing should not modify the clipboard")

        // The Type shortcut waits until modifier keys are released before typing.
        try fillIn()
        XCTAssertTrue(system.press(typeIt))
        XCTAssertEqual(system.typed.count, 1)
        XCTAssertNotNil(core.snapshot.code, "offer should remain active while modifiers are held")
        system.letGo()
        XCTAssertEqual(system.typed.count, 2)
        XCTAssertTrue(isCode(system.typed.last))
        XCTAssertFalse(controller.codePanel.isShown)

        // When NativeWarden itself is frontmost, disable Type and ignore the Type shortcut.
        try fillIn()
        system.bring(nil)
        XCTAssertEqual(offered("code.panel.type", as: NSButton.self)?.isEnabled, false)
        system.press(typeIt)
        system.letGo()
        XCTAssertEqual(system.typed.count, 2)
        XCTAssertNotNil(core.snapshot.code)
        system.bring(terminal)
        XCTAssertEqual(offered("code.panel.type", as: NSButton.self)?.isEnabled, true)

        // Without Accessibility permission, clicking Type opens System Settings and keeps the offer.
        system.isTrusted = false
        try XCTUnwrap(offered("code.panel.type", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(system.trustSettingsShown, 1)
        XCTAssertEqual(system.typed.count, 2)
        XCTAssertNotNil(core.snapshot.code)
        system.isTrusted = true
        try XCTUnwrap(offered("code.panel.type", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(system.typed.count, 3)
    }

    func testWhereLoginsAreNotTypedTheOfferedCodeIsOnlyCopied() throws {
        try open()
        core.set(.autotype, to: 0)
        try fillIn()
        XCTAssertEqual(core.snapshot.code?.types, false)
        XCTAssertTrue(controller.codePanel.isShown)
        XCTAssertNil(offered("code.panel.type", as: NSButton.self), "Type button should be hidden when Auto-Type is off")
        XCTAssertNil(offered("code.panel.type.key", as: NSTextField.self))
        let copyIt = TypingShortcut(control: true, option: true, key: "C")
        XCTAssertEqual(system.listenedForFields, [1: copyIt])
        XCTAssertFalse(system.press(TypingShortcut(control: true, option: true, key: "V")))
        system.letGo()
        XCTAssertEqual(system.typed, [])
        XCTAssertNotNil(core.snapshot.code)
        // Re-enabling Auto-Type while the offer is open restores the Type button and shortcut.
        core.set(.autotype, to: 1)
        XCTAssertNotNil(offered("code.panel.type", as: NSButton.self))
        XCTAssertEqual(system.listenedForFields.count, 2)
    }

    func testAnOfferedCodeAndALoginBeingTypedGiveWayToEachOther() throws {
        try open()
        let held = { (key: Character) in TypingShortcut(control: true, option: true, key: key) }
        // Start an Auto-Type panel session with its row shortcuts.
        try choose(lookingFor: "me@example.com")
        XCTAssertEqual(stage, .fields)
        XCTAssertTrue(controller.panel.isShown)
        XCTAssertEqual(system.listenedForFields, [0: held("1"), 1: held("2"), 2: held("3")])

        // Offering a verification code replaces the Auto-Type panel and swaps global shortcuts.
        try fillIn()
        XCTAssertNil(core.snapshot.typing)
        XCTAssertFalse(controller.panel.isShown)
        XCTAssertTrue(controller.codePanel.isShown)
        XCTAssertEqual(system.listenedForFields, [0: held("V"), 1: held("C")])

        // Starting a new Auto-Type session replaces the verification code panel in turn.
        try choose(lookingFor: "me@example.com")
        XCTAssertEqual(stage, .fields)
        XCTAssertNil(core.snapshot.code)
        XCTAssertFalse(controller.codePanel.isShown)
        XCTAssertTrue(controller.panel.isShown)
        XCTAssertEqual(system.listenedForFields, [0: held("1"), 1: held("2"), 2: held("3")])

        // Locking the vault dismisses the verification code panel and clears shortcuts.
        try fillIn()
        XCTAssertTrue(controller.codePanel.isShown)
        core.lock()
        waitUntil("code panel closes on lock") { !self.controller.codePanel.isShown }
        XCTAssertEqual(system.listenedForFields, [:])
    }

    /// Positions the code/save panel beside known form fields (right, left, below, or above
    /// without overlapping them), falling back to the pointer location when fields are unknown.
    func testTheCodePanelIsPutBesideTheFieldsTheLoginWentInto() throws {
        // Two displays: 1440×900 main display (25 pt menu bar) and 1920×1080 secondary display to its right.
        let first = (
            frame: CGRect(x: 0, y: 0, width: 1440, height: 900),
            visible: CGRect(x: 0, y: 0, width: 1440, height: 875)
        )
        let second = (
            frame: CGRect(x: 1440, y: 0, width: 1920, height: 1080),
            visible: CGRect(x: 1440, y: 0, width: 1920, height: 1055)
        )
        let panel = CGSize(width: 260, height: 120)
        let pointer = CGPoint(x: 100, y: 500)
        // Form field rects use top-left (CG/browser) coordinates; panel corners use bottom-left (AppKit) coordinates.
        let corner = { (fields: CGRect?) in
            CodePanelController.corner(
                for: panel, beside: fields, near: pointer, screens: [first, second])
        }
        // Centered form fields: place panel to the right, aligned with their top edge.
        XCTAssertEqual(
            corner(CGRect(x: 500, y: 300, width: 300, height: 80)), CGPoint(x: 812, y: 600))
        // Fields near the right edge: place panel to their left.
        XCTAssertEqual(
            corner(CGRect(x: 1100, y: 300, width: 300, height: 80)),
            CGPoint(x: 1100 - 12 - 260, y: 600))
        // Full-width form: place below, or above if there is no room below.
        XCTAssertEqual(
            corner(CGRect(x: 100, y: 300, width: 1300, height: 80)),
            CGPoint(x: 100, y: 900 - 380 - 12))
        XCTAssertEqual(
            corner(CGRect(x: 100, y: 780, width: 1300, height: 80)),
            CGPoint(x: 100, y: 900 - 780 + 12 + 120))
        // Fields on the secondary display: position panel on that display.
        XCTAssertEqual(
            corner(CGRect(x: 1640, y: 100, width: 300, height: 80)), CGPoint(x: 1952, y: 800))
        // Missing, empty, or off-screen field rects fall back to near the pointer.
        let atThePointer = CGPoint(x: 114, y: 486)
        XCTAssertEqual(corner(nil), atThePointer)
        XCTAssertEqual(corner(CGRect(x: 500, y: 300, width: 0, height: 0)), atThePointer)
        XCTAssertEqual(corner(CGRect(x: -5000, y: 300, width: 300, height: 80)), atThePointer)

        // When another floating panel is already beside the fields, union their rects so
        // the second panel avoids overlapping either one.
        let fields = CGRect(x: 500, y: 300, width: 300, height: 80)
        let up = CGRect(x: 812, y: 480, width: 260, height: 120)
        let both = CodePanelController.clear(of: up, beside: fields, main: first.frame)
        XCTAssertEqual(both, CGRect(x: 500, y: 300, width: 572, height: 120))
        XCTAssertEqual(corner(both), CGPoint(x: 1084, y: 600))
        // Handle nil existing panel or nil fields cleanly.
        XCTAssertEqual(CodePanelController.clear(of: nil, beside: fields, main: first.frame), fields)
        XCTAssertEqual(
            CodePanelController.clear(of: up, beside: nil, main: first.frame),
            CGRect(x: 812, y: 300, width: 260, height: 120))
        XCTAssertNil(CodePanelController.clear(of: nil, beside: nil, main: first.frame))

        // macOS AutoFill doesn't report field coordinates, so query Accessibility for the
        // currently focused field and place the code panel beside it.
        try open()
        system.focused = CGRect(x: 500, y: 300, width: 300, height: 24)
        var placed: [NSRect] = []
        controller.float = { placed.append($0.frame) }
        try fillIn()
        XCTAssertNil(core.snapshot.code?.near)
        let screens = NSScreen.screens.map { (frame: $0.frame, visible: $0.visibleFrame) }
        let size = controller.codePanel.window.frame.size
        let expected = try XCTUnwrap(
            CodePanelController.corner(
                for: size, beside: system.focused, near: CGPoint(x: 400, y: 300), screens: screens))
        XCTAssertEqual(placed.count, 1)
        XCTAssertEqual(placed.first?.minX, expected.x)
        XCTAssertEqual(placed.first?.maxY, expected.y)

        // Filling another login while a code panel is already visible repositions it beside
        // the newly focused field.
        system.focused = CGRect(x: 300, y: 500, width: 300, height: 24)
        try fillIn()
        let moved = try XCTUnwrap(
            CodePanelController.corner(
                for: controller.codePanel.window.frame.size, beside: system.focused,
                near: CGPoint(x: 400, y: 300), screens: screens))
        XCTAssertEqual(controller.codePanel.window.frame.minX, moved.x)
        XCTAssertEqual(controller.codePanel.window.frame.maxY, moved.y)
        XCTAssertNotEqual(moved, expected)
        XCTAssertEqual(placed.count, 1)
    }

    /// Positions the panel below and to the right of the pointer, flipping or clamping to
    /// stay completely inside the pointer's screen.
    func testTheCodePanelIsPutWhereThePointerIs() {
        // Two displays: 1440×900 main display (25 pt menu bar) and 1920×1080 secondary display to its right.
        let first = (
            frame: CGRect(x: 0, y: 0, width: 1440, height: 900),
            visible: CGRect(x: 0, y: 0, width: 1440, height: 875)
        )
        let second = (
            frame: CGRect(x: 1440, y: 0, width: 1920, height: 1080),
            visible: CGRect(x: 1440, y: 0, width: 1920, height: 1055)
        )
        let panel = CGSize(width: 260, height: 120)
        // Pointer and panel coordinates both use bottom-left AppKit screen coordinates.
        let corner = { (pointer: CGPoint?) in
            CodePanelController.corner(for: panel, near: pointer, screens: [first, second])
        }
        // Standard placement: below and to the right of the pointer.
        XCTAssertEqual(corner(CGPoint(x: 400, y: 500)), CGPoint(x: 414, y: 486))
        // Near right or bottom edge: flip to left or above pointer.
        XCTAssertEqual(corner(CGPoint(x: 1400, y: 500)), CGPoint(x: 1400 - 14 - 260, y: 486))
        XCTAssertEqual(corner(CGPoint(x: 400, y: 60)), CGPoint(x: 414, y: 60 + 14 + 120))
        // On secondary display near top: clamp beneath its menu bar.
        XCTAssertEqual(corner(CGPoint(x: 2000, y: 1070)), CGPoint(x: 2014, y: 1055))
        // Missing or off-screen pointer: fall back to the main display's top-right corner.
        XCTAssertEqual(corner(nil), CGPoint(x: 1440 - 260 - 24, y: 875 - 24))
        XCTAssertEqual(corner(CGPoint(x: -500, y: -500)), CGPoint(x: 1440 - 260 - 24, y: 875 - 24))
        XCTAssertNil(CodePanelController.corner(for: panel, near: nil, screens: []))
    }

    // MARK: Browser save-login prompt panel

    /// Sends a Chrome native-messaging request through the bundled `nw` CLI pointing at
    /// `directory` via `NW_DATA_DIR`.
    private func askAsBrowser(_ asked: [String: Any], in directory: URL) throws -> [String: Any] {
        let nw = try XCTUnwrap(Bundle(for: AppDelegate.self).url(forAuxiliaryExecutable: "nw"))
        var message = asked
        message["protocol"] = 1
        let body = try JSONSerialization.data(withJSONObject: message)
        var framed = withUnsafeBytes(of: UInt32(body.count).littleEndian) { Data($0) }
        framed.append(body)
        let process = Process()
        process.executableURL = nw
        process.arguments = ["chrome-extension://fiecdogjilgghmpnbkkjfobbdhokkkim/"]
        var environment = ProcessInfo.processInfo.environment
        environment["NW_DATA_DIR"] = directory.path
        process.environment = environment
        let (input, output) = (Pipe(), Pipe())
        process.standardInput = input
        process.standardOutput = output
        try process.run()
        input.fileHandleForWriting.write(framed)
        try input.fileHandleForWriting.close()
        let answered = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        XCTAssertGreaterThan(answered.count, 4, "expected framed JSON response from nw")
        let answer = try JSONSerialization.jsonObject(with: answered.dropFirst(4))
        return try XCTUnwrap(answer as? [String: Any])
    }

    /// Builds a `typed` browser native-messaging payload with username/password fields and
    /// their screen coordinates.
    private func typed(_ username: String, _ password: String, tab: Int = 5) -> [String: Any] {
        let field = { (number: Int, kind: String, value: String, y: Int) -> [String: Any] in
            [
                "field": number, "kind": kind, "form": 0, "shown": true, "editable": true,
                "value": value, "screen": ["x": 700, "y": y, "width": 200, "height": 24],
            ]
        }
        return [
            "ask": "typed", "tab": tab, "page": "https://www.example.com/login",
            "fields": [field(0, "email", username, 300), field(1, "password", password, 340)],
        ]
    }

    private func saving<View: NSView>(_ name: String, as type: View.Type = View.self) -> View? {
        find(name, in: controller.savePanel.window, as: type)
    }

    func testALoginTypedInABrowserIsOfferedInAPanelBesideTheFieldsItWasTypedInto() throws {
        var directory: URL?
        core = try makeUnlockedCore(
            in: self, withFillLogins: true, hostsAgent: true, told: { directory = $0 })
        let files = try XCTUnwrap(directory)
        system = FakeTyping()
        controller = TypingController(core: core, system: system, clipboard: clipboard()) {}
        controller.pointer = { CGPoint(x: 400, y: 300) }
        var placed: [NSRect] = []
        controller.float = { placed.append($0.frame) }
        core.set(.browser, to: 1)

        // Credentials that already match a saved login still return `waits: true` (never
        // revealing vault contents to the extension) and show no save prompt on landing.
        let known = try askAsBrowser(typed("me@example.com", "example-password"), in: files)
        XCTAssertEqual(known["state"] as? String, "unlocked")
        XCTAssertEqual(known["waits"] as? Bool, true)
        _ = try askAsBrowser(["ask": "landed", "tab": 5, "asks": false], in: files)
        RunLoop.main.run(until: Date().addingTimeInterval(0.3))
        XCTAssertNil(core.snapshot.save)
        XCTAssertFalse(controller.savePanel.isShown)

        // A new account on the same site is discarded if the landing page still asks for a password.
        let another = typed("second@example.com", "another password")
        XCTAssertEqual(try askAsBrowser(another, in: files)["waits"] as? Bool, true)
        _ = try askAsBrowser(["ask": "landed", "tab": 5, "asks": true], in: files)
        RunLoop.main.run(until: Date().addingTimeInterval(0.2))
        XCTAssertNil(core.snapshot.save)
        XCTAssertFalse(controller.savePanel.isShown)

        // When login succeeds (`asks: false`), present the save-login panel beside the fields.
        XCTAssertEqual(try askAsBrowser(another, in: files)["waits"] as? Bool, true)
        _ = try askAsBrowser(["ask": "landed", "tab": 5, "asks": false], in: files)
        waitUntil("save-login panel appears") { self.core.snapshot.save != nil }
        XCTAssertTrue(controller.savePanel.isShown)
        XCTAssertEqual(saving("save.panel.title", as: NSTextField.self)?.stringValue, "Save this login?")
        XCTAssertEqual(saving("save.panel.site", as: NSTextField.self)?.stringValue, "example.com")
        XCTAssertEqual(
            saving("save.panel.username", as: NSTextField.self)?.stringValue, "second@example.com")
        XCTAssertNil(saving("save.panel.what", as: NSTextField.self), "new-login prompt should omit update subtitle")
        XCTAssertNil(saving("save.panel.problem", as: NSTextField.self))
        let save = try XCTUnwrap(saving("save.panel.save", as: NSButton.self))
        XCTAssertEqual(save.title, "Save")
        XCTAssertTrue(save.isEnabled)
        XCTAssertFalse(controller.savePanel.window.canBecomeKey, "save panel should not steal focus")
        XCTAssertNil(
            saving("save.panel.password", as: NSSecureTextField.self),
            "master password field should be hidden when not required")
        // New-login prompts offer "Edit…" and "Never for This Site".
        XCTAssertEqual(saving("save.panel.edit", as: NSButton.self)?.title, "Edit…")
        XCTAssertEqual(saving("save.panel.never", as: NSButton.self)?.title, "Never for This Site")
        // Positioned beside the bounding box of the submitted username/password fields.
        XCTAssertEqual(core.snapshot.save?.near, CGRect(x: 700, y: 300, width: 200, height: 64))
        let screens = NSScreen.screens.map { (frame: $0.frame, visible: $0.visibleFrame) }
        let expected = try XCTUnwrap(
            CodePanelController.corner(
                for: controller.savePanel.window.frame.size, beside: core.snapshot.save?.near,
                near: CGPoint(x: 400, y: 300), screens: screens))
        XCTAssertEqual(placed.count, 1)
        XCTAssertEqual(placed.first?.minX, expected.x)
        XCTAssertEqual(placed.first?.maxY, expected.y)
        // Save panel does not register global field shortcuts.
        XCTAssertEqual(system.listenedForFields, [:])
        render(controller.savePanel.window, as: "save-panel")

        // Clicking Save without a server displays the failure inside the panel and keeps it open.
        save.performClick(nil)
        waitUntil("save failure reported in panel") {
            self.core.snapshot.save?.problem != nil && self.core.snapshot.save?.isSaving == false
        }
        XCTAssertTrue(controller.savePanel.isShown)
        let problem = try XCTUnwrap(saving("save.panel.problem", as: NSTextField.self))
        XCTAssertTrue(problem.stringValue.hasPrefix("Could not save: "), problem.stringValue)
        XCTAssertEqual(saving("save.panel.save", as: NSButton.self)?.isEnabled, true)
        XCTAssertNil(core.snapshot.problem, "save failure should be scoped to the save prompt")
        render(controller.savePanel.window, as: "save-panel-not-saved")
        try XCTUnwrap(saving("save.panel.close", as: NSButton.self)).performClick(nil)
        XCTAssertNil(core.snapshot.save)
        XCTAssertFalse(controller.savePanel.isShown)

        // Submitting an existing username with a new password offers an Update prompt instead.
        let changed = typed("me@example.com", "a changed password")
        XCTAssertEqual(try askAsBrowser(changed, in: files)["waits"] as? Bool, true)
        _ = try askAsBrowser(["ask": "landed", "tab": 5], in: files)
        waitUntil("update-password prompt appears") { self.core.snapshot.save?.kind == .update }
        XCTAssertEqual(
            saving("save.panel.title", as: NSTextField.self)?.stringValue, "Update password?")
        XCTAssertEqual(
            saving("save.panel.what", as: NSTextField.self)?.stringValue,
            "“Example” already has a different saved password.")
        XCTAssertEqual(saving("save.panel.save", as: NSButton.self)?.title, "Update")
        // Update prompts hide Edit and Never for This Site.
        XCTAssertNil(saving("save.panel.edit", as: NSButton.self))
        XCTAssertNil(saving("save.panel.never", as: NSButton.self))
        render(controller.savePanel.window, as: "save-panel-update")

        // Locking the vault dismisses the save panel.
        core.lock()
        waitUntil("save panel closes on lock") { !self.controller.savePanel.isShown }
    }

    /// Updating a login that requires master password reprompt shows a password field inside
    /// the save panel and verifies the master password before uploading.
    func testATypedPasswordForALoginThatAsksForTheMasterPasswordIsSavedOnlyWithIt() throws {
        var directory: URL?
        core = try makeUnlockedCore(
            in: self, withFillLogins: true, hostsAgent: true, told: { directory = $0 })
        let files = try XCTUnwrap(directory)
        system = FakeTyping()
        controller = TypingController(core: core, system: system, clipboard: clipboard()) {}
        controller.pointer = { CGPoint(x: 400, y: 300) }
        controller.float = { _ in }
        core.set(.browser, to: 1)
        /// Sets the field value and posts `textDidChangeNotification` like interactive typing.
        func type(_ text: String, into field: NSTextField) {
            field.stringValue = text
            NotificationCenter.default.post(name: NSControl.textDidChangeNotification, object: field)
        }

        // "Guarded" (`example.org`) has master password reprompt enabled.
        var guarded = typed("guarded@example.org", "another password", tab: 6)
        guarded["page"] = "https://example.org/login"
        XCTAssertEqual(try askAsBrowser(guarded, in: files)["waits"] as? Bool, true)
        _ = try askAsBrowser(["ask": "landed", "tab": 6, "asks": false], in: files)
        waitUntil("update-password prompt appears") { self.core.snapshot.save != nil }
        XCTAssertEqual(core.snapshot.save?.kind, .update)
        XCTAssertEqual(core.snapshot.save?.asksPassword, true)

        // The panel becomes key-capable so the user can type into the master password field;
        // Update stays disabled until a password is entered.
        XCTAssertEqual(
            saving("save.panel.what", as: NSTextField.self)?.stringValue,
            "“Guarded” has a different saved password and requires your master password to update."
        )
        let field = try XCTUnwrap(saving("save.panel.password", as: NSSecureTextField.self))
        let update = try XCTUnwrap(saving("save.panel.save", as: NSButton.self))
        XCTAssertEqual(update.title, "Update")
        XCTAssertFalse(update.isEnabled)
        XCTAssertNil(saving("save.panel.wrong", as: NSTextField.self))
        XCTAssertTrue(controller.savePanel.window.canBecomeKey)
        XCTAssertFalse(controller.savePanel.window.canBecomeMain)
        update.performClick(nil)
        XCTAssertEqual(core.snapshot.save?.isSaving, false, "empty master password should not submit")
        render(controller.savePanel.window, as: "save-panel-password")

        // Entering the wrong master password shows an inline error and clears the field.
        type("not the master password", into: field)
        XCTAssertTrue(update.isEnabled)
        update.performClick(nil)
        wait(for: core, toShow: "wrong master password error") { snapshot in
            snapshot.save?.problem?.kind == .wrongPassword && snapshot.save?.isSaving == false
        }
        XCTAssertEqual(
            saving("save.panel.wrong", as: NSTextField.self)?.stringValue,
            "Incorrect master password.")
        XCTAssertNil(saving("save.panel.problem", as: NSTextField.self), "wrong password should not duplicate as generic error")
        XCTAssertEqual(field.stringValue, "")
        XCTAssertFalse(update.isEnabled)
        XCTAssertEqual(core.snapshot.save?.asksPassword, true)
        render(controller.savePanel.window, as: "save-panel-password-wrong")

        // Submitting the right password (via Return) proceeds to the server and surfaces the
        // offline network failure instead of a password error.
        type(try Vector(named: Vector.classic).password, into: field)
        XCTAssertTrue(update.isEnabled)
        _ = field.sendAction(field.action, to: field.target)
        wait(for: core, toShow: "network error after master password verified") { snapshot in
            guard let save = snapshot.save, !save.isSaving, let problem = save.problem else {
                return false
            }
            return problem.kind != .wrongPassword
        }
        XCTAssertNil(saving("save.panel.wrong", as: NSTextField.self))
        let problem = try XCTUnwrap(saving("save.panel.problem", as: NSTextField.self))
        XCTAssertTrue(problem.stringValue.hasPrefix("Could not save: "), problem.stringValue)

        // Closing clears the master password field and returns the panel to non-key mode.
        type("left in the field", into: field)
        try XCTUnwrap(saving("save.panel.close", as: NSButton.self)).performClick(nil)
        XCTAssertNil(core.snapshot.save)
        XCTAssertFalse(controller.savePanel.isShown)
        XCTAssertEqual(field.stringValue, "")
        XCTAssertFalse(controller.savePanel.window.canBecomeKey)
    }

    /// Verifies "Never for This Site" (including managing the blocklist in Settings) and
    /// "Edit…" (opening a pre-filled draft in the main editor) on save-login prompts.
    func testALoginThatIsOfferedCanHaveItsSiteLeftOutOrBeLookedOverFirst() throws {
        var directory: URL?
        core = try makeUnlockedCore(
            in: self, withFillLogins: true, hostsAgent: true, told: { directory = $0 })
        let files = try XCTUnwrap(directory)
        system = FakeTyping()
        var appShown = 0
        controller = TypingController(core: core, system: system, clipboard: clipboard()) {
            appShown += 1
        }
        controller.pointer = { CGPoint(x: 400, y: 300) }
        controller.float = { _ in }
        core.set(.browser, to: 1)
        let another = typed("second@example.com", "another password")
        /// Simulates submitting the login form and landing on a logged-in page.
        func typeAndLand() throws {
            XCTAssertEqual(try askAsBrowser(another, in: files)["waits"] as? Bool, true)
            _ = try askAsBrowser(["ask": "landed", "tab": 5, "asks": false], in: files)
        }

        // Clicking "Never for This Site" dismisses the prompt and suppresses future prompts for that domain.
        try typeAndLand()
        waitUntil("save-login prompt appears") { self.core.snapshot.save != nil }
        XCTAssertEqual(core.snapshot.save?.canNever, true)
        try XCTUnwrap(saving("save.panel.never", as: NSButton.self)).performClick(nil)
        XCTAssertNil(core.snapshot.save)
        XCTAssertFalse(controller.savePanel.isShown)
        XCTAssertEqual(core.neverSavedSites(), ["example.com"])
        // Submitting again on the suppressed domain shows no prompt.
        try typeAndLand()
        RunLoop.main.run(until: Date().addingTimeInterval(0.3))
        XCTAssertNil(core.snapshot.save)

        // The suppressed site appears on the AutoFill Settings pane and can be removed.
        let app = Stage(core: core)
        defer { app.close() }
        let settings = SettingsWindowController(
            core: core, deviceUnlocker: app.device, clipboard: app.clipboard,
            loginItem: FakeLoginItem(), autoFill: FakeAutoFill(), typing: system,
            typingListens: { true })
        let window = try XCTUnwrap(settings.window)
        defer { window.close() }
        func setting<View: NSView>(_ name: String, as type: View.Type) -> View? {
            find(name, in: window, as: type)
        }
        // Excluded sites are displayed on the AutoFill pane alongside browser settings.
        XCTAssertNil(setting("settings.never.site.0", as: NSTextField.self))
        settings.show(.autoFill)
        XCTAssertEqual(setting("settings.never.site.0", as: NSTextField.self)?.stringValue, "example.com")
        XCTAssertNil(setting("settings.never.none", as: NSTextField.self))
        render(window, as: "settings-never")
        try XCTUnwrap(setting("settings.never.remove.0", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(core.neverSavedSites(), [])
        waitUntil("excluded site removed from Settings") {
            setting("settings.never.site.0", as: NSTextField.self) == nil
        }
        XCTAssertEqual(setting("settings.never.none", as: NSTextField.self)?.stringValue, "No sites")

        // After removal, the prompt appears again; clicking "Edit…" opens a pre-filled
        // new-login draft in the main window and dismisses the panel.
        try typeAndLand()
        waitUntil("save-login prompt reappears") { self.core.snapshot.save != nil }
        XCTAssertEqual(core.snapshot.save?.canEdit, true)
        XCTAssertEqual(appShown, 0)
        try XCTUnwrap(saving("save.panel.edit", as: NSButton.self)).performClick(nil)
        XCTAssertNil(core.snapshot.save)
        XCTAssertFalse(controller.savePanel.isShown)
        XCTAssertEqual(core.snapshot.editing, .newItem)
        XCTAssertEqual(appShown, 1)
        let draft = try XCTUnwrap(core.draft())
        XCTAssertEqual(draft.name, "example.com")
        let value = { (role: FieldRole) in draft.fields.first { $0.role == role }?.value }
        XCTAssertEqual(value(.username), "second@example.com")
        XCTAssertEqual(value(.password), "another password")
        XCTAssertEqual(value(.uri), "https://www.example.com")
        XCTAssertTrue(core.snapshot.draftCanSave)

        // While an editor session is already active, "Edit…" is hidden on new save prompts.
        try typeAndLand()
        waitUntil("second save-login prompt appears") { self.core.snapshot.save != nil }
        XCTAssertEqual(core.snapshot.save?.canEdit, false)
        XCTAssertNil(saving("save.panel.edit", as: NSButton.self))
        XCTAssertNotNil(saving("save.panel.never", as: NSButton.self))
    }

    // MARK: A login chosen in the app

    /// Starts the main window with `system` behind its Auto-Type, as the app does at launch.
    private func stage(with logins: Bool = true) throws -> (Stage, TypingController) {
        core = try makeUnlockedCore(in: self, withFillLogins: logins)
        system = FakeTyping()
        let stage = Stage(core: core)
        stage.delegate.typingSystem = system
        stage.delegate.startTyping()
        let typing = try XCTUnwrap(stage.delegate.typing)
        addTeardownBlock { @MainActor in
            typing.chooser.window.close()
            typing.panel.window.close()
            stage.close()
        }
        return (stage, typing)
    }

    func testALoginChosenInTheAppIsTypedIntoTheAppThatWasInFrontBefore() throws {
        let (stage, typing) = try stage()
        // Auto-Type is on without its shortcut, as it is on Windows by default.
        core.set(.autotype, to: 1)
        core.set(.autotypeByShortcut, to: 0)
        XCTAssertNil(system.listenedFor)
        let into = #selector(AppDelegate.typeIntoAnotherApp(_:))
        XCTAssertFalse(stage.offers(into), "nothing is selected")

        // The person was in Terminal, came to NativeWarden, and picked a login.
        system.bring(terminal)
        system.bring(nil)
        core.select(itemID: FillLogins.router)
        wait(for: core, toShow: "router selected") { $0.detail?.id == FillLogins.router }
        XCTAssertTrue(stage.offers(into))
        let button = try XCTUnwrap(stage.find("detail.type", as: NSButton.self))
        XCTAssertEqual(button.toolTip, "Type into Another App")
        stage.render(as: "detail-type")
        stage.click("detail.type")

        // Terminal is brought back, and nothing shows until it is in front.
        XCTAssertEqual(core.snapshot.typing?.stage, .target)
        XCTAssertEqual(core.snapshot.typing?.login, "Router")
        XCTAssertEqual(system.broughtForward, [terminal.app])
        XCTAssertFalse(typing.panel.isShown)
        XCTAssertFalse(typing.chooser.isShown)
        system.bring(terminal)
        XCTAssertEqual(core.snapshot.typing?.stage, .fields)
        XCTAssertEqual(core.snapshot.typing?.window, terminal.title)
        XCTAssertTrue(typing.panel.isShown)
        XCTAssertEqual(typing.target?.front, terminal)
        // Without the shortcut, the rows have none either.
        XCTAssertEqual(system.listenedForFields, [:])
        XCTAssertEqual(
            find("typing.panel.login", in: typing.panel.window, as: NSTextField.self)?.stringValue,
            "Router")
        try XCTUnwrap(find("typing.field.0.type", in: typing.panel.window, as: NSButton.self))
            .performClick(nil)
        XCTAssertEqual(system.typed, ["router-password"])

        // From the Item menu too; without an app from before, the next one gone to is used.
        typing.panel.onClose()
        XCTAssertFalse(typing.panel.isShown)
        system.quit(terminal.app)
        system.bring(nil)
        stage.delegate.typeIntoAnotherApp(nil)
        XCTAssertEqual(core.snapshot.typing?.stage, .target)
        XCTAssertEqual(system.broughtForward, [terminal.app], "Terminal is no longer running")
        system.bring(other)
        XCTAssertEqual(core.snapshot.typing?.stage, .fields)
        XCTAssertEqual(core.snapshot.typing?.window, "Notes")
        XCTAssertTrue(typing.panel.isShown)

        // With Auto-Type off, there is nothing to choose.
        core.set(.autotype, to: 0)
        XCTAssertNil(core.snapshot.typing)
        XCTAssertFalse(typing.panel.isShown)
        XCTAssertFalse(stage.offers(into))
        XCTAssertNil(stage.find("detail.type", as: NSButton.self))
    }

    func testALoginChosenInTheAppAsksForTheMasterPasswordThereFirst() throws {
        let (stage, typing) = try stage()
        core.set(.autotype, to: 1)
        system.bring(terminal)
        system.bring(nil)
        core.select(itemID: FillLogins.guarded)
        wait(for: core, toShow: "guarded login selected") { $0.detail?.id == FillLogins.guarded }
        let view = try XCTUnwrap(stage.controller.root.vault?.detail)
        let password = try Vector(named: Vector.classic).password
        var asked: [String] = []
        view.askForPassword = { name, _, _, reply in
            asked.append(name)
            reply(password)
            return {}
        }
        stage.click("detail.type")
        wait(for: core, toShow: "login typed after the master password") {
            $0.typing?.stage == .target
        }
        XCTAssertEqual(asked, ["Guarded"])
        XCTAssertEqual(system.broughtForward, [terminal.app])
        system.bring(terminal)
        // It is not asked for again in the panel.
        XCTAssertEqual(core.snapshot.typing?.stage, .fields)
        XCTAssertFalse(typing.chooser.isShown)
        try XCTUnwrap(find("typing.field.1.type", in: typing.panel.window, as: NSButton.self))
            .performClick(nil)
        XCTAssertEqual(system.typed, ["guarded-password"])
    }

    func testTypingLoginsItsShortcutAndTheSystemsLeaveAreInTheSettings() throws {
        core = try makeUnlockedCore(in: self, withFillLogins: true)
        system = FakeTyping()
        system.isTrusted = false
        let app = Stage(core: core)
        defer { app.close() }
        var listens: Bool? = true
        let settings = SettingsWindowController(
            core: core, deviceUnlocker: app.device, clipboard: app.clipboard,
            loginItem: FakeLoginItem(), autoFill: FakeAutoFill(), typing: system,
            typingListens: { listens })
        let window = try XCTUnwrap(settings.window)
        defer { window.close() }
        func setting<View: NSView>(_ name: String, as type: View.Type) -> View? {
            find(name, in: window, as: type)
        }

        // Auto-Type lives on its own pane; starts disabled with the shortcut recorder disabled.
        XCTAssertNil(setting("settings.autotype", as: NSButton.self))
        settings.show(.typing)
        let box = try XCTUnwrap(setting("settings.autotype", as: NSButton.self))
        let shortcutBox = try XCTUnwrap(setting("settings.autotypeByShortcut", as: NSButton.self))
        let field = try XCTUnwrap(setting("settings.autotype.shortcut", as: ShortcutField.self))
        XCTAssertEqual(box.title, "Type logins into other apps")
        XCTAssertEqual(box.state, .off)
        XCTAssertEqual(
            setting("settings.autotype.note", as: NSTextField.self)?.stringValue,
            "Select a login and choose Item > Type into Another App, or press the keyboard shortcut in the app to type into."
        )
        XCTAssertEqual(shortcutBox.title, "Keyboard shortcut")
        XCTAssertEqual(shortcutBox.state, .off)
        XCTAssertFalse(shortcutBox.isEnabled)
        XCTAssertEqual(field.title, "⌃⌥B")
        XCTAssertFalse(field.isEnabled)
        // Shows Accessibility permission status and a button to open System Settings.
        XCTAssertEqual(
            setting("settings.autotype.trust.status", as: NSTextField.self)?.stringValue,
            "Not Allowed")
        XCTAssertNotNil(setting("settings.autotype.trust.open", as: NSButton.self))

        // Enabling Auto-Type requests Accessibility permission once.
        XCTAssertEqual(system.trustAsked, 0)
        box.performClick(nil)
        XCTAssertEqual(core.setting(.autotype).value, 1)
        XCTAssertEqual(system.trustAsked, 1)
        // Its shortcut comes on with it, and can be turned off on its own.
        XCTAssertEqual(shortcutBox.state, .on)
        XCTAssertTrue(shortcutBox.isEnabled)
        XCTAssertTrue(field.isEnabled)
        shortcutBox.performClick(nil)
        XCTAssertEqual(core.setting(.autotypeByShortcut).value, 0)
        XCTAssertEqual(core.setting(.autotype).value, 1)
        XCTAssertFalse(field.isEnabled)
        shortcutBox.performClick(nil)
        XCTAssertEqual(core.setting(.autotypeByShortcut).value, 1)
        XCTAssertTrue(field.isEnabled)
        try XCTUnwrap(setting("settings.autotype.trust.open", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(system.trustSettingsShown, 1)
        // Refreshing after granting Accessibility updates status to Allowed and hides the button.
        system.isTrusted = true
        settings.refreshTyping()
        XCTAssertEqual(
            setting("settings.autotype.trust.status", as: NSTextField.self)?.stringValue, "Allowed")
        XCTAssertNil(setting("settings.autotype.trust.open", as: NSButton.self))
        render(window, as: "settings-typing")

        // Recording a new shortcut via click + key event.
        func press(_ key: Int, _ held: NSEvent.ModifierFlags) throws -> NSEvent {
            try XCTUnwrap(
                NSEvent.keyEvent(
                    with: .keyDown, location: .zero, modifierFlags: held, timestamp: 0,
                    windowNumber: window.windowNumber, context: nil, characters: "",
                    charactersIgnoringModifiers: "", isARepeat: false, keyCode: UInt16(key)))
        }
        XCTAssertFalse(field.take(try press(kVK_ANSI_K, [.control, .shift])), "should ignore keys when not recording")
        field.performClick(nil)
        XCTAssertTrue(field.isRecording)
        XCTAssertEqual(field.title, "Type Shortcut…")
        // Non-alphanumeric keys (like F5) are ignored and keep recording active.
        XCTAssertFalse(field.take(try press(kVK_F5, [.control])))
        XCTAssertTrue(field.isRecording)
        XCTAssertTrue(field.take(try press(kVK_ANSI_K, [.control, .shift])))
        XCTAssertFalse(field.isRecording)
        XCTAssertEqual(core.typingShortcut, TypingShortcut(control: true, shift: true, key: "K"))
        XCTAssertEqual(field.title, "⌃⇧K")
        XCTAssertNil(setting("settings.problem", as: NSView.self))

        // Shift-only shortcuts are rejected by the core, keeping the previous shortcut.
        field.performClick(nil)
        XCTAssertTrue(field.take(try press(kVK_ANSI_J, [.shift])))
        XCTAssertEqual(core.typingShortcut, TypingShortcut(control: true, shift: true, key: "K"))
        XCTAssertEqual(field.title, "⌃⇧K")
        XCTAssertEqual(core.snapshot.problem?.kind, .invalidInput)
        // Pressing Escape cancels recording and keeps the current shortcut.
        field.performClick(nil)
        XCTAssertTrue(field.take(try press(kVK_Escape, [])))
        XCTAssertFalse(field.isRecording)
        XCTAssertEqual(field.title, "⌃⇧K")
        // Recording respects the current keyboard layout (ANSI Q is A on French AZERTY).
        system.layOut(Self.french)
        field.performClick(nil)
        XCTAssertTrue(field.take(try press(kVK_ANSI_Q, [.control, .option])))
        XCTAssertEqual(core.typingShortcut, TypingShortcut(control: true, option: true, key: "A"))
        XCTAssertEqual(field.title, "⌃⌥A")
        system.layOut(.american)

        // Display a warning note when macOS refuses to register the chosen shortcut.
        XCTAssertNil(setting("settings.autotype.shortcut.note", as: NSTextField.self))
        listens = false
        settings.refreshTyping()
        XCTAssertEqual(
            setting("settings.autotype.shortcut.note", as: NSTextField.self)?.stringValue,
            "macOS could not register this shortcut. Another app may already be using it—try choosing a different one."
        )

        // Disabling Auto-Type does not re-prompt for Accessibility and clears the warning.
        box.performClick(nil)
        XCTAssertEqual(core.setting(.autotype).value, 0)
        XCTAssertEqual(system.trustAsked, 1)
        XCTAssertFalse(shortcutBox.isEnabled)
        XCTAssertFalse(field.isEnabled)
        XCTAssertNil(setting("settings.autotype.shortcut.note", as: NSTextField.self))

        // Locking the vault disables Auto-Type settings controls.
        core.lock()
        wait(for: core, toShow: "vault locked") { $0.screen == .locked }
        XCTAssertFalse(box.isEnabled)
        XCTAssertFalse(field.isEnabled)
    }
}
