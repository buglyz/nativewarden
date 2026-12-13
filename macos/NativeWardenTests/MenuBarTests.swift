import AppKit
import XCTest

@testable import NativeWarden

/// Tests for Dock visibility, the menu bar status item, Settings panes, and Open at Login.
///
/// Uses fakes so no real menu bar icon is added, the test runner's Dock presence is
/// unchanged, and no real login item is registered.
@MainActor
final class MenuBarTests: XCTestCase {
    private var stage: Stage!
    private var core: Core { stage.core }

    private func open() throws {
        stage = Stage(core: try makeUnlockedCore(in: self))
    }

    override func tearDown() async throws {
        stage?.close()
        stage = nil
    }

    private func find<View: NSView>(
        _ name: String, in root: NSView?, as type: View.Type = View.self
    ) -> View? {
        func search(_ view: NSView) -> View? {
            if view.isHidden { return nil }
            if view.identifier?.rawValue == name, let match = view as? View { return match }
            return view.subviews.lazy.compactMap(search).first
        }
        return root.flatMap(search)
    }

    func testTheAppIsInTheDockWhileItHasAWindowOrNoIconInTheMenuBar() {
        // Always visible in the Dock while a window is open.
        XCTAssertTrue(AppDelegate.belongsInDock(hasWindows: true, hasStatusIcon: true))
        XCTAssertTrue(AppDelegate.belongsInDock(hasWindows: true, hasStatusIcon: false))
        // When all windows are closed, stay out of the Dock if the menu bar icon is shown.
        XCTAssertFalse(AppDelegate.belongsInDock(hasWindows: false, hasStatusIcon: true))
        // Without a menu bar icon, stay in the Dock so the user can still reopen the window.
        XCTAssertTrue(AppDelegate.belongsInDock(hasWindows: false, hasStatusIcon: false))
    }

    func testTheMenuBarsMenuOffersWhatFitsTheStateOfTheVault() throws {
        func titles(offeringToLock canLock: Bool) -> [String] {
            StatusItemController.menu(offeringToLock: canLock).items
                .filter { !$0.isHidden && !$0.isSeparatorItem }
                .map(\.title)
        }
        XCTAssertEqual(
            titles(offeringToLock: true),
            ["Open NativeWarden", "Lock Vault", "Settings…", "Quit NativeWarden"])
        // "Lock Vault" is hidden when the core says the vault cannot be locked.
        XCTAssertEqual(
            titles(offeringToLock: false), ["Open NativeWarden", "Settings…", "Quit NativeWarden"])

        // The first item reopens the main window; the last quits the app completely.
        let items = StatusItemController.menu(offeringToLock: true).items.filter {
            !$0.isSeparatorItem
        }
        XCTAssertEqual(items.first?.action, #selector(AppDelegate.showMainWindow(_:)))
        XCTAssertEqual(items.last?.action, #selector(NSApplication.terminate(_:)))
        for item in items {
            XCTAssertNotNil(item.action, item.title)
        }
        // The app menu also exposes Quit NativeWarden when a window is open.
        let appMenu = try XCTUnwrap(MainMenu.make().items.first?.submenu)
        let quit = try XCTUnwrap(appMenu.items.last)
        XCTAssertEqual(quit.title, "Quit NativeWarden")
        XCTAssertEqual(quit.action, #selector(NSApplication.terminate(_:)))
        // Closing the last window keeps the app running in the background.
        XCTAssertFalse(
            AppDelegate().applicationShouldTerminateAfterLastWindowClosed(NSApplication.shared))
    }

    func testWhetherTheAppIsInTheMenuBarAndOpenedAtLoginIsChosenInSettings() throws {
        try open()
        let login = FakeLoginItem()
        let settings = SettingsWindowController(
            core: core, deviceUnlocker: stage.device, clipboard: stage.clipboard, loginItem: login, autoFill: FakeAutoFill(), typing: FakeTyping())
        defer { settings.window?.close() }
        func setting<View: NSView>(_ name: String, as type: View.Type) -> View? {
            find(name, in: settings.window?.contentView, as: type)
        }

        // Settings toolbar tabs switch between panes, showing one pane at a time.
        XCTAssertEqual(settings.pane, .general)
        XCTAssertEqual(
            settings.window?.toolbar?.items.map(\.label),
            ["General", "Security", "AutoFill", "Auto-Type", "SSH Agent"])
        XCTAssertNotNil(setting("settings.statusIcon", as: NSButton.self))
        XCTAssertNotNil(setting("settings.websiteIcons", as: NSButton.self))
        XCTAssertNotNil(setting("settings.syncInterval", as: NSPopUpButton.self))
        // Builds that update themselves offer to turn checking off, on the General page.
        XCTAssertNotNil(setting("settings.updateChecks", as: NSButton.self))
        XCTAssertNil(setting("settings.lockTimeout", as: NSPopUpButton.self))
        XCTAssertNil(setting("settings.browser", as: NSButton.self))
        XCTAssertNil(setting("settings.autotype", as: NSButton.self))
        XCTAssertNil(setting("settings.sshAgent", as: NSButton.self))
        if let window = settings.window {
            render(window, as: "settings-general")
        }
        settings.show(.security)
        XCTAssertNil(setting("settings.statusIcon", as: NSButton.self))
        XCTAssertNotNil(setting("settings.lockTimeout", as: NSPopUpButton.self))
        XCTAssertNotNil(setting("settings.unlock.fingerprint", as: NSButton.self))
        if let window = settings.window {
            render(window, as: "settings-security")
        }
        settings.show(.autoFill)
        XCTAssertNotNil(setting("settings.autoFill.status", as: NSTextField.self))
        XCTAssertNotNil(setting("settings.browser", as: NSButton.self))
        XCTAssertNotNil(setting("settings.browserFillsAtOnce", as: NSButton.self))
        XCTAssertNotNil(setting("settings.never.none", as: NSTextField.self))
        XCTAssertNil(setting("settings.statusIcon", as: NSButton.self))
        if let window = settings.window {
            render(window, as: "settings-autofill-page")
        }
        settings.show(.typing)
        XCTAssertNotNil(setting("settings.autotype", as: NSButton.self))
        XCTAssertNotNil(setting("settings.autotype.shortcut", as: ShortcutField.self))
        XCTAssertNil(setting("settings.browser", as: NSButton.self))
        if let window = settings.window {
            render(window, as: "settings-typing-page")
        }
        settings.show(.ssh)
        XCTAssertNotNil(setting("settings.sshAgent", as: NSButton.self))
        XCTAssertNil(setting("settings.lockTimeout", as: NSPopUpButton.self))

        // Keep each settings pane compact enough to fit comfortably on the smallest Mac
        // display; longer guidance lives in each pane's help popover.
        for pane in SettingsWindowController.Pane.allCases {
            settings.show(pane)
            let height = try XCTUnwrap(settings.window).frame.height
            XCTAssertLessThan(height, 480, "Settings pane \(pane.label) is \(height) points tall")
            let help = setting("settings.help.\(pane.rawValue)", as: NSButton.self)
            XCTAssertEqual(help != nil, pane.help != nil, pane.label)
            XCTAssertNil(settings.helpShown, "previous pane's help popover should be closed")
            guard let help else { continue }
            help.performClick(nil)
            let shown = try XCTUnwrap(settings.helpShown?.contentViewController?.view)
            XCTAssertEqual(
                find("settings.help.text", in: shown, as: NSTextField.self)?.stringValue,
                pane.help)
            // Render the popover content in an off-screen window for screenshot review.
            if let controller = settings.helpShown?.contentViewController {
                let drawn = NSWindow(contentViewController: controller)
                drawn.isReleasedWhenClosed = false
                render(drawn, as: "settings-help-\(pane.rawValue)")
                drawn.close()
            }
        }
        XCTAssertTrue(SettingsWindowController.Pane.typing.help?.contains("apptitle://") == true)
        XCTAssertTrue(SettingsWindowController.Pane.autoFill.help?.contains("Never for This Site") == true)
        XCTAssertNil(SettingsWindowController.Pane.general.help)
        settings.show(.general)
        XCTAssertNil(settings.helpShown)

        // Menu bar icon is enabled by default and toggles the core setting.
        let status = try XCTUnwrap(setting("settings.statusIcon", as: NSButton.self))
        XCTAssertEqual(status.title, "Show NativeWarden in the menu bar")
        XCTAssertEqual(status.state, .on)
        XCTAssertEqual(core.setting(.statusIcon).value, 1)
        status.performClick(nil)
        XCTAssertEqual(core.setting(.statusIcon).value, 0)
        status.performClick(nil)
        XCTAssertEqual(core.setting(.statusIcon).value, 1)

        // Open at Login is managed by macOS, so the checkbox delegates to `LoginItem` and
        // reflects its reported state.
        let box = try XCTUnwrap(setting("settings.openAtLogin", as: NSButton.self))
        XCTAssertEqual(box.state, .off)
        XCTAssertTrue(box.isEnabled)
        box.performClick(nil)
        XCTAssertEqual(login.changes, [true])
        XCTAssertEqual(box.state, .on)
        // If macOS rejects the change, the checkbox stays off and displays the error.
        login.isEnabled = false
        settings.refreshLoginItem()
        login.nextFailure = NSError(
            domain: "test", code: 1,
            userInfo: [NSLocalizedDescriptionKey: "The system would not have it."])
        box.performClick(nil)
        XCTAssertEqual(box.state, .off)
        XCTAssertEqual(
            setting("settings.openAtLogin.note", as: NSTextField.self)?.stringValue,
            "The system would not have it.")
        // Any follow-up guidance (such as approval in System Settings) is shown beneath it.
        login.isEnabled = true
        login.note = "Allow it in System Settings, under General and Login Items."
        settings.refreshLoginItem()
        XCTAssertEqual(box.state, .on)
        XCTAssertEqual(
            setting("settings.openAtLogin.note", as: NSTextField.self)?.stringValue, login.note)
        // On unsupported systems, the checkbox is disabled and explains why.
        login.unavailability = "Opening at login needs macOS 13 or later."
        settings.refreshLoginItem()
        XCTAssertFalse(box.isEnabled)
        XCTAssertEqual(
            setting("settings.openAtLogin.note", as: NSTextField.self)?.stringValue,
            "Opening at login needs macOS 13 or later.")
    }
}
