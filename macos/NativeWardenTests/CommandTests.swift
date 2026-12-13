import AppKit
import XCTest

@testable import NativeWarden

/// Main menu bar items, keyboard shortcuts, and command validation.
@MainActor
final class CommandTests: XCTestCase {
    /// Returns every actionable menu item along with its menu path.
    private func commands(in menu: NSMenu, under path: String = "") -> [(String, NSMenuItem)] {
        menu.items.flatMap { item -> [(String, NSMenuItem)] in
            let name = path.isEmpty ? item.title : "\(path) > \(item.title)"
            if let submenu = item.submenu { return commands(in: submenu, under: name) }
            return item.action == nil ? [] : [(name, item)]
        }
    }

    func testTheOneWindowTakesNoTabs() throws {
        // macOS automatically adds tab bar commands to the View menu for windows that allow
        // tabbing. This is a single-window app, so tabbing is disabled on its window.
        // (macOS removes the menu items during full app launch, which unit tests do not run.)
        let stage = Stage(core: try makeCore(in: self))
        defer { stage.close() }
        XCTAssertEqual(stage.window.tabbingMode, .disallowed)
        // The menu we construct should not include any tab commands either.
        let titles = commands(in: MainMenu.make()).map(\.0)
        XCTAssertFalse(titles.contains { $0.localizedCaseInsensitiveContains("tab") }, "\(titles)")
    }

    func testEveryMenuCommandHasSomeoneToCarryItOut() {
        // Selectors are untyped, so an unimplemented action silently renders as a permanently
        // disabled menu item. Verify every menu item has a handler.
        let delegate = AppDelegate()
        let recipients: [AnyClass] = [NSApplication.self, NSWindow.self, NSText.self, UndoManager.self]
        for (name, item) in commands(in: MainMenu.make()) {
            let action = item.action!
            let isHandled =
                delegate.responds(to: action)
                || recipients.contains { $0.instancesRespond(to: action) }
            XCTAssertTrue(isHandled, "no responder implements \(name) (\(action))")
        }
    }

    func testCheckForUpdatesIsInTheAppMenuBelowAbout() throws {
        // Where Mac apps that update themselves put it, and only in builds that do.
        let appMenu = try XCTUnwrap(MainMenu.make().items.first?.submenu)
        let titles = appMenu.items.map(\.title)
        XCTAssertEqual(titles.prefix(2), ["About NativeWarden", "Check for Updates…"])
        XCTAssertEqual(appMenu.items[1].action, #selector(AppDelegate.checkForUpdates(_:)))
        // Sparkle is not started in tests, so there is nothing to check with and it is disabled.
        let stage = Stage(core: try makeCore(in: self))
        defer { stage.close() }
        XCTAssertFalse(stage.offers(#selector(AppDelegate.checkForUpdates(_:))))
    }

    func testNoTwoMenuCommandsShareAShortcut() {
        var seen: [String: String] = [:]
        for (name, item) in commands(in: MainMenu.make()) where !item.keyEquivalent.isEmpty {
            let shortcut = "\(item.keyEquivalentModifierMask.rawValue)+\(item.keyEquivalent)"
            XCTAssertNil(seen[shortcut], "\(name) shares a shortcut with \(seen[shortcut] ?? "")")
            seen[shortcut] = name
        }
    }

    func testWithNobodyLoggedInThereIsNothingToLockSyncOrCopy() throws {
        let stage = Stage(core: try makeCore(in: self))
        defer { stage.close() }
        let delegate = stage.delegate

        let unavailable: [Selector] = [
            #selector(AppDelegate.syncVault(_:)), #selector(AppDelegate.lockVault(_:)),
            #selector(AppDelegate.logOut(_:)), #selector(AppDelegate.findInVault(_:)),
            #selector(AppDelegate.copyUsername(_:)), #selector(AppDelegate.copyPassword(_:)),
            #selector(AppDelegate.copyVerificationCode(_:)),
        ]
        for action in unavailable {
            let item = NSMenuItem(title: "", action: action, keyEquivalent: "")
            XCTAssertFalse(delegate.validateUserInterfaceItem(item), "\(action)")
            // Toolbar items go through the same validation path.
            let button = NSToolbarItem(itemIdentifier: NSToolbarItem.Identifier("test"))
            button.action = action
            XCTAssertFalse(delegate.validateUserInterfaceItem(button), "\(action)")
        }
        let window = NSMenuItem(
            title: "", action: #selector(AppDelegate.showMainWindow(_:)), keyEquivalent: "")
        XCTAssertTrue(delegate.validateUserInterfaceItem(window))
    }

    func testADelegateWithNoCoreOffersNothing() {
        let item = NSMenuItem(
            title: "", action: #selector(AppDelegate.showMainWindow(_:)), keyEquivalent: "")
        XCTAssertFalse(AppDelegate().validateUserInterfaceItem(item))
    }
}
