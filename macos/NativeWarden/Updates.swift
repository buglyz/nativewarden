#if NW_UPDATES
import AppKit
import Sparkle
import UserNotifications

/// Finds and installs new versions with Sparkle, in builds from GitHub Releases.
///
/// Sparkle does the checking, downloading, verifying and installing. The update list and each
/// download are signed with the Ed25519 key whose public half is `SUPublicEDKey`, and the list
/// itself must be signed too (`SURequireSignedFeed`); nothing is downloaded until the user says
/// so (`SUAllowsAutomaticUpdates` is off). See `NativeWarden-Info.plist`.
///
/// What NativeWarden adds is whether checks run on their own, which is the core's
/// `update_checks` setting, and how an update found in the background is announced while the
/// app has no window in front: a notification, which opens Sparkle's window when clicked.
@MainActor
final class Updates: NSObject {
    private var controller: SPUStandardUpdaterController!
    /// Brings NativeWarden forward, so that Sparkle's window is seen.
    var comeForward: () -> Void = {}

    nonisolated private static let notification = "app.nativewarden.update"

    init(checksAutomatically: Bool) {
        super.init()
        controller = SPUStandardUpdaterController(
            startingUpdater: false, updaterDelegate: nil, userDriverDelegate: self)
        controller.updater.automaticallyChecksForUpdates = checksAutomatically
        controller.startUpdater()
        UNUserNotificationCenter.current().delegate = self
    }

    /// Whether a check can start now (false while one is under way).
    var canCheck: Bool { controller.updater.canCheckForUpdates }

    /// Checks now, showing what is found, as Check for Updates… does.
    func checkNow() {
        comeForward()
        controller.checkForUpdates(nil)
    }

    /// Follows the core's `update_checks` setting.
    func checksAutomatically(_ checks: Bool) {
        if controller.updater.automaticallyChecksForUpdates != checks {
            controller.updater.automaticallyChecksForUpdates = checks
        }
    }

    /// Posts a notification that `version` is available, asking for leave to notify once.
    private func announce(_ version: String) {
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert]) { granted, _ in
            guard granted else { return }
            let content = UNMutableNotificationContent()
            content.title = String(localized: "NativeWarden \(version) is available")
            content.body = String(localized: "Click to see what is new and to update.")
            UNUserNotificationCenter.current().add(
                UNNotificationRequest(identifier: Updates.notification, content: content, trigger: nil))
        }
    }

    private func withdrawAnnouncement() {
        let center = UNUserNotificationCenter.current()
        center.removeDeliveredNotifications(withIdentifiers: [Self.notification])
        center.removePendingNotificationRequests(withIdentifiers: [Self.notification])
    }
}

// Sparkle calls its user driver's delegate on the main thread.
extension Updates: @preconcurrency SPUStandardUserDriverDelegate {
    /// NativeWarden often runs with no window, in the menu bar, where Sparkle's window would come
    /// up behind whatever the user is doing. A scheduled check that finds an update shows it at
    /// once only while NativeWarden is in front, and otherwise announces it.
    var supportsGentleScheduledUpdateReminders: Bool { true }

    func standardUserDriverShouldHandleShowingScheduledUpdate(
        _ update: SUAppcastItem, andInImmediateFocus immediateFocus: Bool
    ) -> Bool {
        immediateFocus
    }

    func standardUserDriverWillHandleShowingUpdate(
        _ handleShowingUpdate: Bool, forUpdate update: SUAppcastItem, state: SPUUserUpdateState
    ) {
        if !handleShowingUpdate, !state.userInitiated {
            announce(update.displayVersionString)
        }
    }

    func standardUserDriverDidReceiveUserAttention(forUpdate update: SUAppcastItem) {
        withdrawAnnouncement()
    }

    func standardUserDriverWillFinishUpdateSession() {
        withdrawAnnouncement()
    }
}

extension Updates: UNUserNotificationCenterDelegate {
    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        if response.notification.request.identifier == Updates.notification {
            Task { @MainActor in self.checkNow() }
        }
        completionHandler()
    }

    /// Shows the announcement even while NativeWarden is in front.
    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter, willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .list])
    }
}
#endif
