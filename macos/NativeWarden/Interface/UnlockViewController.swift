import AppKit

/// Lock screen for unlocking the vault with the master password or device biometrics
/// (Touch ID / Apple Watch), or logging out.
final class UnlockViewController: NSViewController {
    private let core: Core
    private let deviceUnlocker: any DeviceUnlocker
    /// `true` if the app launched directly into the locked screen (not just locked manually).
    /// Used to decide whether to trigger an automatic biometric unlock prompt.
    private let cameWithTheApp: Bool
    private let deviceButton = NSButton()
    private let deviceProblem = NSTextField.paragraph()
    /// Banner shown when an SSH agent request is waiting for the vault to unlock.
    private let sshNote = NSTextField.paragraph()
    private var sshBanner: NSView?
    /// Banner shown when an auto-type request is waiting for the vault to unlock.
    private let typingNote = NSTextField.paragraph()
    private var typingBanner: NSView?
    /// Whether a Touch ID / Apple Watch authentication prompt is currently active.
    private(set) var isAskingDevice = false

    private let accountLabel = NSTextField(labelWithString: "")
    private let serverLabel = NSTextField(labelWithString: "")
    private let passwordField = NSSecureTextField()
    private let problemView = ProblemView(named: "unlock.problem")
    private let spinner = NSProgressIndicator()
    private let logOutButton = NSButton()
    private let unlockButton = NSButton()

    init(core: Core, deviceUnlocker: any DeviceUnlocker, cameWithTheApp: Bool) {
        self.core = core
        self.deviceUnlocker = deviceUnlocker
        self.cameWithTheApp = cameWithTheApp
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view controller is created programmatically.")
    }

    override func loadView() {
        let lock = centered(
            Emblem(symbol: .locked, described: String(localized: "Locked"), isMuted: true))

        accountLabel.font = .systemFont(ofSize: 15, weight: .semibold)
        accountLabel.alignment = .center
        accountLabel.lineBreakMode = .byTruncatingMiddle
        accountLabel.named("unlock.account")
        serverLabel.font = .systemFont(ofSize: 11.5)
        serverLabel.textColor = .secondaryLabelColor
        serverLabel.alignment = .center
        serverLabel.lineBreakMode = .byTruncatingMiddle
        serverLabel.named("unlock.server")

        let title = NSTextField(labelWithString: String(localized: "Vault Locked"))
        title.font = .systemFont(ofSize: 22, weight: .semibold)
        title.alignment = .center

        let identity = column([accountLabel, serverLabel], spacing: 2)
        let accountPill = PillView(content: identity, horizontal: 14, vertical: 9)

        passwordField.named("unlock.password")

        spinner.style = .spinning
        spinner.controlSize = .small
        spinner.isDisplayedWhenStopped = false
        logOutButton.title = String(localized: "Log Out…")
        logOutButton.bezelStyle = .rounded
        logOutButton.target = self
        logOutButton.action = #selector(askToLogOut)
        logOutButton.named("unlock.logOut")
        unlockButton.title = String(localized: "Unlock")
        unlockButton.bezelStyle = .rounded
        unlockButton.target = self
        unlockButton.action = #selector(unlock)
        unlockButton.keyEquivalent = "\r"
        unlockButton.named("unlock.submit")

        passwordField.controlSize = .large
        passwordField.font = .systemFont(ofSize: NSFont.systemFontSize(for: .large))
        passwordField.placeholderString = String(localized: "Master Password")
        for button in [logOutButton, unlockButton] {
            button.controlSize = .large
        }
        // Title and icon are updated dynamically based on enrolled unlock methods.
        deviceButton.imagePosition = .imageLeading
        deviceButton.bezelStyle = .rounded
        deviceButton.controlSize = .large
        deviceButton.target = self
        deviceButton.action = #selector(useDevice)
        deviceButton.named("unlock.device")
        deviceProblem.textColor = .secondaryLabelColor
        deviceProblem.font = .preferredFont(forTextStyle: .subheadline)
        deviceProblem.isHidden = true
        deviceProblem.named("unlock.deviceProblem")
        sshNote.font = .preferredFont(forTextStyle: .subheadline)
        sshNote.named("unlock.sshRequest")
        let sshBanner = PillView(content: sshNote, tint: .controlAccentColor, horizontal: 12, vertical: 8)
        sshBanner.isHidden = true
        self.sshBanner = sshBanner
        typingNote.font = .preferredFont(forTextStyle: .subheadline)
        typingNote.named("unlock.typing")
        let typingBanner = PillView(
            content: typingNote, tint: .controlAccentColor, horizontal: 12, vertical: 8)
        typingBanner.isHidden = true
        self.typingBanner = typingBanner

        let buttons = row([logOutButton, spacer(), spinner, deviceButton, unlockButton])
        let form = column(
            [
                lock, title, accountPill, sshBanner, typingBanner,
                captioned(String(localized: "Master Password"), passwordField), problemView,
                deviceProblem, buttons,
            ], spacing: 12)
        form.setCustomSpacing(16, after: lock)
        form.setCustomSpacing(12, after: title)
        form.setCustomSpacing(20, after: accountPill)
        form.setCustomSpacing(14, after: sshBanner)
        form.setCustomSpacing(14, after: typingBanner)
        form.setCustomSpacing(16, after: problemView)
        form.translatesAutoresizingMaskIntoConstraints = false

        let card = AuthCardView(content: form, width: 396)
        let container = NSView()
        container.addSubview(card)
        NSLayoutConstraint.activate([
            card.centerXAnchor.constraint(equalTo: container.centerXAnchor),
            card.centerYAnchor.constraint(equalTo: container.centerYAnchor),
            card.topAnchor.constraint(greaterThanOrEqualTo: container.topAnchor, constant: 28),
            card.bottomAnchor.constraint(
                lessThanOrEqualTo: container.bottomAnchor, constant: -24),
        ])
        view = container
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        core.follow(self) { $0.update() }
        NotificationCenter.default.addObserver(
            self, selector: #selector(appBecameActive),
            name: NSApplication.didBecomeActiveNotification, object: nil)
        update()
    }

    override func viewDidAppear() {
        super.viewDidAppear()
        view.window?.makeFirstResponder(passwordField)
        if cameWithTheApp, NSApp.isActive {
            core.notePresent()
        }
    }

    /// Notifies the core when the user brings NativeWarden back to the front.
    ///
    /// The core prompts for biometrics at most once per appearance because dismissing the system
    /// Touch ID dialog reactivates NativeWarden; prompting unconditionally on activation would
    /// immediately re-open a prompt the user just canceled.
    @objc func appBecameActive() {
        // Availability can change when an Apple Watch or Touch ID keyboard connects/disconnects.
        update()
        if view.window?.isVisible == true {
            core.notePresent()
        }
    }

    /// Enrolled device unlock methods in display order. The unlock button is shown whenever
    /// at least one method is enrolled.
    var offeredProofs: [DeviceProof] {
        guard core.snapshot.deviceUnlock, let handle = core.deviceUnlockHandle else { return [] }
        return deviceUnlocker.proofs(for: handle).inOrder
    }

    /// Enrolled device unlock methods that are currently available.
    var usableProofs: [DeviceProof] {
        offeredProofs.filter { deviceUnlocker.unavailability(of: $0) == nil }
    }

    /// Prompts for Touch ID / Apple Watch authentication to retrieve the unlock key and unlock
    /// the vault. Cancellation is silent; errors display a message below the form.
    ///
    /// We still attempt authentication even if preflight checks report no method available,
    /// because Apple Watch proximity checks are heuristic and should not block a valid unlock.
    /// If authentication then fails, the preflight reason is shown as the clearer explanation.
    @objc func useDevice() {
        let offered = offeredProofs
        guard !offered.isEmpty, !isAskingDevice, core.snapshot.activity == .idle,
            let handle = core.deviceUnlockHandle
        else { return }
        isAskingDevice = true
        deviceProblem.isHidden = true
        update()
        // If an SSH request is waiting and doesn't require an explicit alert confirmation,
        // include its details in the Touch ID reason string.
        let waiting = core.snapshot.sshRequest
        let reason =
            waiting.flatMap { $0.inWords ? nil : $0.proofReason }
            ?? String(localized: "unlock your vault")
        Task { @MainActor [weak self, core, deviceUnlocker] in
            var failure: String?
            // Report the outcome to the core, which unlocks the vault and resolves any waiting
            // SSH request if biometric approval is sufficient.
            do {
                var secret = try await deviceUnlocker.secret(for: handle, reason: reason)
                core.deviceAnswered(.proved, secret: secret, about: waiting?.id)
                secret.resetBytes(in: 0..<secret.count)
            } catch DeviceUnlockError.cancelled {
                core.deviceAnswered(.declined, about: waiting?.id)
            } catch DeviceUnlockError.failed(let why) {
                failure = why
                core.deviceAnswered(.failed, about: waiting?.id)
            } catch {
                failure = error.localizedDescription
                core.deviceAnswered(.failed, about: waiting?.id)
            }
            guard let self else { return }
            self.isAskingDevice = false
            if let failure {
                // Prefer specific unavailability reasons when every enrolled method is unavailable.
                let reasons = offered.compactMap(deviceUnlocker.unavailability)
                self.deviceProblem.stringValue =
                    reasons.count == offered.count ? reasons.joined(separator: " ") : failure
                self.deviceProblem.isHidden = false
            }
            self.update()
        }
    }

    @objc private func unlock() {
        core.unlock(password: passwordField.stringValue)
    }

    /// Requests log out; the core prompts for confirmation before removing local vault data.
    @objc private func askToLogOut() {
        core.logOut()
    }

    private func update() {
        let snapshot = core.snapshot
        let isBusy = snapshot.activity == .unlocking

        accountLabel.stringValue = snapshot.account?.email ?? ""
        serverLabel.stringValue = snapshot.account?.server ?? ""
        problemView.show(snapshot.problem)
        if snapshot.problem?.kind == .wrongPassword, !isBusy {
            // Select the password field so the user can immediately retype.
            passwordField.selectText(nil)
        }

        if isBusy {
            spinner.startAnimation(nil)
        } else {
            spinner.stopAnimation(nil)
        }
        passwordField.isEnabled = !isBusy
        unlockButton.isEnabled = !isBusy
        logOutButton.isEnabled = !isBusy
        // Label the button with the first currently available method (or the first enrolled one
        // as fallback). macOS's authentication sheet automatically offers all enrolled methods.
        let offered = offeredProofs
        let shown = offered.first { deviceUnlocker.unavailability(of: $0) == nil } ?? offered.first
        deviceButton.isHidden = shown == nil
        deviceButton.isEnabled = !isBusy && !isAskingDevice

        // Show context banners if an SSH request or auto-type request is waiting for unlock.
        let waiting = snapshot.sshRequest
        sshNote.stringValue = waiting?.waitingNote ?? ""
        sshBanner?.isHidden = waiting == nil
        let typing = snapshot.typing.flatMap { $0.stage == .unlock ? $0 : nil }
        typingNote.stringValue = typing?.waitingNote ?? ""
        typingBanner?.isHidden = typing == nil
        let asked = waiting.flatMap { snapshot.sshQuestion == .device ? $0 : nil }
        // Only trigger biometric prompts while this view controller is attached to a window.
        let isUp = view.window != nil
        if asked != nil || snapshot.asksDevice, isUp, !isAskingDevice, !isBusy {
            if usableProofs.isEmpty {
                // Report unavailability to the core instead of popping up a guaranteed-to-fail dialog.
                core.deviceAnswered(.unavailable, about: asked?.id)
            } else {
                useDevice()
            }
        }
        if let shown, deviceButton.title != shown.name {
            deviceButton.title = shown.name
            deviceButton.image = shown.symbol.image(shown.name)
            deviceButton.toolTip = String(localized: "Unlock with \(shown.name)")
        }
    }
}

extension NSAlert {
    /// Builds a confirmation alert before logging out of the account.
    static func logOutConfirmation(email: String) -> NSAlert {
        let alert = NSAlert()
        alert.alertStyle = .warning
        if email.isEmpty {
            alert.messageText = String(localized: "Log out?")
        } else {
            alert.messageText = String(localized: "Log out of \(email)?")
        }
        alert.informativeText = String(
            localized:
                "The local copy of your vault on this Mac will be removed. Your data remains safe on the server, and you can log in again at any time."
        )
        alert.addButton(withTitle: String(localized: "Log Out")).hasDestructiveAction = true
        alert.addButton(withTitle: String(localized: "Cancel"))
        return alert
    }
}
