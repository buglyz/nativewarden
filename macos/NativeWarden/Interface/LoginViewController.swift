import AppKit

/// Logged-out screen for entering server URL, email, master password, and (when required)
/// a two-step login or device verification code.
///
/// The core drives which step is active (`Snapshot.challenge`), any error message
/// (`Snapshot.problem`), and form state (`Snapshot.login`). This controller renders that state
/// and forwards user input back to the core.
final class LoginViewController: NSViewController, NSTextFieldDelegate {
    private let core: Core

    private let serverField = NSTextField()
    private let serverWarning = NSTextField.paragraph(
        String(
            localized:
                "This address uses unencrypted HTTP. Your login credentials will be sent without encryption."))
    /// Explicit opt-in required to allow logging in over plain HTTP; otherwise the core refuses.
    private let unencryptedBox = NSButton()
    private let emailField = NSTextField()
    private let passwordField = NSSecureTextField()

    private let instructions = NSTextField.paragraph()
    private let providerPopUp = NSPopUpButton()
    private let codeField = NSTextField()
    private let sendEmailButton = NSButton()

    private let problemView = ProblemView(named: "login.problem")
    private let spinner = NSProgressIndicator()
    private let cancelButton = NSButton()
    private let submitButton = NSButton()

    private var credentialRows: [NSView] = []
    private var challengeRows: [NSView] = []
    private var providerRow = NSView()
    private var sendEmailRow = NSView()

    /// Tracks the last displayed challenge so step transitions reset the form cleanly.
    private var shownChallenge: Challenge?
    private var hasShownOnce = false

    init(core: Core) {
        self.core = core
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view controller is created programmatically.")
    }

    override func loadView() {
        let emblem = centered(Emblem(symbol: .vault, described: "NativeWarden"))
        let title = NSTextField(labelWithString: String(localized: "Log In to Your Vault"))
        title.font = .systemFont(ofSize: 22, weight: .semibold)
        title.alignment = .center
        let subtitle = NSTextField.paragraph(
            String(localized: "Connect to Bitwarden or a self-hosted server."))
        subtitle.alignment = .center
        subtitle.textColor = .secondaryLabelColor

        serverField.stringValue = core.snapshot.login.server
        serverField.placeholderString = Core.defaultServer
        serverField.delegate = self
        serverField.named("login.server")
        let serverWarningText = serverWarning
        serverWarningText.textColor = .systemOrange
        serverWarningText.font = .preferredFont(forTextStyle: .subheadline)
        serverWarningText.named("login.serverWarning")
        unencryptedBox.setButtonType(.switch)
        unencryptedBox.title = String(localized: "Allow unencrypted HTTP login anyway")
        unencryptedBox.target = self
        unencryptedBox.action = #selector(unencryptedChanged)
        unencryptedBox.named("login.allowUnencrypted")

        emailField.placeholderString = String(localized: "you@example.com")
        emailField.named("login.email")
        passwordField.named("login.password")

        providerPopUp.target = self
        providerPopUp.action = #selector(providerChanged)
        providerPopUp.named("login.provider")
        codeField.named("login.code")
        sendEmailButton.title = String(localized: "Send Email Code")
        sendEmailButton.bezelStyle = .rounded
        sendEmailButton.target = self
        sendEmailButton.action = #selector(sendEmailCode)
        sendEmailButton.named("login.sendEmail")

        spinner.style = .spinning
        spinner.controlSize = .small
        spinner.isDisplayedWhenStopped = false
        cancelButton.title = String(localized: "Cancel")
        cancelButton.bezelStyle = .rounded
        cancelButton.target = self
        cancelButton.action = #selector(cancel)
        cancelButton.keyEquivalent = "\u{1b}"
        cancelButton.named("login.cancel")
        submitButton.bezelStyle = .rounded
        submitButton.target = self
        submitButton.action = #selector(submit)
        submitButton.keyEquivalent = "\r"
        submitButton.named("login.submit")

        let serverRow = captioned(String(localized: "Server"), serverField)
        let emailRow = captioned(String(localized: "Email"), emailField)
        let passwordRow = captioned(String(localized: "Master Password"), passwordField)
        credentialRows = [serverRow, serverWarning, unencryptedBox, emailRow, passwordRow]

        providerRow = captioned(String(localized: "Method"), providerPopUp)
        let codeRow = captioned(String(localized: "Code"), codeField)
        sendEmailRow = row([sendEmailButton, spacer()])
        challengeRows = [instructions, providerRow, codeRow, sendEmailRow]

        for control in [serverField, emailField, passwordField, codeField] as [NSControl] {
            control.controlSize = .large
            (control as? NSTextField)?.font = .systemFont(
                ofSize: NSFont.systemFontSize(for: .large))
        }
        for button in [cancelButton, submitButton, sendEmailButton] {
            button.controlSize = .large
        }
        providerPopUp.controlSize = .large

        let buttons = row([spacer(), spinner, cancelButton, submitButton])
        let form = column(
            [emblem, title, subtitle] + credentialRows + challengeRows + [problemView, buttons],
            spacing: 12)
        form.setCustomSpacing(16, after: emblem)
        form.setCustomSpacing(4, after: title)
        form.setCustomSpacing(24, after: subtitle)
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
        update()
    }

    override func viewDidAppear() {
        super.viewDidAppear()
        focusFirstField()
    }

    // MARK: User Actions

    @objc private func submit() {
        if core.snapshot.challenge == nil {
            // The core already holds the server URL and unencrypted-HTTP opt-in state.
            core.login(email: emailField.stringValue, password: passwordField.stringValue)
        } else {
            core.answerCode(codeField.stringValue)
        }
    }

    @objc private func cancel() {
        core.cancelLogin()
    }

    @objc private func sendEmailCode() {
        core.requestEmailCode()
    }

    @objc private func providerChanged() {
        core.chooseTwoFactor(providerPopUp.indexOfSelectedItem)
    }

    @objc private func unencryptedChanged() {
        core.setLoginAllowsUnencrypted(unencryptedBox.state == .on)
    }

    func controlTextDidChange(_ notification: Notification) {
        // Only `serverField` assigns this controller as its delegate.
        core.setLoginServer(serverField.stringValue)
    }

    // MARK: Snapshot Updates

    private func update() {
        let snapshot = core.snapshot
        if !hasShownOnce || snapshot.challenge != shownChallenge {
            hasShownOnce = true
            shownChallenge = snapshot.challenge
            startStep(for: snapshot.challenge)
        }
        problemView.show(snapshot.problem)
        updateControls()
    }

    /// Configures form visibility and focus when transitioning between credentials and a challenge.
    private func startStep(for challenge: Challenge?) {
        codeField.stringValue = ""
        providerPopUp.removeAllItems()
        if case .twoFactor(let providers) = challenge {
            // The core supplies the ordered list of available two-step providers.
            providerPopUp.addItems(withTitles: providers.map(\.label))
        }

        for row in credentialRows { row.isHidden = challenge != nil }
        for row in challengeRows { row.isHidden = challenge == nil }
        cancelButton.isHidden = challenge == nil
        if isViewLoaded, view.window != nil {
            focusFirstField()
        }
    }

    /// Updates control titles, visibility, and enabled states from the current snapshot.
    private func updateControls() {
        let snapshot = core.snapshot
        let form = snapshot.login
        let isBusy = snapshot.activity == .loggingIn

        // The credential step can always be submitted; challenge steps depend on provider support.
        var takesCode = true
        switch snapshot.challenge {
        case nil:
            // The core tracks whether the URL requires an HTTP warning and whether the user
            // has acknowledged it for this address.
            serverWarning.isHidden = !form.warnsUnencrypted
            unencryptedBox.isHidden = !form.warnsUnencrypted
            unencryptedBox.state = form.allowsUnencrypted ? .on : .off
        case .twoFactor(let providers):
            if providers.indices.contains(form.chosenMethod) {
                providerPopUp.selectItem(at: form.chosenMethod)
                instructions.stringValue = providers[form.chosenMethod].instructions
            }
            providerRow.isHidden = !form.offersMethods
            sendEmailRow.isHidden = !form.offersEmailCode
            takesCode = form.takesCode
        case .deviceVerification:
            instructions.stringValue = String(
                localized:
                    "This device isn’t recognized yet. Enter the verification code sent to your email address."
            )
            providerRow.isHidden = true
            sendEmailRow.isHidden = true
            takesCode = form.takesCode
        }

        submitButton.title =
            snapshot.challenge == nil
            ? String(localized: "Log In") : String(localized: "Continue")
        if isBusy {
            spinner.startAnimation(nil)
        } else {
            spinner.stopAnimation(nil)
        }
        for control: NSControl in [
            serverField, unencryptedBox, emailField, passwordField, providerPopUp, sendEmailButton,
        ] {
            control.isEnabled = !isBusy
        }
        codeField.isEnabled = !isBusy && takesCode
        submitButton.isEnabled = !isBusy && takesCode
    }

    private func focusFirstField() {
        let field: NSTextField
        if core.snapshot.challenge != nil {
            field = codeField
        } else if emailField.stringValue.isEmpty {
            field = emailField
        } else {
            field = passwordField
        }
        view.window?.makeFirstResponder(field)
    }
}
