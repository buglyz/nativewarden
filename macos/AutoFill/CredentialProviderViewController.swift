import AuthenticationServices

/// AutoFill credential provider entry point loaded by macOS (`NSExtensionPrincipalClass`).
///
/// The system interacts with the extension in three ways:
/// - **QuickType / inline suggestion:** Requests a specific login or passkey without UI first,
///   falling back to UI if the vault is locked or the item requires master password reprompt.
/// - **Credential list:** Prompts the user to pick from matching logins, verification codes, or
///   passkeys.
/// - **Passkey registration:** Asks where to save a passkey a website wants to create
///   (macOS 14 and later, like every passkey request).
///
/// All UI and app communication are handled by `FillViewController`; this class bridges
/// AuthenticationServices requests and responses.
final class CredentialProviderViewController: ASCredentialProviderViewController {
    override func loadView() {
        // Prevent macOS AutoFill from suggesting credentials inside the extension's own password
        // fields. Must run before any text field becomes first responder.
        OwnFields.keepAutoFillOut()
        view = NSView(frame: NSRect(x: 0, y: 0, width: 420, height: 440))
        preferredContentSize = view.frame.size
    }

    // MARK: Credential Lists

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        show(.password, record: nil, for: serviceIdentifiers)
    }

    @available(macOS 15.0, *)
    override func prepareOneTimeCodeCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier]
    ) {
        show(.code, record: nil, for: serviceIdentifiers)
    }

    /// A website asks to sign in with a passkey and the user chose NativeWarden from the
    /// system's list: offer the website's passkeys, and its logins for a password instead.
    @available(macOS 14.0, *)
    override func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier],
        requestParameters: ASPasskeyCredentialRequestParameters
    ) {
        let request = FillViewController.PasskeyRequest(
            relyingParty: requestParameters.relyingPartyIdentifier,
            clientDataHash: requestParameters.clientDataHash,
            allowed: requestParameters.allowedCredentials)
        show(.passkey(request), record: nil, for: serviceIdentifiers)
    }

    /// A website asks to create a passkey: ask which login keeps it, then create and save it.
    @available(macOS 14.0, *)
    override func prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest) {
        guard let request = registrationRequest as? ASPasskeyCredentialRequest,
            let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity
        else {
            return cancel(.failed)
        }
        var new = NewPasskey(
            relyingParty: identity.relyingPartyIdentifier, userName: identity.userName,
            userHandle: identity.userHandle, clientDataHash: request.clientDataHash)
        new.algorithms = request.supportedAlgorithms.map(\.rawValue)
        if #available(macOS 15.0, *) {
            new.excluded = request.excludedCredentials?.map(\.credentialID) ?? []
        }
        show(.newPasskey(new), record: nil, for: [identity.serviceIdentifier])
    }

    // MARK: Silent Fulfillment

    // Legacy macOS 13 entry point (passwords only).
    override func provideCredentialWithoutUserInteraction(
        for credentialIdentity: ASPasswordCredentialIdentity
    ) {
        giveQuietly(.password, record: credentialIdentity.recordIdentifier)
    }

    @available(macOS 14.0, *)
    override func provideCredentialWithoutUserInteraction(
        for credentialRequest: any ASCredentialRequest
    ) {
        guard let wanted = Self.wanted(by: credentialRequest) else {
            return cancel(.failed)
        }
        // A passkey is found by its credential ID, which its request carries.
        let record = credentialRequest.credentialIdentity.recordIdentifier
        giveQuietly(wanted, record: credentialRequest.type == .passkeyAssertion ? record ?? "" : record)
    }

    // MARK: Interactive Fulfillment

    override func prepareInterfaceToProvideCredential(
        for credentialIdentity: ASPasswordCredentialIdentity
    ) {
        show(
            .password, record: credentialIdentity.recordIdentifier,
            for: [credentialIdentity.serviceIdentifier])
    }

    @available(macOS 14.0, *)
    override func prepareInterfaceToProvideCredential(
        for credentialRequest: any ASCredentialRequest
    ) {
        guard let wanted = Self.wanted(by: credentialRequest) else {
            return cancel(.failed)
        }
        let identity = credentialRequest.credentialIdentity
        show(wanted, record: identity.recordIdentifier, for: [identity.serviceIdentifier])
    }

    // MARK: Request Handling

    /// Maps an `ASCredentialRequest` to what it asks for: a password, a verification code, or a
    /// signature by the passkey the user chose in the system's list.
    @available(macOS 14.0, *)
    private static func wanted(by request: any ASCredentialRequest) -> FillViewController.Wanted? {
        if request.type == .password {
            return .password
        }
        if request.type == .passkeyAssertion {
            guard let request = request as? ASPasskeyCredentialRequest,
                let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity
            else { return nil }
            return .passkey(
                FillViewController.PasskeyRequest(
                    relyingParty: identity.relyingPartyIdentifier,
                    clientDataHash: request.clientDataHash,
                    credentialID: identity.credentialID))
        }
        if #available(macOS 15.0, *), request.type == .oneTimeCode {
            return .code
        }
        return nil
    }

    /// Creates a `Filler` client configured with the requesting service identifiers, or `nil`
    /// if this build lacks an App Group container.
    private func filler(for identifiers: [ASCredentialServiceIdentifier]) -> Filler? {
        // Verify that the peer process is our signed host app before sending any request.
        guard let socket = FillPlace.socket,
            let filler = Filler(socket: socket.path, peers: .ownCode)
        else {
            return nil
        }
        for identifier in identifiers {
            filler.addTarget(identifier.identifier, isURL: identifier.type == .URL)
        }
        return filler
    }

    private func giveQuietly(_ wanted: FillViewController.Wanted, record: String?) {
        guard let record, let filler = filler(for: []) else {
            return cancel(.failed)
        }
        Task { @MainActor in
            let outcome = await FillViewController.withoutInterface(
                filler: filler, wanted: wanted, record: record)
            if let outcome {
                complete(outcome, of: wanted)
            } else {
                cancel(.userInteractionRequired)
            }
        }
    }

    private func show(
        _ wanted: FillViewController.Wanted, record: String?,
        for identifiers: [ASCredentialServiceIdentifier]
    ) {
        guard let filler = filler(for: identifiers) else {
            return cancel(.failed)
        }
        let fill = FillViewController(
            filler: filler, wanted: wanted, record: record,
            subject: identifiers.first.map(Self.subject)
        ) { [weak self] outcome in
            self?.complete(outcome, of: wanted)
        }
        fill.openApp = Self.openApp
        addChild(fill)
        view.addSubview(fill.view)
        fill.view.pinEdges(to: view)
        fill.start()
    }

    private func complete(
        _ outcome: FillViewController.Outcome, of wanted: FillViewController.Wanted
    ) {
        switch outcome {
        case .passkey(let assertion):
            guard #available(macOS 14.0, *), case .passkey(let request) = wanted else {
                return cancel(.failed)
            }
            extensionContext.completeAssertionRequest(
                using: ASPasskeyAssertionCredential(
                    userHandle: assertion.userHandle, relyingParty: request.relyingParty,
                    signature: assertion.signature, clientDataHash: request.clientDataHash,
                    authenticatorData: assertion.authenticatorData,
                    credentialID: assertion.credentialID),
                completionHandler: nil)
        case .newPasskey(let created):
            guard #available(macOS 14.0, *), case .newPasskey(let new) = wanted else {
                return cancel(.failed)
            }
            extensionContext.completeRegistrationRequest(
                using: ASPasskeyRegistrationCredential(
                    relyingParty: new.relyingParty, clientDataHash: new.clientDataHash,
                    credentialID: created.credentialID,
                    attestationObject: created.attestationObject),
                completionHandler: nil)
        case .password(let username, let password):
            extensionContext.completeRequest(
                withSelectedCredential: ASPasswordCredential(user: username, password: password),
                completionHandler: nil)
        case .code(let code):
            if #available(macOS 15.0, *) {
                extensionContext.completeOneTimeCodeRequest(
                    using: ASOneTimeCodeCredential(code: code), completionHandler: nil)
            } else {
                cancel(.failed)
            }
        case .cancelled:
            cancel(.userCanceled)
        case .notFound:
            cancel(.credentialIdentityNotFound)
        }
    }

    private func cancel(_ code: ASExtensionError.Code) {
        extensionContext.cancelRequest(
            withError: NSError(domain: ASExtensionErrorDomain, code: code.rawValue))
    }

    /// Extracts a short display label (hostname for URLs, or the domain string directly).
    static func subject(of identifier: ASCredentialServiceIdentifier) -> String {
        if identifier.type == .URL, let host = URL(string: identifier.identifier)?.host {
            return host
        }
        return identifier.identifier
    }

    /// Launches the enclosing NativeWarden app bundle (`../../../` from the `.appex`) in the
    /// background without opening a window, since unlocking happens inside the AutoFill sheet.
    static func openApp() {
        let app = Bundle.main.bundleURL
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        FillPlace.askForQuietStart()
        let configuration = NSWorkspace.OpenConfiguration()
        configuration.activates = false
        NSWorkspace.shared.openApplication(at: app, configuration: configuration)
    }
}
