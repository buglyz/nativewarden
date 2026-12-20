import AppKit

/// Displays the selected item's header, action buttons, grouped fields, password history,
/// and attachments.
///
/// Snapshots never contain secrets. Concealed fields display dots until revealed, fetching
/// the plaintext value from the core on demand (and likewise when copying).
final class ItemDetailViewController: NSViewController {
    private let core: Core
    /// Destination for copied field values.
    private let clipboard: Clipboard
    private let icons: IconStore

    private let scrollView = NSScrollView()
    private let content = NSStackView()
    private let emptyView = EmptyStateView(named: "vault.noSelection")

    private var shownDetailRevision: UInt64?
    private var shownIconsRevision: UInt64?
    private var shownItemID: String?
    /// Indices of concealed fields currently revealed by the user.
    private var revealedFields: Set<Int> = []
    private var fieldRows: [FieldRowView] = []
    private var historyRows: [PastPasswordRowView] = []
    private var headerTile: IconTile?
    /// Command buttons paired with their core commands so enabled state stays in sync with snapshots.
    private var commandButtons: [(button: NSButton, command: Command)] = []

    /// Fires every second while a verification code is visible.
    private var codeTimer: Timer?
    private var codeExpiry: Date?
    private var codePeriod = 30

    /// Dismisses the active master password reprompt sheet, if any.
    private var withdrawPasswordQuestion: (() -> Void)?

    /// Presents a master password reprompt sheet for an item and returns a closure that dismisses
    /// it. Overridden in tests.
    var askForPassword: (String, Bool, NSWindow, @escaping (String?) -> Void) -> () -> Void = {
        name, wasWrong, window, answer in
        let alert = NSAlert.masterPasswordPrompt(itemName: name, wasWrong: wasWrong)
        alert.beginSheetModal(for: window) { response in
            let typed = (alert.accessoryView as? NSTextField)?.stringValue
            answer(response == .alertFirstButtonReturn ? typed : nil)
        }
        return { [weak window] in window?.endSheet(alert.window, returnCode: .cancel) }
    }

    /// Presents a save panel for downloading an attachment. Overridden in tests.
    var chooseDestination: (String, NSWindow, @escaping (URL?) -> Void) -> Void = {
        name, window, answer in
        let panel = NSSavePanel()
        panel.nameFieldStringValue = name
        panel.canCreateDirectories = true
        panel.beginSheetModal(for: window) { response in
            answer(response == .OK ? panel.url : nil)
        }
    }

    /// Presents an open panel for attaching a file to the selected item. Overridden in tests.
    var chooseFileToAttach: (NSWindow, @escaping (URL?) -> Void) -> Void = { window, answer in
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.prompt = String(localized: "Attach")
        panel.beginSheetModal(for: window) { response in
            answer(response == .OK ? panel.url : nil)
        }
    }

    /// Presents a save panel for exporting an SSH public key file, defaulting to the `~/.ssh`
    /// directory suggested by the core. Overridden in tests.
    var choosePublicKeyDestination: (SshHostSetup, NSWindow, @escaping (URL?) -> Void) -> Void = {
        setup, window, answer in
        let panel = NSSavePanel()
        panel.nameFieldStringValue = setup.fileName
        panel.canCreateDirectories = true
        // Show hidden files so ~/.ssh is visible in the save panel.
        panel.showsHiddenFiles = true
        // Start in the core's suggested directory if it already exists.
        if let folder = setup.folder, FileManager.default.fileExists(atPath: folder.path) {
            panel.directoryURL = folder
        }
        panel.beginSheetModal(for: window) { response in
            answer(response == .OK ? panel.url : nil)
        }
    }

    init(core: Core, clipboard: Clipboard, icons: IconStore) {
        self.core = core
        self.clipboard = clipboard
        self.icons = icons
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view controller is created programmatically.")
    }

    override func loadView() {
        content.orientation = .vertical
        content.alignment = .leading
        content.spacing = 8
        content.translatesAutoresizingMaskIntoConstraints = false

        let document = FlippedView()
        document.translatesAutoresizingMaskIntoConstraints = false
        document.addSubview(content)

        scrollView.documentView = document
        scrollView.hasVerticalScroller = true
        scrollView.drawsBackground = false
        scrollView.named("vault.detail")

        // Dropping a file onto the detail view attaches it to the selected item.
        let container = FileDropView()
        container.accepts = { [weak self] in self?.canAttach ?? false }
        container.dropped = { [weak self] file in self?.core.attachFile(at: file) }
        container.addSubview(scrollView)
        container.addSubview(emptyView)
        scrollView.pinEdges(to: container)
        emptyView.pinEdges(to: container)
        emptyView.show(
            .nothingSelected, title: String(localized: "No Item Selected"),
            message: String(localized: "Select an item to view its details."))

        NSLayoutConstraint.activate(
            [
                document.leadingAnchor.constraint(equalTo: scrollView.contentView.leadingAnchor),
                document.trailingAnchor.constraint(
                    equalTo: scrollView.contentView.trailingAnchor),
                document.topAnchor.constraint(equalTo: scrollView.contentView.topAnchor),
                content.topAnchor.constraint(equalTo: document.topAnchor, constant: 22),
                content.bottomAnchor.constraint(equalTo: document.bottomAnchor, constant: -24),
            ]
                // Keep fields centered within a maximum column width regardless of pane width.
                + content.columnConstraints(
                    in: document, margin: Metrics.margin, upTo: Metrics.contentWidth))
        view = container
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        core.follow(self) { $0.update() }
        update()
    }

    override func viewWillDisappear() {
        super.viewWillDisappear()
        stopCodeTimer()
    }

    /// Refreshes any visible verification codes and restarts the countdown timer when the view
    /// reappears (for example, after reopening a closed window while the app stayed running).
    override func viewWillAppear() {
        super.viewWillAppear()
        let codes = fieldRows.filter { $0.field.role == .totp }
        guard codeTimer == nil, !codes.isEmpty else { return }
        codes.forEach(showCode(in:))
        startCodeTimer()
    }

    /// Whether the verification code countdown timer is currently running.
    var isCountingDown: Bool { codeTimer != nil }

    // MARK: Core Updates

    private func update() {
        let snapshot = core.snapshot
        if shownDetailRevision != snapshot.detailRevision {
            shownDetailRevision = snapshot.detailRevision
            shownIconsRevision = snapshot.iconsRevision

            // Reset revealed fields whenever the selection or item changes, since field indices
            // may no longer refer to the same fields.
            let detail = snapshot.detail
            let isAnotherItem = shownItemID != detail?.id
            shownItemID = detail?.id
            revealedFields = []
            rebuild(for: detail)
            if isAnotherItem {
                scrollView.documentView?.scroll(.zero)
            }
        } else if shownIconsRevision != snapshot.iconsRevision {
            shownIconsRevision = snapshot.iconsRevision
            if let detail = snapshot.detail {
                headerTile?.show(kind: detail.kind, icon: icons.image(forHost: detail.icon))
            }
        }

        followPasswordAsk(snapshot)

        // Update button enabled states from the core's available commands.
        for (button, command) in commandButtons {
            button.isEnabled = snapshot.can.contains(command)
        }
    }

    private func rebuild(for detail: ItemDetail?) {
        stopCodeTimer()
        for view in content.arrangedSubviews {
            content.removeArrangedSubview(view)
            view.removeFromSuperview()
        }
        fieldRows = []
        historyRows = []
        commandButtons = []
        headerTile = nil
        emptyView.isHidden = detail != nil
        scrollView.isHidden = detail == nil
        guard let detail else { return }

        let header = header(for: detail)
        add(header)
        content.setCustomSpacing(20, after: header)

        // Group consecutive fields that share the same section heading into one card.
        var group: (title: String?, card: CardView)?
        for (index, field) in detail.fields.enumerated() {
            let title = field.group.title
            if group == nil || group?.title != title {
                if let finished = group?.card {
                    content.setCustomSpacing(18, after: finished)
                }
                if let title {
                    add(NSTextField.heading(title), indented: true)
                }
                let card = CardView()
                add(card)
                group = (title, card)
            }
            let row = FieldRowView(field: field, index: index, owner: self)
            fieldRows.append(row)
            group?.card.add(row)
            showValue(of: row)
        }
        if let last = group?.card {
            content.setCustomSpacing(18, after: last)
        }

        if core.snapshot.offers.contains(.setUpSsh) {
            add(NSTextField.heading(String(localized: "SSH Configuration")), indented: true)
            let card = sshSetupCard()
            add(card)
            content.setCustomSpacing(18, after: card)
        }

        if !detail.pastPasswords.isEmpty {
            add(NSTextField.heading(String(localized: "Password History")), indented: true)
            let card = CardView()
            for (index, replaced) in detail.pastPasswords.enumerated() {
                let row = PastPasswordRowView(replaced: replaced, index: index, owner: self)
                historyRows.append(row)
                card.add(row)
            }
            add(card)
            content.setCustomSpacing(18, after: card)
        }

        if !detail.attachments.isEmpty {
            add(NSTextField.heading(String(localized: "Attachments")), indented: true)
            let card = CardView()
            for (index, attachment) in detail.attachments.enumerated() {
                let row = AttachmentRowView(
                    attachment: attachment, index: index, owner: self,
                    canBeRemoved: core.snapshot.offers.contains(.removeAttachment))
                commandButtons.append((row.saveButton, .saveAttachment))
                if let remove = row.removeButton {
                    commandButtons.append((remove, .removeAttachment))
                }
                card.add(row)
            }
            add(card)
            content.setCustomSpacing(18, after: card)
        }

        if let dates = Self.dates(of: detail) {
            let footnote = NSTextField.footnote(dates)
            footnote.alignment = .center
            footnote.named("detail.dates")
            add(footnote)
        }
        if detail.fields.contains(where: { $0.role == .totp }) {
            startCodeTimer()
        }
    }

    /// Builds a card that helps configure `ssh` to offer only this item's key for a specific host.
    ///
    /// By default, `ssh` tries every key listed by an agent and servers disconnect after a few
    /// attempts. Saving the public key file and adding the generated `IdentitiesOnly yes` config
    /// snippet tells `ssh` which key to present.
    private func sshSetupCard() -> CardView {
        let note = NSTextField.paragraph(
            String(
                localized:
                    "To use this key exclusively for one host, save the public key and add the snippet to ~/.ssh/config (replacing example.com with your host). The private key stays in your vault and is used by the SSH agent when enabled in Settings."
            ))
        note.font = .systemFont(ofSize: 11)
        note.textColor = .secondaryLabelColor
        let save = NSButton(
            title: String(localized: "Save Public Key…"), target: self,
            action: #selector(saveSshPublicKey))
        save.named("detail.ssh.savePublicKey")
        let copy = NSButton(
            title: String(localized: "Copy ~/.ssh/config Snippet"), target: self,
            action: #selector(copySshConfig))
        copy.named("detail.ssh.copyConfig")
        commandButtons += [(save, .setUpSsh), (copy, .setUpSsh)]

        let body = column([note, row([save, copy, spacer()])], spacing: 10)
        let holder = NSView.rowHolding(body, top: 12)
        return CardView(rows: [holder])
    }

    /// Exports the selected SSH item's public key to a file for use with `ssh`.
    @objc func saveSshPublicKey() {
        guard let detail = core.snapshot.detail, let window = view.window,
            let setup = core.sshHostSetup(itemID: detail.id)
        else { return }
        choosePublicKeyDestination(setup, window) { [weak window] destination in
            guard let destination else { return }
            do {
                try setup.publicKey.write(to: destination, atomically: true, encoding: .utf8)
            } catch {
                window?.presentError(error)
            }
        }
    }

    /// Copies the `~/.ssh/config` host snippet for the selected SSH key.
    @objc func copySshConfig() {
        guard let detail = core.snapshot.detail,
            let setup = core.sshHostSetup(itemID: detail.id)
        else { return }
        clipboard.copy(setup.config, isSecret: false)
    }

    /// Appends a view to the detail column.
    private func add(_ view: NSView, indented: Bool = false) {
        content.addArrangedSubview(view)
        view.translatesAutoresizingMaskIntoConstraints = false
        if indented {
            // Align section headings with the inset text inside the card below them.
            let holder = view
            holder.leadingAnchor.constraint(
                equalTo: content.leadingAnchor, constant: Metrics.rowInset
            ).isActive = true
        } else {
            view.widthAnchor.constraint(equalTo: content.widthAnchor).isActive = true
        }
    }

    private func header(for detail: ItemDetail) -> NSView {
        let tile = IconTile(side: 56)
        tile.show(kind: detail.kind, icon: icons.image(forHost: detail.icon))
        headerTile = tile

        let name = NSTextField(labelWithString: detail.name)
        name.font = .systemFont(ofSize: 22, weight: .semibold)
        name.lineBreakMode = .byTruncatingTail
        name.isSelectable = true
        name.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        name.named("detail.name")

        var places: [String] = []
        if let folder = detail.folder { places.append(folder) }
        if let organization = detail.organization { places.append(organization) }
        places += detail.collections
        if detail.isTrashed { places.append(String(localized: "In Trash")) }
        let place = NSTextField(
            labelWithString: ([detail.kind.label] + places).joined(separator: " · "))
        place.font = .systemFont(ofSize: 12.5)
        place.textColor = .secondaryLabelColor
        place.lineBreakMode = .byTruncatingTail
        place.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        place.named("detail.place")

        let text = NSStackView(views: [name, place])
        text.orientation = .vertical
        text.alignment = .leading
        text.spacing = 3

        // Build action buttons in a fixed order from the commands offered by the core for the
        // current item (trashed item, Send, or active vault item).
        let offers = core.snapshot.offers
        var buttons: [NSButton] = []
        func offer(_ command: Command, _ button: () -> NSButton) {
            guard offers.contains(command) else { return }
            let button = button()
            buttons.append(button)
            commandButtons.append((button, command))
        }
        func headerIcon(
            _ symbol: Symbol, described description: String, action: Selector, named name: String
        ) -> IconActionButton {
            let button = NSButton.symbol(
                symbol, described: description, side: 28, pointSize: 14, weight: .regular,
                target: self, action: action)
            button.named(name)
            return button
        }
        offer(.typeIntoApp) {
            headerIcon(
                .typing, described: String(localized: "Type into Another App"),
                action: #selector(typeIntoAnotherApp), named: "detail.type")
        }
        offer(.toggleFavorite) {
            let marking =
                detail.isFavorite
                ? String(localized: "Remove from Favorites") : String(localized: "Add to Favorites")
            let favorite = headerIcon(
                detail.isFavorite ? .favorite : .favorites, described: marking,
                action: #selector(toggleFavorite), named: "detail.favorite")
            favorite.contentTintColor = detail.isFavorite ? .systemYellow : .secondaryLabelColor
            return favorite
        }
        offer(.attachFile) {
            headerIcon(
                .attachment, described: String(localized: "Attach File…"),
                action: #selector(attachFile), named: "detail.attach")
        }
        offer(.moveToTrash) {
            headerIcon(
                .trash, described: String(localized: "Move to Trash"),
                action: #selector(moveToTrash), named: "detail.trash")
        }
        offer(.restore) {
            let restore = NSButton(
                title: String(localized: "Restore"), target: self, action: #selector(restore))
            restore.named("detail.restore")
            return restore
        }
        offer(.delete) {
            // Use a labeled destructive button in Trash; use a compact icon button for Sends.
            let delete: NSButton
            if detail.isTrashed {
                delete = NSButton(
                    title: String(localized: "Delete…"), target: self,
                    action: #selector(askToDelete))
                delete.hasDestructiveAction = true
            } else {
                delete = headerIcon(
                    .trash, described: String(localized: "Delete…"),
                    action: #selector(askToDelete), named: "detail.delete")
            }
            delete.named("detail.delete")
            return delete
        }
        offer(.copySendLink) {
            let copy = NSButton(
                title: String(localized: "Copy Link"), target: self, action: #selector(copyLink))
            copy.image = Symbol.link.image(String(localized: "Copy Link"))
            copy.imagePosition = .imageLeading
            copy.named("detail.copyLink")
            return copy
        }
        offer(.edit) {
            let edit = NSButton(
                title: String(localized: "Edit"), target: self, action: #selector(edit))
            edit.image = Symbol.edit.image(String(localized: "Edit"))
            edit.imagePosition = .imageLeading
            edit.named("detail.edit")
            return edit
        }
        for button in buttons {
            if button.isBordered {
                button.bezelStyle = .rounded
            }
            button.setContentHuggingPriority(.required, for: .horizontal)
            button.setContentCompressionResistancePriority(.required, for: .horizontal)
        }

        let line = row([tile, text, spacer()] + buttons, spacing: 8)
        line.setCustomSpacing(16, after: tile)
        line.alignment = .centerY
        return line
    }

    /// Formats the item's modified and created timestamps as reported by the server.
    static func dates(of detail: ItemDetail) -> String? {
        let formatter = DateFormatter()
        formatter.dateStyle = .medium
        formatter.timeStyle = .short
        formatter.doesRelativeDateFormatting = true
        var parts: [String] = []
        if let revised = detail.revised {
            parts.append(String(localized: "Modified \(formatter.string(from: revised))"))
        }
        if let created = detail.created {
            parts.append(String(localized: "Created \(formatter.string(from: created))"))
        }
        return parts.isEmpty ? nil : parts.joined(separator: "  ·  ")
    }

    // MARK: Item Actions

    /// Opens the editor for the selected item.
    @objc func edit() {
        want(.editor)
    }

    /// Types the selected login into the app the person goes back to, after the master password
    /// if the login asks for it. `TypingController` follows the request from there.
    @objc func typeIntoAnotherApp() {
        want(.typeIntoApp)
    }

    // MARK: Master Password Reprompt

    /// Requests an action on the selected item through the core's reprompt gate. If the core
    /// requires master password reprompt first, it queues the action and surfaces `passwordAsk`;
    /// once verified, the action is returned via `takeGranted()`.
    fileprivate func want(_ wanted: Wanted) {
        guard core.snapshot.detail != nil else { return }
        if core.isReady(for: wanted) {
            perform(wanted)
        }
    }

    /// Executes an item action that has already been authorized by the core.
    private func perform(_ wanted: Wanted) {
        switch wanted {
        case .showField(let index): showField(at: index)
        case .copyField(let index): copyField(at: index)
        case .showPastPassword(let index): showPastPassword(at: index)
        case .copyPastPassword(let index): putPastPasswordOnClipboard(at: index)
        case .saveAttachment(let index): chooseWhereToSaveAttachment(at: index)
        // The core shows a confirmation prompt before removing the attachment.
        case .removeAttachment(let index): core.removeAttachment(index)
        case .editor: core.editSelected()
        case .trash: core.trashSelected()
        // The core shows a confirmation prompt before deleting the item or Send.
        case .delete: core.deleteSelected()
        case .typeIntoApp: _ = core.typeSelected()
        }
    }

    /// Keeps the master password reprompt sheet in sync with `snapshot.passwordAsk` and executes
    /// any queued actions once verified.
    private func followPasswordAsk(_ snapshot: Snapshot) {
        guard let ask = snapshot.passwordAsk else {
            // Prompt finished (verified, canceled, or selection changed); dismiss any open sheet.
            withdrawPasswordQuestion?()
            while let wanted = core.takeGranted() {
                perform(wanted)
            }
            return
        }
        guard !ask.isBeingChecked, withdrawPasswordQuestion == nil, let window = view.window
        else { return }
        var isAnswered = false
        let withdraw = askForPassword(ask.itemName, ask.wasWrong, window) { [weak self] password in
            isAnswered = true
            guard let self else { return }
            self.withdrawPasswordQuestion = nil
            if let password {
                self.core.confirmPassword(password)
            } else {
                self.core.declinePassword()
            }
        }
        // In tests, `askForPassword` invokes the callback synchronously before returning.
        if !isAnswered {
            withdrawPasswordQuestion = withdraw
        }
    }

    fileprivate func revealPastPassword(at index: Int) {
        want(.showPastPassword(index))
    }

    fileprivate func copyPastPassword(at index: Int) {
        want(.copyPastPassword(index))
    }

    /// Reveals a password history entry by index (looked up by index since the view rebuilds
    /// after master password verification).
    private func showPastPassword(at index: Int) {
        guard let itemID = shownItemID, historyRows.indices.contains(index),
            let password = core.pastPassword(itemID: itemID, index: index)
        else { return }
        historyRows[index].show(password)
    }

    private func putPastPasswordOnClipboard(at index: Int) {
        guard let itemID = shownItemID,
            let password = core.pastPassword(itemID: itemID, index: index)
        else { return }
        clipboard.copy(password, isSecret: true)
    }

    /// Toggles whether the selected item is marked as a favorite.
    @objc func toggleFavorite() {
        guard let detail = core.snapshot.detail else { return }
        core.setFavorite(!detail.isFavorite)
    }

    /// Moves the selected item to Trash (prompting for the master password first if required).
    @objc func moveToTrash() {
        want(.trash)
    }

    @objc private func restore() {
        core.restoreSelected()
    }

    /// Copies the shareable link for the currently selected Send.
    @objc func copyLink() {
        copyField(for: .copySendLink)
    }

    /// Initiates permanent deletion of the selected trashed item or Send, going through master
    /// password reprompt and confirmation first.
    @objc func askToDelete() {
        want(.delete)
    }


    /// Whether attaching a file is currently allowed by the core.
    var canAttach: Bool {
        core.snapshot.can.contains(.attachFile)
    }

    /// Prompts the user to choose a file and attaches it to the selected item.
    @objc func attachFile() {
        guard canAttach, let window = view.window else { return }
        chooseFileToAttach(window) { [weak self] file in
            guard let self, let file, self.canAttach else { return }
            self.core.attachFile(at: file)
        }
    }

    /// Removes an attachment after any required master password reprompt and confirmation.
    fileprivate func removeAttachment(at index: Int) {
        want(.removeAttachment(index))
    }


    /// Downloads an attachment after any required master password reprompt.
    fileprivate func saveAttachment(at index: Int) {
        want(.saveAttachment(index))
    }

    private func chooseWhereToSaveAttachment(at index: Int) {
        guard let detail = core.snapshot.detail, detail.attachments.indices.contains(index),
            let window = view.window
        else { return }
        // Use the core's sanitized filename suggestion, falling back to a generic name.
        let name = detail.attachments[index].saveName ?? String(localized: "Attachment")
        chooseDestination(name, window) { [core] destination in
            if let destination {
                core.saveAttachment(index, to: destination)
            }
        }
    }

    // MARK: Field Values

    /// Updates a field row with its current displayed or masked value.
    private func showValue(of row: FieldRowView) {
        let field = row.field
        if field.role == .totp {
            showCode(in: row)
        } else if !field.isConcealed {
            row.show(value: Self.displayed(field), isRevealed: true)
        } else if revealedFields.contains(row.index), let itemID = shownItemID,
            let value = core.reveal(itemID: itemID, field: row.index)
        {
            row.show(value: value, isRevealed: true)
        } else {
            revealedFields.remove(row.index)
            row.show(value: String(repeating: "•", count: 10), isRevealed: false)
        }
    }

    /// Formats a field's raw core value into localized display text according to its `ValueKind`.
    static func displayed(_ field: ItemField) -> String {
        displayed(field.value ?? "", kind: field.kind, role: field.role)
    }

    static func displayed(_ value: String, kind: ValueKind, role: FieldRole) -> String {
        switch kind {
        case .text: return value
        case .month: return role.choiceLabel(value)
        // A passkey is shown by when it was made; there is nothing else of it to show.
        case .moment where role == .passkey:
            return String(localized: "Created \(FieldRole.momentLabel(value))")
        case .moment: return FieldRole.momentLabel(value)
        case .standsFor:
            // Linked custom fields reference one of the item's built-in fields by numeric ID.
            return String(
                localized:
                    "Same as \(Core.linkedRole(value)?.label ?? String(localized: "Another Field"))")
        case .count:
            let atMost = role == .sendMaxAccessCount
            if value == "1" {
                return atMost ? String(localized: "Up to 1 time") : String(localized: "1 time")
            }
            return atMost
                ? String(localized: "Up to \(value) times") : String(localized: "\(value) times")
        case .yesOrNo:
            let isSo = value == "true"
            // Send boolean fields use descriptive labels when enabled.
            switch role {
            case .sendPassword where isSo: return String(localized: "Required")
            case .sendHideEmail where isSo: return String(localized: "Hidden")
            case .sendDisabled where isSo: return String(localized: "Access disabled")
            default: return isSo ? String(localized: "Yes") : String(localized: "No")
            }
        }
    }

    fileprivate func toggleReveal(of row: FieldRowView) {
        if revealedFields.contains(row.index) {
            revealedFields.remove(row.index)
            return showValue(of: row)
        }
        want(.showField(row.index))
    }

    /// Reveals a concealed field by index (the view rebuilds after master password verification).
    private func showField(at index: Int) {
        guard fieldRows.indices.contains(index) else { return }
        revealedFields.insert(index)
        showValue(of: fieldRows[index])
    }

    fileprivate func copyValue(of row: FieldRowView) {
        guard row.field.copies else { return }
        want(.copyField(row.index))
    }

    private func copyField(at index: Int) {
        guard let itemID = shownItemID, fieldRows.indices.contains(index) else { return }
        let row = fieldRows[index]
        // Concealed fields and live TOTP codes are fetched on demand from the core.
        guard let value = row.field.value ?? core.reveal(itemID: itemID, field: index)
        else { return }
        clipboard.copy(value, isSecret: row.field.isConcealed)
        row.confirmCopied()
    }

    /// Opens the core-validated browser URL for this field, ignoring unsafe or non-web schemes.
    fileprivate func openAddress(of row: FieldRowView) {
        if let address = row.field.opens {
            NSWorkspace.shared.open(address)
        }
    }

    /// Copies the field associated with a menu command (e.g. Copy Username), returning `true` if
    /// the selected item has a matching field.
    @discardableResult
    func copyField(for command: Command) -> Bool {
        guard let index = core.snapshot.detail?.copied[command], fieldRows.indices.contains(index)
        else { return false }
        copyValue(of: fieldRows[index])
        return true
    }

    // MARK: Verification Codes

    /// Updates a TOTP row with the current verification code. Polling does not count as user
    /// activity, so an unattended vault still locks on schedule.
    private func showCode(in row: FieldRowView) {
        guard let itemID = shownItemID, let code = core.authenticatorCode(itemID: itemID) else {
            // Codes are withheld until master password reprompt is satisfied.
            let isWithheld = core.snapshot.detail?.needsPassword == true
            row.show(value: isWithheld ? "••• •••" : "", isRevealed: !isWithheld)
            codeExpiry = nil
            return
        }
        codeExpiry = Date().addingTimeInterval(TimeInterval(code.secondsLeft))
        codePeriod = max(code.period, 1)
        row.show(value: Core.grouped(code.code), isRevealed: true)
        row.show(secondsLeft: code.secondsLeft, of: codePeriod)
    }

    private func startCodeTimer() {
        codeTimer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] timer in
            // Invalidate the timer once the view controller is deallocated.
            guard let self else { return timer.invalidate() }
            MainActor.assumeIsolated {
                self.codeTimerFired()
            }
        }
    }

    private func stopCodeTimer() {
        codeTimer?.invalidate()
        codeTimer = nil
        codePeriod = 30
    }

    private func codeTimerFired() {
        for row in fieldRows where row.field.role == .totp {
            let secondsLeft = codeExpiry.map { Int($0.timeIntervalSinceNow.rounded(.up)) } ?? 0
            if secondsLeft > 0 {
                row.show(secondsLeft: secondsLeft, of: codePeriod)
            } else {
                showCode(in: row)
            }
        }
    }
}

/// Displays a single item field with its label, value, and inline action buttons.
/// Clicking anywhere on a copyable row outside its buttons copies the field's value.
final class FieldRowView: NSView {
    let field: ItemField
    /// Index of this field in `ItemDetail.fields`.
    let index: Int

    private weak var owner: ItemDetailViewController?
    private let valueLabel: NSTextField
    private let countdown = NSTextField(labelWithString: "")
    private let ring = CountdownRing(side: 18)
    private var revealButton: IconActionButton?
    private var copyButton: IconActionButton?
    private var openButton: IconActionButton?
    private var isRevealed = true
    private var isHovered = false { didSet { needsDisplay = true } }
    private var isPressed = false { didSet { needsDisplay = true } }
    private var copiedUntil: Date?

    /// Whether this field's value may span multiple lines (such as notes or SSH keys).
    private var isLong: Bool {
        switch field.role {
        case .notes, .sshPublicKey, .sshPrivateKey, .sendText, .sendLink: true
        default: false
        }
    }

    fileprivate init(field: ItemField, index: Int, owner: ItemDetailViewController) {
        self.field = field
        self.index = index
        self.owner = owner
        valueLabel = NSTextField(wrappingLabelWithString: "")
        super.init(frame: .zero)

        // Custom fields use their user-defined label; standard fields use their role label.
        var title = field.label.isEmpty ? field.role.label : field.label
        if field.role == .uri, field.matching != .default {
            title += " · " + field.matching.label
        }
        let caption = NSTextField(labelWithString: title)
        caption.font = .systemFont(ofSize: 11.5, weight: .medium)
        caption.textColor = .secondaryLabelColor
        caption.lineBreakMode = .byTruncatingTail
        caption.named("field.\(index).caption")

        // Allow partial text selection in notes; other fields copy in full when clicked.
        valueLabel.isSelectable = field.role == .notes
        valueLabel.maximumNumberOfLines = isLong ? 0 : 1
        valueLabel.lineBreakMode = isLong ? .byCharWrapping : .byTruncatingMiddle
        if field.role == .notes || field.role == .sendText {
            valueLabel.lineBreakMode = .byWordWrapping
        }
        valueLabel.font = Self.font(for: field)
        valueLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        valueLabel.setAccessibilityLabel(title)
        valueLabel.named("field.\(index).value")

        countdown.font = .monospacedDigitSystemFont(ofSize: 11, weight: .regular)
        countdown.textColor = .secondaryLabelColor
        countdown.isHidden = true
        countdown.named("field.\(index).countdown")
        ring.isHidden = true

        var buttons: [NSView] = [countdown, ring]
        if field.isConcealed && field.role != .totp {
            let button = NSButton.symbol(
                .show, described: String(localized: "Show"), target: self,
                action: #selector(toggleReveal))
            button.named("field.\(index).reveal")
            revealButton = button
            buttons.append(button)
        }
        if field.opens != nil {
            let button = NSButton.symbol(
                .openInBrowser, described: String(localized: "Open in Browser"), target: self,
                action: #selector(openAddress))
            button.named("field.\(index).open")
            openButton = button
            buttons.append(button)
        }
        if field.copies {
            let copy = NSButton.symbol(
                .copy, described: String(localized: "Copy"), target: self,
                action: #selector(copyValue))
            copy.named("field.\(index).copy")
            copyButton = copy
            buttons.append(copy)
        }
        for button in buttons {
            button.setContentHuggingPriority(.required, for: .horizontal)
            button.setContentCompressionResistancePriority(.required, for: .horizontal)
            (button as? NSButton)?.contentTintColor = .tertiaryLabelColor
        }

        // Notes already sit under a "Notes" section heading, so omit the redundant caption.
        let text = NSStackView(views: field.role == .notes ? [valueLabel] : [caption, valueLabel])
        text.orientation = .vertical
        text.alignment = .leading
        text.spacing = 4

        let line = row([text, spacer()] + buttons, spacing: 6)
        line.alignment = isLong ? .top : .centerY
        holdAsRow(line, top: 11, bottom: 12)
        named("field.\(index)")
        setAccessibilityElement(true)
        setAccessibilityRole(.group)
        setAccessibilityLabel(title)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view is created programmatically.")
    }

    private static func font(for field: ItemField) -> NSFont {
        switch field.role {
        case .totp: .monospacedDigitSystemFont(ofSize: 22, weight: .semibold)
        case .sshPublicKey, .sshPrivateKey, .sshFingerprint:
            .monospacedSystemFont(ofSize: 11.5, weight: .regular)
        case _ where field.isFixedWidth:
            .monospacedSystemFont(ofSize: 13.5, weight: .regular)
        default: .systemFont(ofSize: 13.5)
        }
    }

    /// Displays the field value (or masked dots) and updates the reveal button state.
    fileprivate func show(value: String, isRevealed: Bool) {
        self.isRevealed = isRevealed
        // Apply per-character syntax coloring to manually typed secrets, not codes, keys, or text.
        let isTyped: Bool =
            switch field.role {
            case .totp, .sshPrivateKey, .sendLink, .sendText: false
            default: true
            }
        if isRevealed, field.isConcealed, isTyped {
            valueLabel.attributedStringValue = Self.colored(value, font: Self.font(for: field))
        } else {
            valueLabel.stringValue = value
            valueLabel.textColor = isRevealed ? .labelColor : .secondaryLabelColor
        }
        guard let revealButton else { return }
        revealButton.showReveals(isRevealed)
    }

    /// Formats a secret with distinct colors for digits and symbols so visually similar characters
    /// (such as `0`/`O` and `1`/`l`) are easy to tell apart.
    static func colored(_ secret: String, font: NSFont) -> NSAttributedString {
        let text = NSMutableAttributedString()
        for character in secret {
            // Character classification comes from the core so all clients color secrets identically.
            let color: NSColor =
                switch Core.kind(of: character) {
                case .digit: .systemBlue
                case .letter: .labelColor
                case .other: .systemOrange
                }
            text.append(
                NSAttributedString(
                    string: String(character), attributes: [.foregroundColor: color, .font: font]))
        }
        return text
    }

    /// Updates the verification code's remaining-time label and countdown ring.
    fileprivate func show(secondsLeft: Int, of period: Int) {
        countdown.stringValue = String(localized: "\(secondsLeft)s")
        countdown.textColor = secondsLeft <= 5 ? .systemRed : .secondaryLabelColor
        countdown.isHidden = false
        ring.isHidden = false
        ring.show(secondsLeft: secondsLeft, of: period)
    }

    /// Briefly replaces the copy icon with a green checkmark and announces the copy to VoiceOver.
    fileprivate func confirmCopied() {
        guard let copyButton else { return }
        let until = Date().addingTimeInterval(1.2)
        copiedUntil = until
        copyButton.image = Symbol.copied.image(String(localized: "Copied"))
        copyButton.contentTintColor = .systemGreen
        copyButton.confirmationTint = .systemGreen
        NSAccessibility.post(
            element: self, notification: .announcementRequested,
            userInfo: [.announcement: String(localized: "Copied")])
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) { [weak self] in
            guard let self, self.copiedUntil == until else { return }
            self.copyButton?.image = Symbol.copy.image(String(localized: "Copy"))
            self.copyButton?.confirmationTint = nil
            self.copyButton?.contentTintColor =
                self.isHovered ? .secondaryLabelColor : .tertiaryLabelColor
        }
    }

    // MARK: Pointer Interaction

    override func updateTrackingAreas() {
        super.updateTrackingAreas()
        for area in trackingAreas {
            removeTrackingArea(area)
        }
        addTrackingArea(
            NSTrackingArea(
                rect: bounds, options: [.mouseEnteredAndExited, .activeInKeyWindow, .inVisibleRect],
                owner: self))
    }

    override func mouseEntered(with event: NSEvent) {
        // Non-copyable rows do not highlight on hover.
        guard field.copies else { return }
        isHovered = true
        tintButtons(.secondaryLabelColor)
    }

    override func mouseExited(with event: NSEvent) {
        isHovered = false
        isPressed = false
        tintButtons(.tertiaryLabelColor)
    }

    private func tintButtons(_ color: NSColor) {
        for button in [revealButton, openButton, copyButton].compactMap({ $0 }) {
            if button === copyButton, copiedUntil.map({ $0 > Date() }) == true { continue }
            button.contentTintColor = color
        }
    }

    override func mouseDown(with event: NSEvent) {
        isPressed = field.copies
    }

    override func mouseUp(with event: NSEvent) {
        let wasPressed = isPressed
        isPressed = false
        if wasPressed, bounds.contains(convert(event.locationInWindow, from: nil)) {
            owner?.copyValue(of: self)
        }
    }

    override func draw(_ dirtyRect: NSRect) {
        guard isHovered || isPressed else { return }
        NSColor.labelColor.withAlphaComponent(isPressed ? 0.08 : 0.035).setFill()
        bounds.fill()
    }

    @objc private func toggleReveal() {
        owner?.toggleReveal(of: self)
    }

    @objc private func copyValue() {
        owner?.copyValue(of: self)
    }

    @objc private func openAddress() {
        owner?.openAddress(of: self)
    }
}

/// Displays one entry in an item's password history with reveal and copy actions.
private final class PastPasswordRowView: NSView {
    private let index: Int
    private weak var owner: ItemDetailViewController?
    private let valueLabel = NSTextField(labelWithString: String(repeating: "•", count: 10))
    private let revealButton: NSButton
    private var isRevealed = false

    init(replaced: Date?, index: Int, owner: ItemDetailViewController) {
        self.index = index
        self.owner = owner
        let show = String(localized: "Show")
        revealButton = NSButton.symbol(
            .show, described: show, target: nil, action: #selector(toggleReveal))
        super.init(frame: .zero)
        revealButton.target = self
        revealButton.named("history.\(index).reveal")

        let formatter = DateFormatter()
        formatter.dateStyle = .medium
        formatter.timeStyle = .short
        formatter.doesRelativeDateFormatting = true
        let when =
            replaced.map { String(localized: "Replaced \(formatter.string(from: $0))") }
            ?? String(localized: "Previous")
        let caption = NSTextField(labelWithString: when)
        caption.font = .systemFont(ofSize: 11.5, weight: .medium)
        caption.textColor = .secondaryLabelColor
        caption.named("history.\(index).caption")
        valueLabel.font = .monospacedSystemFont(ofSize: 13.5, weight: .regular)
        valueLabel.textColor = .secondaryLabelColor
        valueLabel.lineBreakMode = .byTruncatingMiddle
        valueLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        valueLabel.named("history.\(index).value")

        let copy = NSButton.symbol(
            .copy, described: String(localized: "Copy"), target: self, action: #selector(copyValue))
        copy.named("history.\(index).copy")
        for button in [revealButton, copy] {
            button.contentTintColor = .tertiaryLabelColor
            button.setContentHuggingPriority(.required, for: .horizontal)
        }

        let text = NSStackView(views: [caption, valueLabel])
        text.orientation = .vertical
        text.alignment = .leading
        text.spacing = 4
        let line = row([text, spacer(), revealButton, copy], spacing: 6)
        line.alignment = .centerY
        holdAsRow(line, top: 11, bottom: 12)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view is created programmatically.")
    }

    @objc private func toggleReveal() {
        if isRevealed {
            isRevealed = false
            valueLabel.stringValue = String(repeating: "•", count: 10)
            valueLabel.textColor = .secondaryLabelColor
            return
        }
        owner?.revealPastPassword(at: index)
    }

    /// Displays the revealed past password.
    func show(_ password: String) {
        isRevealed = true
        valueLabel.attributedStringValue = FieldRowView.colored(
            password, font: .monospacedSystemFont(ofSize: 13, weight: .regular))
    }

    @objc private func copyValue() {
        owner?.copyPastPassword(at: index)
    }
}

/// Displays one file attachment with its name, size, save button, and optional remove button.
private final class AttachmentRowView: NSView {
    let saveButton: NSButton
    let removeButton: NSButton?
    private let index: Int
    private weak var owner: ItemDetailViewController?

    init(
        attachment: Attachment, index: Int, owner: ItemDetailViewController, canBeRemoved: Bool
    ) {
        self.index = index
        self.owner = owner
        let saveDescription = String(localized: "Save…")
        saveButton = NSButton.symbol(
            .download, described: saveDescription, target: nil, action: #selector(save))
        removeButton =
            canBeRemoved
            ? NSButton.symbol(
                .trash, described: String(localized: "Remove…"), target: nil,
                action: #selector(remove))
            : nil
        super.init(frame: .zero)
        saveButton.target = self
        saveButton.named("attachment.\(index).save")
        removeButton?.target = self
        removeButton?.named("attachment.\(index).remove")

        let clip = NSImageView()
        clip.image = Symbol.attachment.image(String(localized: "Attachment"))
        clip.contentTintColor = .secondaryLabelColor
        clip.setContentHuggingPriority(.required, for: .horizontal)

        let name = NSTextField(labelWithString: attachment.name)
        name.lineBreakMode = .byTruncatingMiddle
        name.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        name.named("attachment.\(index).name")
        let size = NSTextField(labelWithString: "")
        if let bytes = attachment.size {
            size.stringValue = ByteCountFormatter.string(
                fromByteCount: Int64(bytes), countStyle: .file)
        }
        size.font = .systemFont(ofSize: 11.5)
        size.textColor = .secondaryLabelColor
        size.setContentHuggingPriority(.required, for: .horizontal)

        let line = row(
            [clip, name, spacer(), size, saveButton] + (removeButton.map { [$0] } ?? []),
            spacing: 8)
        line.alignment = .centerY
        holdAsRow(line, top: 11, bottom: 11)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view is created programmatically.")
    }

    @objc private func save() {
        owner?.saveAttachment(at: index)
    }

    @objc private func remove() {
        owner?.removeAttachment(at: index)
    }
}

/// Container view that accepts a single dropped file when `accepts()` returns `true`.
private final class FileDropView: NSView {
    /// Returns whether a file drop is currently accepted.
    var accepts: () -> Bool = { false }
    /// Called with the dropped file URL.
    var dropped: (URL) -> Void = { _ in }

    override init(frame: NSRect) {
        super.init(frame: frame)
        registerForDraggedTypes([.fileURL])
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view is created programmatically.")
    }

    /// Returns the dragged file URL if exactly one regular file (not a folder) is being dragged.
    private func file(in dragging: any NSDraggingInfo) -> URL? {
        let files =
            dragging.draggingPasteboard.readObjects(
                forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true]) as? [URL] ?? []
        guard files.count == 1, let file = files.first else { return nil }
        var isDirectory: ObjCBool = false
        let exists = FileManager.default.fileExists(atPath: file.path, isDirectory: &isDirectory)
        return exists && !isDirectory.boolValue ? file : nil
    }

    override func draggingEntered(_ sender: any NSDraggingInfo) -> NSDragOperation {
        accepts() && file(in: sender) != nil ? .copy : []
    }

    override func performDragOperation(_ sender: any NSDraggingInfo) -> Bool {
        guard accepts(), let file = file(in: sender) else { return false }
        dropped(file)
        return true
    }
}
