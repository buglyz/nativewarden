import AppKit

/// Vault navigation sidebar showing scopes, types, folders, and collections, plus the
/// logged-in account and sync status footer.
///
/// The core provides the ordered list of places and item counts; this controller groups them
/// under section headings, assigns SF Symbols, and reports selection changes back to the core.
final class SidebarViewController: NSViewController, NSTableViewDataSource, NSTableViewDelegate,
    NSMenuDelegate
{
    private let core: Core

    /// A row in the sidebar table.
    private enum Line: Equatable {
        case heading(String)
        case place(Place)
    }

    private let tableView = NSTableView()
    private let accountLabel = NSTextField(labelWithString: "")
    private let statusLabel = NSTextField.footnote()
    private let syncButton = IconActionButton(
        symbol: .sync, described: String(localized: "Sync Now"), side: 26, pointSize: 12.5,
        weight: .medium, target: nil, action: #selector(AppDelegate.syncVault(_:)))

    private var lines: [Line] = []
    private var shownPlacesRevision: UInt64?
    /// Guard flag preventing programmatic selection updates from looping back to the core.
    private var isApplyingSnapshot = false

    init(core: Core) {
        self.core = core
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view controller is created programmatically.")
    }

    override func loadView() {
        let column = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("place"))
        column.resizingMask = .autoresizingMask
        tableView.addTableColumn(column)
        tableView.headerView = nil
        tableView.style = .sourceList
        tableView.rowSizeStyle = .default
        tableView.floatsGroupRows = false
        tableView.allowsEmptySelection = true
        tableView.allowsMultipleSelection = false
        tableView.dataSource = self
        tableView.delegate = self
        tableView.setAccessibilityLabel(String(localized: "Vault"))
        tableView.named("vault.sidebar")
        let menu = NSMenu()
        menu.delegate = self
        tableView.menu = menu

        let scrollView = NSScrollView()
        scrollView.documentView = tableView
        scrollView.hasVerticalScroller = true
        scrollView.drawsBackground = false
        scrollView.translatesAutoresizingMaskIntoConstraints = false

        accountLabel.font = .systemFont(ofSize: 11.5, weight: .medium)
        accountLabel.textColor = .secondaryLabelColor
        accountLabel.lineBreakMode = .byTruncatingMiddle
        accountLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        accountLabel.named("vault.account")
        statusLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        statusLabel.named("vault.status")

        syncButton.named("vault.sync")

        let text = NSStackView(views: [accountLabel, statusLabel])
        text.orientation = .vertical
        text.alignment = .leading
        text.spacing = 1.5
        let footer = row([text, spacer(), syncButton], spacing: 6)
        footer.alignment = .centerY
        footer.translatesAutoresizingMaskIntoConstraints = false

        let footerDivider = NSBox()
        footerDivider.boxType = .separator
        footerDivider.translatesAutoresizingMaskIntoConstraints = false

        let container = NSView()
        container.addSubview(scrollView)
        container.addSubview(footerDivider)
        container.addSubview(footer)
        NSLayoutConstraint.activate([
            scrollView.topAnchor.constraint(equalTo: container.topAnchor),
            scrollView.leadingAnchor.constraint(equalTo: container.leadingAnchor),
            scrollView.trailingAnchor.constraint(equalTo: container.trailingAnchor),
            scrollView.bottomAnchor.constraint(equalTo: footerDivider.topAnchor),
            footerDivider.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 12),
            footerDivider.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -12),
            footerDivider.bottomAnchor.constraint(equalTo: footer.topAnchor, constant: -8),
            footer.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 14),
            footer.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -10),
            footer.bottomAnchor.constraint(equalTo: container.bottomAnchor, constant: -10),
        ])
        view = container
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        core.follow(self) { $0.update() }
        update()
    }

    // MARK: Snapshot Updates

    private func update() {
        let snapshot = core.snapshot
        isApplyingSnapshot = true
        defer { isApplyingSnapshot = false }

        if shownPlacesRevision != snapshot.placesRevision {
            shownPlacesRevision = snapshot.placesRevision
            lines = Self.lines(for: snapshot.places)
            tableView.reloadData()
        }
        // Disable scope navigation while the item editor is open.
        tableView.isEnabled = snapshot.can.contains(.choosePlace)

        // Sync table selection with the core's active place.
        let selected = lines.firstIndex { line in
            if case .place(let place) = line { place.index == snapshot.currentPlace } else { false }
        }
        if let selected {
            if tableView.selectedRow != selected {
                tableView.selectRowIndexes([selected], byExtendingSelection: false)
            }
        } else if tableView.selectedRow >= 0 {
            tableView.deselectAll(nil)
        }

        accountLabel.stringValue = snapshot.account?.email ?? ""
        accountLabel.toolTip = snapshot.account.map { "\($0.email)\n\($0.server)" }
        syncButton.isEnabled = snapshot.can.contains(.sync)
        updateStatus(for: snapshot)
    }

    /// Inserts section headings wherever `Place.section` changes.
    private static func lines(for places: [Place]) -> [Line] {
        var lines: [Line] = []
        var section: PlaceSection?
        for place in places {
            if place.section != section {
                section = place.section
                if let heading = place.section.heading {
                    lines.append(.heading(heading))
                }
            }
            lines.append(.place(place))
        }
        return lines
    }

    private func updateStatus(for snapshot: Snapshot) {
        statusLabel.textColor = .tertiaryLabelColor
        statusLabel.toolTip = nil
        // Render the single-line footer status selected by the core.
        switch snapshot.status {
        case .busy:
            statusLabel.stringValue = snapshot.activity.label ?? ""
        case .problem:
            statusLabel.stringValue = snapshot.problem?.summary ?? ""
            statusLabel.textColor = .systemRed
            statusLabel.toolTip = snapshot.problem?.detail
        case .synced:
            let when = snapshot.lastSync.map(Self.syncTime.string(from:)) ?? ""
            statusLabel.stringValue = String(localized: "Synced \(when)")
        case .nothing:
            statusLabel.stringValue = ""
        }
    }

    /// Formats relative sync timestamps (e.g. "Today at 2:05 PM", "Yesterday at 9:30 AM").
    private static let syncTime: DateFormatter = {
        let formatter = DateFormatter()
        formatter.dateStyle = .medium
        formatter.timeStyle = .short
        formatter.doesRelativeDateFormatting = true
        return formatter
    }()

    /// Labels of all sidebar places in display order (used by tests).
    var placeLabels: [String] {
        lines.compactMap { line in
            if case .place(let place) = line { place.label } else { nil }
        }
    }

    /// Selects the sidebar place with the matching label. Returns `true` if found and selectable.
    @discardableResult
    func choosePlace(labelled label: String) -> Bool {
        let index = lines.firstIndex { line in
            if case .place(let place) = line { place.label == label } else { false }
        }
        guard let index, tableView.isEnabled else { return false }
        tableView.selectRowIndexes([index], byExtendingSelection: false)
        return true
    }

    // MARK: Table Data Source & Delegate

    func numberOfRows(in tableView: NSTableView) -> Int {
        lines.count
    }

    func tableView(_ tableView: NSTableView, isGroupRow row: Int) -> Bool {
        if case .heading = lines[row] { true } else { false }
    }

    func tableView(_ tableView: NSTableView, shouldSelectRow row: Int) -> Bool {
        if case .place = lines[row] { true } else { false }
    }

    func tableView(_ tableView: NSTableView, heightOfRow row: Int) -> CGFloat {
        switch lines[row] {
        case .heading(let title): title.isEmpty ? 12 : 26
        case .place: 28
        }
    }

    func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int)
        -> NSView?
    {
        switch lines[row] {
        case .heading(let title):
            let identifier = NSUserInterfaceItemIdentifier("Heading")
            let cell =
                tableView.makeView(withIdentifier: identifier, owner: self) as? NSTableCellView
                ?? {
                    let cell = NSTableCellView()
                    cell.identifier = identifier
                    let label = NSTextField(labelWithString: "")
                    label.translatesAutoresizingMaskIntoConstraints = false
                    cell.addSubview(label)
                    cell.textField = label
                    NSLayoutConstraint.activate([
                        label.leadingAnchor.constraint(equalTo: cell.leadingAnchor, constant: 2),
                        label.centerYAnchor.constraint(equalTo: cell.centerYAnchor),
                    ])
                    return cell
                }()
            cell.textField?.stringValue = title
            return cell
        case .place(let place):
            let identifier = NSUserInterfaceItemIdentifier("Place")
            let cell =
                tableView.makeView(withIdentifier: identifier, owner: self) as? PlaceCellView
                ?? PlaceCellView(identifier: identifier)
            cell.show(place)
            return cell
        }
    }

    func tableViewSelectionDidChange(_ notification: Notification) {
        guard !isApplyingSnapshot else { return }
        let row = tableView.selectedRow
        if lines.indices.contains(row), case .place(let place) = lines[row] {
            core.choosePlace(place.index)
        }
    }

    // MARK: Folders

    /// Builds the context menu for the clicked sidebar row (Rename/Delete for folders, plus New Folder).
    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        let snapshot = core.snapshot
        // Folder management actions require an unlocked, idle vault.
        guard snapshot.can.contains(.newFolder) else { return }
        let row = tableView.clickedRow
        if lines.indices.contains(row), case .place(let place) = lines[row],
            case .folder(let name) = place.scope
        {
            let rename = menu.addItem(
                withTitle: String(localized: "Rename…"), action: #selector(renameClicked(_:)),
                keyEquivalent: "")
            rename.target = self
            rename.representedObject = name
            let delete = menu.addItem(
                withTitle: String(localized: "Delete…"), action: #selector(deleteClicked(_:)),
                keyEquivalent: "")
            delete.target = self
            delete.representedObject = name
            menu.addItem(.separator())
        }
        menu.addItem(
            withTitle: String(localized: "New Folder…"),
            action: #selector(AppDelegate.newFolder(_:)), keyEquivalent: "")
    }

    @objc private func renameClicked(_ sender: NSMenuItem) {
        if let name = sender.representedObject as? String {
            askToRename(folder: name)
        }
    }

    @objc private func deleteClicked(_ sender: NSMenuItem) {
        if let name = sender.representedObject as? String {
            askToDelete(folder: name)
        }
    }

    /// Prompts for a new folder name and creates it via the core.
    func askForNewFolder() {
        guard let window = view.window else { return }
        let alert = NSAlert.folderNamePrompt(renaming: nil)
        alert.beginSheetModal(for: window) { [core] response in
            let name = (alert.accessoryView as? NSTextField)?.stringValue ?? ""
            if response == .alertFirstButtonReturn {
                core.createFolder(named: name)
            }
        }
    }

    /// Prompts for a new name and renames the specified folder via the core.
    func askToRename(folder name: String) {
        guard let window = view.window else { return }
        let alert = NSAlert.folderNamePrompt(renaming: name)
        alert.beginSheetModal(for: window) { [core] response in
            let newName = (alert.accessoryView as? NSTextField)?.stringValue ?? ""
            if response == .alertFirstButtonReturn, newName != name {
                core.renameFolder(name, to: newName)
            }
        }
    }

    /// Requests deletion of `name`; the core prompts for confirmation first.
    func askToDelete(folder name: String) {
        core.deleteFolder(name)
    }
}

/// Sidebar row cell displaying an SF Symbol, place name, and item count.
private final class PlaceCellView: NSTableCellView {
    private let icon = NSImageView()
    private let nameLabel = NSTextField(labelWithString: "")
    private let countLabel = NSTextField(labelWithString: "")

    init(identifier: NSUserInterfaceItemIdentifier) {
        super.init(frame: .zero)
        self.identifier = identifier

        icon.setContentHuggingPriority(.required, for: .horizontal)
        nameLabel.lineBreakMode = .byTruncatingTail
        nameLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        countLabel.font = .monospacedDigitSystemFont(ofSize: 11, weight: .medium)
        countLabel.textColor = .secondaryLabelColor
        countLabel.setContentHuggingPriority(.required, for: .horizontal)
        countLabel.setContentCompressionResistancePriority(.required, for: .horizontal)

        let line = row([icon, nameLabel, spacer(), countLabel], spacing: 7)
        line.alignment = .centerY
        addSubview(line)
        line.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            icon.widthAnchor.constraint(equalToConstant: 20),
            line.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 2),
            line.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -4),
            line.centerYAnchor.constraint(equalTo: centerYAnchor),
        ])
        imageView = icon
        textField = nameLabel
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view is created programmatically.")
    }

    func show(_ place: Place) {
        let label = place.label
        icon.image = place.scope.mark.image(label)
        nameLabel.stringValue = label
        // Omit the count badge when a scope is empty.
        countLabel.stringValue = place.count > 0 ? "\(place.count)" : ""
        setAccessibilityLabel(
            place.count > 0 ? String(localized: "\(label), \(place.count) items") : label)
    }
}
