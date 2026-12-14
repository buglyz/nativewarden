import AppKit

/// Displays the filtered list of vault items for the active scope and search query.
final class ItemListViewController: NSViewController, NSTableViewDataSource, NSTableViewDelegate {
    private let core: Core
    private let icons: IconStore

    private let tableView = NSTableView()
    private let emptyView = EmptyStateView(named: "vault.empty")

    private var rows: [ItemRow] = []
    private var shownItemsRevision: UInt64?
    private var shownIconsRevision: UInt64?
    /// Guard flag preventing programmatic selection updates from looping back to the core.
    private var isApplyingSnapshot = false

    init(core: Core, icons: IconStore) {
        self.core = core
        self.icons = icons
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view controller is created programmatically.")
    }

    override func loadView() {
        let column = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("item"))
        column.resizingMask = .autoresizingMask
        tableView.addTableColumn(column)
        tableView.headerView = nil
        tableView.style = .inset
        tableView.rowHeight = 56
        tableView.intercellSpacing = NSSize(width: 0, height: 2)
        tableView.allowsEmptySelection = true
        tableView.allowsMultipleSelection = false
        tableView.dataSource = self
        tableView.delegate = self
        tableView.setAccessibilityLabel(String(localized: "Items"))
        tableView.named("vault.list")

        let scrollView = NSScrollView()
        scrollView.documentView = tableView
        scrollView.hasVerticalScroller = true
        scrollView.drawsBackground = false

        let container = NSView()
        container.addSubview(scrollView)
        container.addSubview(emptyView)
        scrollView.pinEdges(to: container)
        emptyView.pinEdges(to: container)
        view = container
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        core.follow(self) { $0.update() }
        update()
    }

    private func update() {
        let snapshot = core.snapshot
        isApplyingSnapshot = true
        defer { isApplyingSnapshot = false }

        // Disable selection changes while the item editor is open.
        tableView.isEnabled = snapshot.can.contains(.choosePlace)

        if shownItemsRevision != snapshot.itemsRevision {
            shownItemsRevision = snapshot.itemsRevision
            shownIconsRevision = snapshot.iconsRevision
            rows = snapshot.items
            tableView.reloadData()
        } else if shownIconsRevision != snapshot.iconsRevision {
            // Refresh visible rows when newly fetched website icons arrive.
            shownIconsRevision = snapshot.iconsRevision
            tableView.enumerateAvailableRowViews { rowView, row in
                guard rows.indices.contains(row),
                    let cell = rowView.view(atColumn: 0) as? ItemCellView
                else { return }
                cell.show(rows[row], icon: icons.image(forHost: rows[row].icon))
            }
        }

        // Sync table selection with the core's currently selected item.
        let selected = snapshot.detail.flatMap { detail in
            rows.firstIndex { $0.id == detail.id }
        }
        if let selected {
            if tableView.selectedRow != selected {
                tableView.selectRowIndexes([selected], byExtendingSelection: false)
                tableView.scrollRowToVisible(selected)
            }
        } else if tableView.selectedRow >= 0 {
            tableView.deselectAll(nil)
        }

        // Show the appropriate empty state when the list has no items or no search matches.
        switch snapshot.listEmpty {
        case .nothingThere:
            emptyView.show(snapshot.scope.mark, title: snapshot.scope.emptyLabel)
        case .nothingFound:
            let search = snapshot.search.trimmingCharacters(in: .whitespaces)
            emptyView.show(
                .nothingFound, title: String(localized: "No Results for “\(search)”"),
                message: String(localized: "No items in \(snapshot.scope.label) match your search."))
        case nil:
            break
        }
        emptyView.isHidden = snapshot.listEmpty == nil
    }

    // MARK: Table Data Source & Delegate

    func numberOfRows(in tableView: NSTableView) -> Int {
        rows.count
    }

    func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int)
        -> NSView?
    {
        let identifier = NSUserInterfaceItemIdentifier("ItemCell")
        let cell =
            tableView.makeView(withIdentifier: identifier, owner: self) as? ItemCellView
            ?? ItemCellView(identifier: identifier)
        cell.show(rows[row], icon: icons.image(forHost: rows[row].icon))
        return cell
    }

    func tableViewSelectionDidChange(_ notification: Notification) {
        guard !isApplyingSnapshot else { return }
        let row = tableView.selectedRow
        core.select(itemID: rows.indices.contains(row) ? rows[row].id : nil)
    }
}

/// Row cell for a vault item, showing its icon tile, title, subtitle, and favorite star.
private final class ItemCellView: NSTableCellView {
    private let tile = IconTile(side: 34)
    private let nameLabel = NSTextField(labelWithString: "")
    private let subtitleLabel = NSTextField(labelWithString: "")
    private let star = NSImageView()

    init(identifier: NSUserInterfaceItemIdentifier) {
        super.init(frame: .zero)
        self.identifier = identifier

        nameLabel.font = .systemFont(ofSize: 13, weight: .medium)
        nameLabel.lineBreakMode = .byTruncatingTail
        subtitleLabel.lineBreakMode = .byTruncatingTail
        subtitleLabel.font = .systemFont(ofSize: 11.5)
        subtitleLabel.textColor = .secondaryLabelColor
        star.image = Symbol.favorite.image(String(localized: "Favorite"))
        star.symbolConfiguration = NSImage.SymbolConfiguration(pointSize: 10, weight: .medium)
        star.contentTintColor = .systemYellow
        star.setContentHuggingPriority(.required, for: .horizontal)

        let text = NSStackView(views: [nameLabel, subtitleLabel])
        text.orientation = .vertical
        text.alignment = .leading
        text.spacing = 2.5
        text.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)

        let line = row([tile, text, spacer(), star], spacing: 11)
        line.alignment = .centerY
        addSubview(line)
        line.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            line.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 4),
            line.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -6),
            line.centerYAnchor.constraint(equalTo: centerYAnchor),
        ])
        textField = nameLabel
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view is created programmatically.")
    }

    func show(_ item: ItemRow, icon: NSImage?) {
        tile.show(kind: item.kind, icon: icon)
        nameLabel.stringValue = item.name
        // Fall back to the item type label when there is no subtitle (e.g. username).
        subtitleLabel.stringValue = item.subtitle.isEmpty ? item.kind.label : item.subtitle
        star.isHidden = !item.isFavorite
    }
}
