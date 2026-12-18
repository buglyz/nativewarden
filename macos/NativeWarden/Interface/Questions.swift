import AppKit

// Alert builders for confirmation dialogs, master password prompts, folder naming, and asking to
// be allowed to record the screen.

extension NSAlert {
    /// Builds an alert asking whether to allow an SSH key signing request.
    static func sshRequestPrompt(_ request: SshRequest) -> NSAlert {
        let alert = NSAlert()
        alert.messageText = String(localized: "Allow use of SSH key “\(request.keyName)”?")
        alert.informativeText = [request.purpose, request.forwardedWarning, request.fingerprint]
            .compactMap { $0 }
            .filter { !$0.isEmpty }
            .joined(separator: "\n\n")
        // Because this alert can appear unexpectedly while the user is typing in another
        // app, Return defaults to Deny so an accidental keypress never approves a request.
        let deny = alert.addButton(withTitle: String(localized: "Deny"))
        deny.keyEquivalent = "\r"
        let allow = alert.addButton(withTitle: String(localized: "Allow"))
        allow.keyEquivalent = ""
        if request.isForwarded {
            alert.alertStyle = .critical
        }
        return alert
    }

    /// Builds an alert prompting for the master password before accessing a protected item.
    /// The password input field is attached as the alert's `accessoryView`.
    static func masterPasswordPrompt(itemName: String, wasWrong: Bool) -> NSAlert {
        let alert = NSAlert()
        alert.messageText = String(localized: "Enter your master password for “\(itemName)”")
        alert.informativeText =
            wasWrong
            ? String(localized: "Incorrect master password. Please try again.")
            : String(localized: "This item requires your master password before you can view or edit it.")
        let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        field.placeholderString = String(localized: "Master Password")
        field.named("item.password")
        alert.accessoryView = field
        alert.window.initialFirstResponder = field
        alert.addButton(withTitle: String(localized: "Continue"))
        alert.addButton(withTitle: String(localized: "Cancel"))
        return alert
    }

    /// Builds an alert prompting for the master password before changing device unlock settings.
    /// The password input field is attached as the alert's `accessoryView`.
    static func masterPasswordPromptForDeviceUnlock() -> NSAlert {
        let alert = NSAlert()
        alert.messageText = String(localized: "Enter your master password")
        alert.informativeText = String(
            localized:
                "Enter your master password to change how your vault is unlocked on this Mac.")
        let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        field.placeholderString = String(localized: "Master Password")
        field.named("settings.unlock.password")
        alert.accessoryView = field
        alert.window.initialFirstResponder = field
        alert.addButton(withTitle: String(localized: "Continue"))
        alert.addButton(withTitle: String(localized: "Cancel"))
        return alert
    }

    /// Builds a confirmation alert for an action requested by the core.
    /// The first button confirms the action and the second cancels it.
    static func confirmation(_ confirmation: Confirmation) -> NSAlert {
        switch confirmation.what {
        case .logOut: logOutConfirmation(email: confirmation.subject)
        case .deleteItem: deleteConfirmation(itemName: confirmation.subject)
        case .deleteSend: deleteSendConfirmation(sendName: confirmation.subject)
        case .removeAttachment: removeAttachmentConfirmation(fileName: confirmation.subject)
        case .deleteFolder: deleteFolderConfirmation(folderName: confirmation.subject)
        case .discardEdits: discardConfirmation()
        }
    }

    /// Builds a confirmation alert before removing an attachment from an item.
    static func removeAttachmentConfirmation(fileName: String) -> NSAlert {
        let alert = NSAlert()
        alert.messageText = String(localized: "Remove “\(fileName)” from this item?")
        alert.informativeText = String(
            localized: "The file will be deleted from your vault. This cannot be undone.")
        alert.addButton(withTitle: String(localized: "Remove")).hasDestructiveAction = true
        alert.addButton(withTitle: String(localized: "Cancel"))
        return alert
    }

    /// Builds a confirmation alert before permanently deleting an item.
    static func deleteConfirmation(itemName: String) -> NSAlert {
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = String(localized: "Delete “\(itemName)” permanently?")
        alert.informativeText = String(
            localized: "This item will be permanently deleted from your vault on all devices. This cannot be undone.")
        alert.addButton(withTitle: String(localized: "Delete")).hasDestructiveAction = true
        alert.addButton(withTitle: String(localized: "Cancel"))
        return alert
    }

    /// Builds a confirmation alert before permanently deleting a Send.
    static func deleteSendConfirmation(sendName: String) -> NSAlert {
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = String(localized: "Delete Send “\(sendName)”?")
        alert.informativeText = String(
            localized: "Its link will stop working immediately. This cannot be undone.")
        alert.addButton(withTitle: String(localized: "Delete")).hasDestructiveAction = true
        alert.addButton(withTitle: String(localized: "Cancel"))
        return alert
    }

    /// Builds a confirmation alert before deleting a folder.
    static func deleteFolderConfirmation(folderName: String) -> NSAlert {
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = String(localized: "Delete folder “\(folderName)”?")
        alert.informativeText = String(
            localized: "Items in this folder will remain in your vault without a folder.")
        alert.addButton(withTitle: String(localized: "Delete")).hasDestructiveAction = true
        alert.addButton(withTitle: String(localized: "Cancel"))
        return alert
    }

    /// Builds an alert prompting for a folder name when creating or renaming a folder.
    /// The text field is attached as the alert's `accessoryView`.
    static func folderNamePrompt(renaming current: String?) -> NSAlert {
        let alert = NSAlert()
        alert.messageText =
            current.map { String(localized: "Rename “\($0)”") } ?? String(localized: "New Folder")
        alert.informativeText = String(localized: "Folders are private to your account and help organize your items.")
        let field = NSTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        field.stringValue = current ?? ""
        field.placeholderString = String(localized: "Folder Name")
        field.named("folder.name")
        alert.accessoryView = field
        alert.window.initialFirstResponder = field
        alert.addButton(
            withTitle: current == nil ? String(localized: "Create") : String(localized: "Rename"))
        alert.addButton(withTitle: String(localized: "Cancel"))
        return alert
    }

    /// Builds an alert saying that macOS has not allowed NativeWarden to record the screen,
    /// which scanning a QR code takes, and offering to open System Settings where it can be
    /// allowed.
    static func screenRecordingPrompt() -> NSAlert {
        let alert = NSAlert()
        alert.messageText = String(localized: "NativeWarden is not allowed to record the screen")
        alert.informativeText = String(
            localized:
                "To scan a QR code, NativeWarden takes a picture of the area of the screen that you select and looks for the code in it. The picture stays on this Mac and is discarded as soon as it has been read.\n\nTurn NativeWarden on \(ScreenRecordingPlace.words()), then scan again. If macOS asks to quit and reopen NativeWarden, save this item first."
        )
        alert.addButton(withTitle: String(localized: "Open System Settings…"))
        alert.addButton(withTitle: String(localized: "Cancel"))
        return alert
    }

    /// Builds a confirmation alert before closing the editor with unsaved changes.
    static func discardConfirmation() -> NSAlert {
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = String(localized: "Discard unsaved changes?")
        alert.informativeText = String(localized: "Your changes have not been saved.")
        alert.addButton(withTitle: String(localized: "Discard")).hasDestructiveAction = true
        alert.addButton(withTitle: String(localized: "Keep Editing"))
        return alert
    }
}
