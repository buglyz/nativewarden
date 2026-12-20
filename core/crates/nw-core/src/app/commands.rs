//! User-facing commands and the rules for when each command is offered and enabled.

use super::{Activity, FieldRole, Scope, Screen, View};
use crate::model::ItemKind;

#[cfg(doc)]
use super::App;

/// A user action that may or may not be available depending on the current state (such as a menu
/// item or toolbar button).
///
/// Shells inspect two bitsets on [`View`]:
/// - [`View::can`]: whether the command is currently enabled (e.g., menu items and buttons).
/// - [`View::offers`]: whether the command applies to the selected item at all (e.g., which
///   action buttons to show in the detail pane).
///
/// All availability rules live in `commands_of` so shells never duplicate or diverge from core
/// policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    /// Sync the vault with the server.
    Sync = 0,
    /// Lock the vault.
    Lock = 1,
    /// Log out of the current account.
    LogOut = 2,
    /// Focus the search box.
    Find = 3,
    /// Switch to another sidebar scope.
    ChoosePlace = 4,
    /// Create a new vault item.
    NewItem = 5,
    /// Create a new folder.
    NewFolder = 6,
    /// Create a new Send.
    NewSend = 7,
    /// Rename the currently selected folder.
    RenameFolder = 8,
    /// Delete the currently selected folder.
    DeleteFolder = 9,
    /// Edit the selected item or Send.
    Edit = 10,
    /// Save changes in the editor.
    Save = 11,
    /// Toggle the favorite flag on the selected item.
    ToggleFavorite = 12,
    /// Attach a file to the selected item.
    AttachFile = 13,
    /// Move the selected item to the trash.
    MoveToTrash = 14,
    /// Restore the selected item from the trash.
    Restore = 15,
    /// Permanently delete the selected trashed item or Send.
    Delete = 16,
    /// Copy the share link of the selected Send.
    CopySendLink = 17,
    /// Remove the password from the selected Send.
    RemoveSendPassword = 18,
    /// Copy the selected item's username.
    CopyUsername = 19,
    /// Copy the selected item's password.
    CopyPassword = 20,
    /// Copy the selected item's verification code.
    CopyCode = 21,
    /// Save an attachment from the selected item.
    SaveAttachment = 22,
    /// Permanently remove an attachment from the selected item.
    RemoveAttachment = 23,
    /// Show SSH client configuration for the selected SSH key item ([`App::ssh_host_setup`]).
    SetUpSsh = 24,
    /// Open or modify settings and device unlock. Only available while the vault is unlocked so
    /// security settings cannot be altered without authentication.
    ChangeSettings = 25,
    /// Clear the current item selection (`App::select(None)`). Available when an item is selected
    /// and the editor is not open (typically bound to Escape when no inner control handles it).
    Deselect = 26,
    /// Type the selected login into the window the person goes to next ([`App::type_selected`]).
    /// Offered for a login Auto-Type can type while Auto-Type is on (see [`Detail::can_type`]).
    ///
    /// [`Detail::can_type`]: super::Detail::can_type
    TypeIntoApp = 27,
}

/// A bitset of [`Command`] values.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Commands(u32);

impl Commands {
    /// Returns whether `command` is included in this set.
    pub fn has(self, command: Command) -> bool {
        self.0 & (1 << command as u32) != 0
    }

    /// Returns a copy of this set with `command` included if `when` is `true`.
    fn with(self, command: Command, when: bool) -> Self {
        Self(self.0 | (u32::from(when) << command as u32))
    }
}

/// Computes `(can, offers)` for a view whose other fields have already been populated.
pub(super) fn commands_of(view: &View) -> (Commands, Commands) {
    use Command::*;
    let unlocked = view.screen == Screen::Unlocked;
    let idle = view.activity == Activity::Idle;
    let editing = view.editing.is_some();
    // Serialize mutating operations: disallow starting a new action while busy or editing.
    let free = unlocked && idle && !editing;
    let can_change = view.can_change;
    let detail = view.detail.as_deref().filter(|_| unlocked);
    let is_send = detail.is_some_and(|detail| detail.send.is_some());
    let trashed = detail.is_some_and(|detail| detail.trashed);
    // Active (non-trashed) vault item, which supports the full set of item actions.
    let kept = detail.is_some() && !is_send && !trashed;
    // Offer copy commands whenever the selected item has a matching field.
    let copies = |command: Command| detail.is_some_and(|detail| detail.field_of(command).is_some());
    let has = |role: FieldRole| {
        detail.is_some_and(|detail| detail.fields.iter().any(|field| field.role == role))
    };

    let offers = Commands::default()
        .with(Edit, detail.is_some() && !trashed)
        .with(ToggleFavorite, kept)
        .with(AttachFile, kept)
        .with(MoveToTrash, kept)
        // Trashed items can be restored or permanently deleted; Sends have no trash and are
        // deleted directly.
        .with(Restore, trashed)
        .with(Delete, trashed || is_send)
        .with(CopySendLink, copies(CopySendLink))
        .with(RemoveSendPassword, has(FieldRole::SendPassword))
        .with(CopyUsername, copies(CopyUsername))
        .with(CopyPassword, copies(CopyPassword))
        .with(CopyCode, copies(CopyCode))
        .with(
            SaveAttachment,
            detail.is_some_and(|detail| !detail.attachments.is_empty()),
        )
        .with(
            RemoveAttachment,
            kept && detail.is_some_and(|detail| !detail.attachments.is_empty()),
        )
        .with(
            SetUpSsh,
            kept && detail.is_some_and(|detail| detail.kind == ItemKind::SshKey),
        )
        .with(
            TypeIntoApp,
            kept && detail.is_some_and(|detail| detail.can_type),
        );

    // Local read-only actions (like copying fields) do not require network idle state.
    let reads = unlocked && !editing;
    let in_folder = matches!(view.scope, Scope::Folder(_));
    let can = Commands::default()
        .with(Sync, unlocked && idle)
        .with(Lock, unlocked)
        .with(LogOut, view.screen != Screen::LoggedOut)
        .with(Find, unlocked)
        .with(ChoosePlace, unlocked && !editing)
        .with(NewItem, free && can_change)
        .with(NewFolder, free && can_change)
        .with(NewSend, free && can_change)
        .with(RenameFolder, free && can_change && in_folder)
        .with(DeleteFolder, free && can_change && in_folder)
        .with(Edit, free && can_change && offers.has(Edit))
        .with(Save, editing && idle && view.draft_can_save)
        .with(
            ToggleFavorite,
            free && can_change && offers.has(ToggleFavorite),
        )
        .with(AttachFile, free && can_change && offers.has(AttachFile))
        // Trashing, restoring, and deleting do not re-encrypt items, so they remain allowed on
        // read-only vaults.
        .with(MoveToTrash, free && offers.has(MoveToTrash))
        .with(Restore, free && offers.has(Restore))
        .with(Delete, free && offers.has(Delete))
        .with(RemoveSendPassword, free && offers.has(RemoveSendPassword))
        .with(CopySendLink, reads && offers.has(CopySendLink))
        .with(CopyUsername, reads && offers.has(CopyUsername))
        .with(CopyPassword, reads && offers.has(CopyPassword))
        .with(CopyCode, reads && offers.has(CopyCode))
        .with(SaveAttachment, free && offers.has(SaveAttachment))
        .with(
            RemoveAttachment,
            free && can_change && offers.has(RemoveAttachment),
        )
        .with(SetUpSsh, reads && offers.has(SetUpSsh))
        .with(TypeIntoApp, reads && offers.has(TypeIntoApp))
        .with(ChangeSettings, unlocked)
        // Deselecting is purely local and does not require idle state.
        .with(Deselect, reads && detail.is_some());
    (can, offers)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::runtime::Handle;

    use super::*;
    use crate::app::{App, Editing, detail::detail_of, tests::login_item};
    use crate::session::Core;

    #[tokio::test]
    async fn what_can_be_done_follows_from_the_view_and_is_said_in_one_place() {
        use Command::*;
        let directory = tempfile::tempdir().unwrap();
        let core = Arc::new(Core::open(crate::Paths::in_dir(directory.path())).unwrap());
        let app = App::new(core, Handle::current(), || {});
        let all = [
            Sync,
            Lock,
            LogOut,
            Find,
            ChoosePlace,
            NewItem,
            NewFolder,
            NewSend,
            RenameFolder,
            DeleteFolder,
            Edit,
            Save,
            ToggleFavorite,
            AttachFile,
            MoveToTrash,
            Restore,
            Delete,
            CopySendLink,
            RemoveSendPassword,
            CopyUsername,
            CopyPassword,
            CopyCode,
            SaveAttachment,
            RemoveAttachment,
            SetUpSsh,
            ChangeSettings,
            Deselect,
            TypeIntoApp,
        ];
        let listed = |commands: Commands| -> Vec<Command> {
            all.into_iter().filter(|it| commands.has(*it)).collect()
        };
        let can = |view: &View| listed(commands_of(view).0);
        let offers = |view: &View| listed(commands_of(view).1);

        // Logged out: no commands enabled (including settings).
        let logged_out = View::clone(&app.view());
        assert_eq!(can(&logged_out), []);
        assert_eq!(app.view().can, Commands::default());
        // Locked: only logging out is allowed; settings require unlocking first.
        let locked = View {
            screen: Screen::Locked,
            ..logged_out.clone()
        };
        assert_eq!(can(&locked), [LogOut]);

        // Unlocked with nothing selected.
        let open = View {
            screen: Screen::Unlocked,
            can_change: true,
            ..logged_out.clone()
        };
        assert_eq!(
            can(&open),
            [
                Sync,
                Lock,
                LogOut,
                Find,
                ChoosePlace,
                NewItem,
                NewFolder,
                NewSend,
                ChangeSettings
            ]
        );
        assert_eq!(offers(&open), []);
        // Viewing a folder enables rename and delete folder commands.
        let in_folder = View {
            scope: Scope::Folder("Work".into()),
            ..open.clone()
        };
        assert!(commands_of(&in_folder).0.has(RenameFolder));
        assert!(commands_of(&in_folder).0.has(DeleteFolder));

        // Selected login: its item commands are both offered and enabled.
        let item = login_item();
        let selected = View {
            detail: Some(Arc::new(detail_of(&item, true, false, true))),
            ..open.clone()
        };
        let its_own = [
            Edit,
            ToggleFavorite,
            AttachFile,
            MoveToTrash,
            CopyUsername,
            CopyPassword,
            CopyCode,
            TypeIntoApp,
        ];
        assert_eq!(offers(&selected), its_own);
        for command in its_own {
            assert!(commands_of(&selected).0.has(command), "{command:?}");
        }
        // Typing into another app is only offered while Auto-Type is on.
        let without_typing = View {
            detail: Some(Arc::new(detail_of(&item, true, false, false))),
            ..open.clone()
        };
        assert!(!commands_of(&without_typing).1.has(TypeIntoApp));
        assert!(!commands_of(&without_typing).0.has(TypeIntoApp));
        // Deselect is enabled when an item is selected, but is not part of `offers`.
        assert!(commands_of(&selected).0.has(Deselect));
        assert!(!commands_of(&open).0.has(Deselect));
        // While busy, mutating commands pause, but local read-only commands stay enabled.
        let busy = View {
            activity: Activity::Syncing,
            ..selected.clone()
        };
        assert_eq!(
            can(&busy),
            [
                Lock,
                LogOut,
                Find,
                ChoosePlace,
                CopyUsername,
                CopyPassword,
                CopyCode,
                ChangeSettings,
                Deselect,
                TypeIntoApp
            ]
        );
        assert_eq!(
            offers(&busy),
            its_own,
            "offered item actions should remain stable while busy"
        );
        // While editing, selection stays fixed and Save becomes enabled once the draft is valid.
        let editing = View {
            editing: Some(Editing::Item),
            ..selected.clone()
        };
        assert_eq!(can(&editing), [Sync, Lock, LogOut, Find, ChangeSettings]);
        let changed = View {
            draft_can_save: true,
            ..editing.clone()
        };
        assert!(commands_of(&changed).0.has(Save));
        // Read-only vault: trashing is still allowed because it does not encrypt data, while
        // edits and creates are disabled.
        let read_only = View {
            can_change: false,
            ..selected.clone()
        };
        assert_eq!(
            can(&read_only),
            [
                Sync,
                Lock,
                LogOut,
                Find,
                ChoosePlace,
                MoveToTrash,
                CopyUsername,
                CopyPassword,
                CopyCode,
                ChangeSettings,
                Deselect,
                TypeIntoApp
            ]
        );

        // Trashed items can be restored, permanently deleted, or copied, but not edited.
        let mut binned = login_item();
        binned.trashed = true;
        let in_trash = View {
            detail: Some(Arc::new(detail_of(&binned, true, false, true))),
            ..open.clone()
        };
        assert_eq!(
            offers(&in_trash),
            [Restore, Delete, CopyUsername, CopyPassword, CopyCode]
        );
        assert!(!commands_of(&in_trash).0.has(Edit));

        // Locking clears all item commands even if a stale detail remained.
        let relocked = View {
            screen: Screen::Locked,
            ..selected.clone()
        };
        assert_eq!(can(&relocked), [LogOut]);
        assert_eq!(offers(&relocked), []);
    }
}
