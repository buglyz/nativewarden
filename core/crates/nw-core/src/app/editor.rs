//! Item and Send editor state, diff computation, and editing commands.

use std::sync::Arc;

use super::{
    Activity, App, Draft, DraftField, FieldRole, Problem, Scope, by_id,
    draft::{PROPERTIES, is_custom},
    sends,
};
use crate::{
    crypto::generate_ssh_key,
    error::{Error, Result},
    generator::generate_password,
    model::{ItemKind, UriMatch},
    qr::Picture,
    send::SendKind,
    store::unix_now,
    totp,
    write::{Change, NewItem},
};

#[cfg(doc)]
use super::View;

/// Whether the editor is modifying an existing item or creating a new one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Editing {
    /// Editing the currently selected item or Send.
    Item,
    /// Creating a new item or Send.
    NewItem,
}

/// Active editor session tracking both the initial baseline and current draft.
#[derive(Clone)]
pub(super) struct Editor {
    /// ID of the item or Send being edited, or `None` when creating a new one.
    pub(super) item_id: Option<String>,
    original: Draft,
    draft: Draft,
}

impl Editor {
    /// Computes the minimal list of [`Change`]s between the baseline and current draft.
    fn changes(&self) -> Vec<Change> {
        let (old, new) = (&self.original, &self.draft);
        let mut changes = Vec::new();
        if new.name != old.name {
            changes.push(Change::Name(new.name.clone()));
        }
        // Login-specific single-value fields.
        type Single = fn(Option<String>) -> Change;
        let singles: [(FieldRole, Single); 3] = [
            (FieldRole::Username, Change::Username),
            (FieldRole::Password, Change::Password),
            (FieldRole::Totp, Change::Totp),
        ];
        for (role, change) in singles {
            if new.value(role) != old.value(role) {
                changes.push(change(new.value(role)));
            }
        }
        // A passkey cannot be edited or added in the editor, only removed.
        if old.value(FieldRole::Passkey).is_some() && new.value(FieldRole::Passkey).is_none() {
            changes.push(Change::RemovePasskey);
        }
        if new.uris() != old.uris() {
            changes.push(Change::Uris(new.uris()));
        }
        // Card and identity properties (unused on other item types).
        for (role, property, _) in PROPERTIES {
            if new.value(role) != old.value(role) {
                changes.push(Change::Set(property, new.value(role)));
            }
        }
        // Skip invalid SSH keys here; `Draft::problem` prevents saving until fixed.
        if new.value(FieldRole::SshPrivateKey) != old.value(FieldRole::SshPrivateKey)
            && let Some(key) = new.ssh_key()
        {
            changes.push(Change::SshKey(key));
        }
        if new.custom_fields() != old.custom_fields() {
            changes.push(Change::Fields(new.custom_fields()));
        }
        if new.reprompt != old.reprompt {
            changes.push(Change::Reprompt(new.reprompt));
        }
        if new.value(FieldRole::Notes) != old.value(FieldRole::Notes) {
            changes.push(Change::Notes(new.value(FieldRole::Notes)));
        }
        if new.folder != old.folder {
            changes.push(Change::Folder(new.folder.clone()));
        }
        if new.favorite != old.favorite {
            changes.push(Change::Favorite(new.favorite));
        }
        changes
    }

    pub(super) fn is_changed(&self) -> bool {
        match (self.draft.send, &self.item_id) {
            // For a new Send, any modification counts as unsaved work.
            (Some(_), None) => self.draft != self.original,
            (Some(_), Some(_)) => !sends::changes(&self.original, &self.draft, 0).is_empty(),
            (None, _) => !self.changes().is_empty(),
        }
    }

    /// Returns a validation error message if the draft cannot be saved yet.
    fn problem(&self) -> Option<String> {
        match self.draft.send {
            Some(_) => sends::problem(&self.draft, self.item_id.is_none()),
            None => self.draft.problem(),
        }
    }

    pub(super) fn can_save(&self) -> bool {
        self.problem().is_none() && self.is_changed()
    }

    /// Converts the draft into a [`NewItem`] payload for creation.
    fn new_item(&self) -> NewItem {
        let draft = &self.draft;
        NewItem {
            notes: draft.value(FieldRole::Notes),
            folder: draft.folder.clone(),
            favorite: draft.favorite,
            reprompt: draft.reprompt,
            fields: draft.custom_fields(),
            username: draft.value(FieldRole::Username),
            password: draft.value(FieldRole::Password),
            totp: draft.value(FieldRole::Totp),
            uris: draft.uris(),
            properties: draft.properties(),
            ssh_key: draft.ssh_key(),
            ..NewItem::named(draft.kind, &draft.name)
        }
    }
}

impl App {
    /// Opens the editor to create a new item of `kind`.
    ///
    /// Pre-populates folder or favorite based on the current scope so the saved item appears in
    /// place. If the current scope cannot show the new item (such as Trash or another item type),
    /// the scope resets to [`Scope::All`]. SSH key items start with a freshly generated key pair
    /// that can be replaced with an existing key.
    pub fn new_item(&self, kind: ItemKind) {
        let scope = self.ui().scope.clone();
        let editor = self.core.check_writable().and_then(|()| {
            let ssh_key = match kind {
                ItemKind::SshKey => Some(generate_ssh_key()?),
                ItemKind::Other => {
                    return Err(Error::InvalidInput(
                        "cannot create an item of an unsupported type".into(),
                    ));
                }
                _ => None,
            };
            let mut draft = Draft::new(kind, self.core.peek_folders()?, ssh_key);
            match scope {
                Scope::Folder(name) if draft.folders.contains(&name) => draft.folder = Some(name),
                Scope::Favorites => draft.favorite = true,
                _ => {}
            }
            Ok(Editor {
                item_id: None,
                original: draft.clone(),
                draft,
            })
        });
        let _ = self.open_editor(editor);
    }

    /// Opens the editor to create a new Send of `kind` and switches the list scope to Sends.
    pub fn new_send(&self, kind: SendKind) {
        let editor = self.core.check_writable().and_then(|()| {
            let draft = sends::new_draft(kind)?;
            Ok(Editor {
                item_id: None,
                original: draft.clone(),
                draft,
            })
        });
        let _ = self.open_editor(editor);
    }

    /// Opens the editor on the currently selected item or Send.
    pub fn edit_selected(&self) {
        let (selected, scope) = {
            let ui = self.ui();
            (ui.selected.clone(), ui.scope.clone())
        };
        let editor = self.core.check_writable().and_then(|()| {
            let id = selected.ok_or_else(|| Error::InvalidInput("no item is selected".into()))?;
            if scope == Scope::Sends {
                let send = self.core.get_send(&id)?;
                let draft = sends::draft_of(&send);
                return Ok(Editor {
                    item_id: Some(send.id),
                    original: draft.clone(),
                    draft,
                });
            }
            let item = self.core.peek_item(&id)?;
            if item.trashed {
                return Err(Error::InvalidInput(
                    "trashed items must be restored before editing".into(),
                ));
            }
            // The editor displays all secrets, so require master password reprompt first.
            self.check_password_given(&item)?;
            let draft = Draft::of(&item, self.core.peek_folders()?);
            Ok(Editor {
                item_id: Some(id),
                original: draft.clone(),
                draft,
            })
        });
        let _ = self.open_editor(editor);
    }

    /// Installs `editor` if no editor is currently open. Returns whether the editor opened.
    fn open_editor(&self, editor: Result<Editor>) -> bool {
        self.core.note_use();
        let mut is_open = false;
        {
            let mut ui = self.ui();
            match editor {
                // Only one item can be edited at a time.
                Ok(_) if ui.editor.is_some() => {}
                Ok(editor) => {
                    is_open = true;
                    if editor.item_id.is_none() {
                        let is_send = editor.draft.send.is_some();
                        let stays = match &ui.scope {
                            Scope::All | Scope::Favorites | Scope::Folder(_) | Scope::NoFolder => {
                                !is_send
                            }
                            Scope::Kind(kind) => !is_send && *kind == editor.draft.kind,
                            Scope::Sends => is_send,
                            // New items are personal (not in Trash or organization collections).
                            Scope::Trash | Scope::Collection(_) => false,
                        };
                        if !stays {
                            ui.scope = if is_send { Scope::Sends } else { Scope::All };
                        }
                        ui.selected = None;
                    }
                    ui.editor = Some(editor);
                    ui.draft_revision += 1;
                    ui.problem = None;
                }
                Err(error) => ui.problem = Some(Problem::from(&error)),
            }
        }
        self.refresh();
        is_open
    }

    /// Opens the editor for a new login pre-filled with name, username, password, and URI (used
    /// when reviewing a browser-captured login via [`App::edit_typed`]). Nothing is saved until
    /// [`App::save`] is called, though the draft is immediately saveable.
    ///
    /// Returns `false` if another editor is already open.
    pub(super) fn open_new_login(
        &self,
        name: &str,
        username: Option<&str>,
        password: &str,
        address: &str,
    ) -> bool {
        let editor = self.core.check_writable().and_then(|()| {
            let original = Draft::new(ItemKind::Login, self.core.peek_folders()?, None);
            let mut draft = original.clone();
            draft.name = name.to_owned();
            let known = [
                (FieldRole::Username, username.unwrap_or_default()),
                (FieldRole::Password, password),
                (FieldRole::Uri, address),
            ];
            for (role, value) in known {
                if let Some(field) = draft.fields.iter_mut().find(|field| field.role == role) {
                    field.value = value.to_owned();
                }
            }
            // Keep the empty draft as `original` so the pre-filled values count as unsaved
            // changes and can be saved immediately.
            Ok(Editor {
                item_id: None,
                original,
                draft,
            })
        });
        self.open_editor(editor)
    }

    /// Returns a snapshot of the current [`Draft`] (including secrets), or `None` if no editor is
    /// open.
    pub fn draft(&self) -> Option<Draft> {
        self.ui().editor.as_ref().map(|editor| editor.draft.clone())
    }

    /// Sets the name of the item or Send being edited.
    pub fn set_draft_name(&self, name: &str) {
        self.edit_draft(|draft| {
            draft.name = name.to_owned();
            false
        });
    }

    /// Sets the value of a draft field by index in [`Draft::fields`].
    ///
    /// Choice fields only accept empty or a value from [`DraftField::choices`]; read-only derived
    /// fields ignore updates. Updating an SSH private key automatically recomputes its public key
    /// and fingerprint.
    pub fn set_draft_value(&self, field: usize, value: &str) {
        self.edit_draft(|draft| {
            let Some(field) = draft.fields.get_mut(field) else {
                return false;
            };
            let is_a_choice = field.choices.is_empty()
                || value.is_empty()
                || field.choices.iter().any(|choice| choice == value);
            if field.fixed || !is_a_choice {
                return false;
            }
            field.value = value.to_owned();
            field.role == FieldRole::SshPrivateKey && draft.follow_private_key()
        });
    }

    /// Sets the URI match rule for a [`FieldRole::Uri`] field in the draft.
    pub fn set_draft_matching(&self, field: usize, matching: UriMatch) {
        self.edit_draft(|draft| {
            if let Some(field) = draft.fields.get_mut(field)
                && field.role == FieldRole::Uri
            {
                field.matching = matching;
            }
            false
        });
    }

    /// Generates a new SSH key pair and writes it into the SSH key draft.
    pub fn generate_draft_ssh_key(&self) {
        match generate_ssh_key() {
            Ok(key) => self.edit_draft(|draft| {
                let is_ssh_key = draft.kind == ItemKind::SshKey;
                if is_ssh_key {
                    draft.set_ssh_key(key);
                }
                is_ssh_key
            }),
            Err(error) => self.fail(&error),
        }
    }

    /// Sets the name of a custom field in the draft.
    pub fn set_draft_label(&self, field: usize, label: &str) {
        self.edit_draft(|draft| {
            if let Some(field) = draft.fields.get_mut(field)
                && is_custom(field.role)
            {
                field.label = label.to_owned();
            }
            false
        });
    }

    /// Sets whether a custom text field or Send text field in the draft is concealed.
    pub fn set_draft_concealed(&self, field: usize, concealed: bool) {
        self.edit_draft(|draft| match draft.fields.get_mut(field) {
            Some(field) if field.role == FieldRole::Custom && field.concealed != concealed => {
                field.concealed = concealed;
                true
            }
            // For Send text, concealment controls visibility to recipients, not the editor input.
            Some(field) if field.role == FieldRole::SendText => {
                field.concealed = concealed;
                false
            }
            _ => false,
        });
    }

    /// Appends an empty field of `role` to the draft if [`Draft::can_add`] allows it.
    pub fn add_draft_field(&self, role: FieldRole) {
        self.edit_draft(|draft| draft.add(role));
    }

    /// Removes the field at index `field` from the draft if [`Draft::can_remove`] allows it.
    pub fn remove_draft_field(&self, field: usize) {
        self.edit_draft(|draft| {
            let can_remove = draft.can_remove(field);
            if can_remove {
                draft.fields.remove(field);
            }
            can_remove
        });
    }

    /// Assigns the draft to a folder from [`Draft::folders`], or clears its folder when `None`.
    pub fn set_draft_folder(&self, folder: Option<&str>) {
        self.edit_draft(|draft| {
            match folder {
                None => draft.folder = None,
                Some(name) if draft.folders.iter().any(|folder| folder == name) => {
                    draft.folder = Some(name.to_owned());
                }
                Some(_) => {}
            }
            false
        });
    }

    /// Sets whether the draft item requires master password reprompt.
    pub fn set_draft_reprompt(&self, reprompt: bool) {
        self.edit_draft(|draft| {
            if draft.send.is_none() {
                draft.reprompt = reprompt;
            }
            false
        });
    }

    /// Sets whether the draft item is marked as a favorite.
    pub fn set_draft_favorite(&self, favorite: bool) {
        self.edit_draft(|draft| {
            draft.favorite = favorite;
            false
        });
    }

    /// Replaces the login draft's password with a newly generated password.
    pub fn generate_draft_password(&self) {
        match generate_password(&self.core.settings().generator) {
            Ok(password) => self.edit_draft(|draft| {
                let field = draft
                    .fields
                    .iter_mut()
                    .find(|field| field.role == FieldRole::Password);
                match field {
                    Some(field) => {
                        field.value = password;
                        true
                    }
                    None => false,
                }
            }),
            Err(error) => self.fail(&error),
        }
    }

    /// Reads an authenticator key from a QR code on the screen into the login draft, for the
    /// field whose [`DraftField::scans`] is true.
    ///
    /// A website that sets up two-step login shows the key as a QR code. The shell lets the
    /// user select the area of the screen that shows it and captures that area as `picture`,
    /// and the core finds the code and decides what it holds: the key is the code's whole
    /// `otpauth://` URI, and an area with no such code, or with several that differ, has none.
    /// `None` stands for an area that was selected but could not be captured, and is answered
    /// as one that shows no code.
    ///
    /// The outcome arrives as a change to the view: the key with a new
    /// [`View::draft_revision`], or the reason there is none as [`View::problem`], which leaves
    /// the draft as it was. Ignored if no draft with such a field is open.
    pub fn scan_draft_totp(self: &Arc<Self>, picture: Option<Picture>) {
        self.core.note_use();
        let began = {
            let mut ui = self.ui();
            let scans = ui
                .editor
                .as_ref()
                .is_some_and(|editor| editor.draft.fields.iter().any(DraftField::scans));
            if !scans || ui.activity == Activity::Saving {
                return;
            }
            // What an earlier scan found wrong no longer stands; a scan that fails the same
            // way says so anew.
            ui.problem = None;
            ui.draft_revision
        };
        self.refresh_editor();
        let reading = self
            .runtime
            .spawn_blocking(move || totp::scan(picture.as_ref()));
        let app = self.clone();
        self.runtime.spawn(async move {
            // A code is whatever some page chose to show. If reading one goes wrong in a way
            // nobody foresaw, that is a code that could not be read and nothing worse.
            let scanned = reading.await.unwrap_or_else(|_| {
                Err(Error::InvalidInput(
                    "the QR code in the selected area could not be read".into(),
                ))
            });
            app.take_scanned(began, scanned);
        });
    }

    /// Puts the outcome of a scan into the draft it was for, which is the one that was at
    /// revision `began`. If that draft has been closed, replaced, or rebuilt since, or is being
    /// saved, the outcome is dropped: a key must never land in another item.
    fn take_scanned(&self, began: u64, scanned: Result<String>) {
        {
            let mut ui = self.ui();
            let ui = &mut *ui;
            if ui.draft_revision != began || ui.activity == Activity::Saving {
                return;
            }
            let field = ui
                .editor
                .as_mut()
                .and_then(|editor| editor.draft.fields.iter_mut().find(|field| field.scans()));
            let Some(field) = field else {
                return;
            };
            match scanned {
                Ok(key) => {
                    field.value = key;
                    ui.draft_revision += 1;
                    ui.problem = None;
                }
                Err(error) => ui.problem = Some(Problem::from(&error)),
            }
        }
        self.refresh_editor();
    }

    /// Applies `change` to the active draft. If `change` returns `true`, increments
    /// `draft_revision` so the shell reloads the draft.
    fn edit_draft(&self, change: impl FnOnce(&mut Draft) -> bool) {
        self.core.note_use();
        {
            let mut ui = self.ui();
            // Ignore edits while a save is already in flight.
            if ui.activity == Activity::Saving {
                return;
            }
            let Some(editor) = ui.editor.as_mut() else {
                return;
            };
            if change(&mut editor.draft) {
                ui.draft_revision += 1;
            }
        }
        self.refresh_editor();
    }

    /// Saves the active draft to the server. On success, closes the editor and selects the saved
    /// item or Send; on failure, keeps the editor open and sets [`View::problem`](super::View::problem).
    pub fn save(self: &Arc<Self>) {
        let Some(editor) = self.ui().editor.clone() else {
            return self.fail(&Error::InvalidInput(
                "no item is currently being edited".into(),
            ));
        };
        if let Some(problem) = editor.problem() {
            return self.fail(&Error::InvalidInput(problem));
        }
        self.run(Activity::Saving, move |app: Arc<App>| async move {
            let saved = if editor.draft.send.is_some() {
                let now = unix_now();
                match &editor.item_id {
                    Some(id) => {
                        let changes = sends::changes(&editor.original, &editor.draft, now);
                        app.core.edit_send(id, changes).await?.id
                    }
                    None => {
                        let new = sends::new_send(&editor.draft, now)?;
                        app.core.create_send(new).await?.id
                    }
                }
            } else {
                match &editor.item_id {
                    Some(id) => app.core.edit(&by_id(id, false), editor.changes()).await?.id,
                    None => app.core.create_item(editor.new_item()).await?.id,
                }
            };
            let mut ui = app.ui();
            ui.editor = None;
            ui.selected = Some(saved);
            Ok(())
        });
    }

    /// Closes the editor. If there are unsaved changes, sets [`View::confirm`](super::View::confirm)
    /// to ask before discarding them.
    pub fn cancel_edit(&self) {
        let would_lose = {
            let ui = self.ui();
            if ui.activity == Activity::Saving {
                return;
            }
            ui.editor.as_ref().is_some_and(Editor::is_changed)
        };
        if would_lose {
            self.ask_to(super::Confirming::DiscardEdits);
        } else {
            self.close_editor();
        }
    }

    /// Closes the editor immediately and discards the draft.
    pub(super) fn close_editor(&self) {
        {
            let mut ui = self.ui();
            if ui.activity == Activity::Saving {
                return;
            }
            ui.editor = None;
            ui.problem = None;
        }
        self.refresh();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{
        View,
        detail::detail_of,
        draft::TITLES,
        linked_role,
        tests::{login_item, rows},
    };
    use crate::model::{FieldKind, FieldView, Item};
    use crate::write::{Property, SshKeyInput, UriInput};

    use crate::qr::tests::{BLACK, Canvas, WHITE};
    use crate::testing::{CLASSIC, account_on_disk, items_on_disk};
    use crate::{Core, Paths};
    use tokio::runtime::Handle;

    const KEY: &str = "otpauth://totp/Example:octocat?secret=JBSWY3DPEHPK3PXP&issuer=Example";

    /// Makes an app with an unlocked vault that holds one login, which has an authenticator
    /// key. Returns the directory that keeps its files, the app, and the login's ID.
    async fn app_with_a_login() -> (tempfile::TempDir, Arc<App>, String) {
        let directory = tempfile::tempdir().unwrap();
        let paths = Paths::in_dir(directory.path());
        let password = account_on_disk(CLASSIC, &paths);
        let mut login = NewItem::named(ItemKind::Login, "Example");
        login.totp = Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into());
        let ids = items_on_disk(CLASSIC, &paths, &[login]);
        let core = Arc::new(Core::open(paths).unwrap());
        core.unlock(&password).await.unwrap();
        let app = App::new(core, Handle::current(), || {});
        (directory, app, ids.into_iter().next().unwrap())
    }

    /// An area of the screen that shows a QR code saying `text`, as a shell would capture it.
    fn area_showing(text: &str) -> Option<Picture> {
        let mut screen = Canvas::new(640, 480, WHITE).with_writing();
        screen.draw(text, 200, 40, 4, BLACK, WHITE);
        Some(screen.picture())
    }

    /// Waits until the view is as `is_so` says, which is how a scan answers.
    async fn until(app: &App, what: &str, is_so: impl Fn(&View) -> bool) {
        for _ in 0..2_000 {
            if is_so(&app.view()) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
        panic!("the view never showed {what}");
    }

    /// The authenticator key in the draft being edited.
    fn key_of(app: &App) -> String {
        let draft = app.draft().expect("an editor should be open");
        let key = draft.fields.iter().find(|field| field.scans());
        key.expect("the draft should have a key").value.clone()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_key_scanned_from_the_screen_goes_into_the_login_being_edited() {
        let (_directory, app, login) = app_with_a_login().await;

        // A new login gets the key, and can be saved once it has a name.
        app.new_item(ItemKind::Login);
        let opened = app.view().draft_revision;
        assert_eq!(key_of(&app), "");
        app.scan_draft_totp(area_showing(KEY));
        until(&app, "the scanned key", |view| view.draft_revision > opened).await;
        assert_eq!(key_of(&app), KEY);
        let view = app.view();
        assert_eq!(view.problem, None);
        assert!(view.draft_changed && !view.draft_can_save);
        app.set_draft_name("Example");
        assert!(app.view().draft_can_save);
        app.close_editor();

        // A login that has a key gets the scanned one in its place, and nothing else changes.
        app.select(Some(&login));
        app.edit_selected();
        let opened = app.view().draft_revision;
        assert_eq!(key_of(&app), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert!(!app.view().draft_changed);
        app.scan_draft_totp(area_showing(KEY));
        until(&app, "the scanned key", |view| view.draft_revision > opened).await;
        assert_eq!(key_of(&app), KEY);
        let editor = app.ui().editor.clone().unwrap();
        assert_eq!(kinds(&editor.changes()), ["totp"]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_scan_that_finds_no_key_says_why_and_leaves_the_draft_alone() {
        let (_directory, app, login) = app_with_a_login().await;
        app.select(Some(&login));
        app.edit_selected();
        let opened = app.view().draft_revision;

        // Nothing to read in the area.
        let blank = Canvas::new(320, 240, WHITE).picture();
        app.scan_draft_totp(Some(blank));
        until(&app, "that there is no code", |view| view.problem.is_some()).await;
        let problem = app.view().problem.clone().unwrap();
        assert_eq!(problem.code, crate::ErrorCode::InvalidInput);
        assert!(problem.message.contains("no QR code was found"));
        assert!(problem.detail().is_some(), "the shell should show why");

        // A code that is not a key, and then no picture at all, as when a shell could not
        // capture the area.
        app.scan_draft_totp(area_showing("https://example.com"));
        until(&app, "that the code holds no key", |view| {
            let said = view
                .problem
                .as_ref()
                .map(|problem| problem.message.as_str());
            said.is_some_and(|said| said.contains("holds an authenticator key"))
        })
        .await;
        app.scan_draft_totp(None);
        until(&app, "that there is no code", |view| {
            let said = view
                .problem
                .as_ref()
                .map(|problem| problem.message.as_str());
            said.is_some_and(|said| said.contains("no QR code was found"))
        })
        .await;
        assert_eq!(key_of(&app), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        let view = app.view();
        assert_eq!(view.draft_revision, opened);
        assert!(!view.draft_changed);

        // A scan that then finds the key takes the complaint away.
        app.scan_draft_totp(area_showing(KEY));
        until(&app, "the scanned key", |view| view.draft_revision > opened).await;
        assert_eq!(app.view().problem, None);
        assert_eq!(key_of(&app), KEY);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_scan_is_only_for_a_draft_that_has_an_authenticator_key() {
        let (_directory, app, _) = app_with_a_login().await;
        let settled = || async {
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
            app.view()
        };

        // Nothing is being edited: a shell that scans anyway is ignored.
        let before = app.view();
        app.scan_draft_totp(area_showing(KEY));
        app.scan_draft_totp(None);
        assert_eq!(settled().await, before);

        // A card has no authenticator key to scan into.
        app.new_item(ItemKind::Card);
        let before = app.view();
        app.scan_draft_totp(area_showing(KEY));
        app.scan_draft_totp(None);
        assert_eq!(settled().await, before);
        let draft = app.draft().unwrap();
        assert!(draft.fields.iter().all(|field| field.value != KEY));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_scan_that_ends_after_its_draft_is_gone_is_dropped() {
        let (_directory, app, _) = app_with_a_login().await;
        app.new_item(ItemKind::Login);
        let first = app.view().draft_revision;

        // The editor is closed and another opened before the scan for the first one ends:
        // the key is not for this draft, and neither is a complaint.
        app.close_editor();
        app.new_item(ItemKind::Login);
        let second = app.view().draft_revision;
        app.take_scanned(first, Ok(KEY.to_owned()));
        app.take_scanned(first, Err(Error::InvalidInput("too late".into())));
        assert_eq!(key_of(&app), "");
        let view = app.view();
        assert_eq!((view.draft_revision, &view.problem), (second, &None));

        // Nor is one whose draft was rebuilt meanwhile, or was closed and nothing opened.
        app.add_draft_field(FieldRole::Uri);
        app.take_scanned(second, Ok(KEY.to_owned()));
        assert_eq!(key_of(&app), "");
        let rebuilt = app.view().draft_revision;
        app.close_editor();
        app.take_scanned(rebuilt, Ok(KEY.to_owned()));
        assert_eq!(app.view().editing, None);

        // Typing in the draft does not make a scan late.
        app.new_item(ItemKind::Login);
        let third = app.view().draft_revision;
        app.set_draft_name("Example");
        app.take_scanned(third, Ok(KEY.to_owned()));
        assert_eq!(key_of(&app), KEY);
    }

    fn editor_on(item: &Item) -> Editor {
        let draft = Draft::of(item, vec!["Personal".into(), "Work".into()]);
        Editor {
            item_id: Some(item.id.clone()),
            original: draft.clone(),
            draft,
        }
    }

    /// Returns a mutable reference to the first field in `draft` matching `role`.
    fn field(draft: &mut Draft, role: FieldRole) -> &mut DraftField {
        draft
            .fields
            .iter_mut()
            .find(|field| field.role == role)
            .expect("draft should contain field")
    }

    /// Maps changes to variant labels without printing potentially secret payloads.
    fn kinds(changes: &[Change]) -> Vec<&'static str> {
        changes
            .iter()
            .map(|change| match change {
                Change::Name(_) => "name",
                Change::Username(_) => "username",
                Change::Password(_) => "password",
                Change::Totp(_) => "totp",
                Change::Notes(_) => "notes",
                Change::AddUri(_) => "add uri",
                Change::RemoveUri(_) => "remove uri",
                Change::Folder(_) => "folder",
                Change::Favorite(_) => "favorite",
                Change::SetField(_) => "set field",
                Change::RemoveField(_) => "remove field",
                Change::Uris(_) => "uris",
                Change::Fields(_) => "fields",
                Change::Set(..) => "set",
                Change::SshKey(_) => "ssh key",
                Change::Reprompt(_) => "reprompt",
                Change::RemovePasskey => "remove passkey",
            })
            .collect()
    }

    #[test]
    fn a_custom_field_can_be_text_a_checkbox_or_a_stand_in_for_one_of_the_items_own() {
        let mut item = login_item();
        item.fields.push(FieldView {
            name: "Remember".into(),
            value: Some("true".into()),
            kind: FieldKind::Boolean,
            linked_id: None,
        });
        item.fields.push(FieldView {
            name: "Same as".into(),
            value: None,
            kind: FieldKind::Linked,
            linked_id: Some(101),
        });
        // In the detail view, linked fields expose the referenced field's protocol ID.
        let detail = detail_of(&item, true, false, false);
        let shown: Vec<(FieldRole, &str, Option<&str>)> = detail
            .fields
            .iter()
            .filter(|field| is_custom(field.role))
            .map(|field| (field.role, field.label.as_str(), field.value.as_deref()))
            .collect();
        assert_eq!(
            shown,
            [
                (FieldRole::Custom, "Plan", Some("free")),
                (FieldRole::Custom, "PIN", None),
                (FieldRole::CustomBoolean, "Remember", Some("true")),
                (FieldRole::CustomLinked, "Same as", Some("101")),
            ]
        );
        assert_eq!(linked_role(101), Some(FieldRole::Password));
        assert_eq!(linked_role(300), Some(FieldRole::CardholderName));
        assert_eq!(linked_role(999), None);

        let mut editor = editor_on(&item);
        assert!(
            editor.changes().is_empty(),
            "opening the editor should not produce changes"
        );
        let checkbox = editor.draft.fields.len() - 3;
        let link = checkbox + 1;
        assert_eq!(editor.draft.fields[checkbox].role, FieldRole::CustomBoolean);
        assert_eq!(editor.draft.fields[checkbox].choices, ["false", "true"]);
        assert_eq!(editor.draft.fields[link].role, FieldRole::CustomLinked);
        // Login items can link to username (100) or password (101).
        assert_eq!(editor.draft.fields[link].choices, ["100", "101"]);
        assert!(editor.draft.can_remove(checkbox) && editor.draft.can_remove(link));
        assert!(editor.draft.can_add(FieldRole::CustomLinked));

        editor.draft.fields[checkbox].value = "false".into();
        editor.draft.fields[link].value = "100".into();
        let changes = editor.changes();
        let [Change::Fields(fields)] = changes.as_slice() else {
            panic!("expected a single Change::Fields");
        };
        // All custom fields are included so none are dropped.
        let named: Vec<(&str, Option<FieldKind>, &str, Option<u32>)> = fields
            .iter()
            .map(|field| {
                (
                    field.name.as_str(),
                    field.kind,
                    field.value.as_str(),
                    field.linked_id,
                )
            })
            .collect();
        assert_eq!(
            named,
            [
                ("Plan", None, "free", None),
                ("PIN", None, "1234", None),
                ("Remember", Some(FieldKind::Boolean), "false", None),
                ("Same as", Some(FieldKind::Linked), "", Some(100)),
            ]
        );

        // New boolean fields default to false; new linked fields require selecting a target
        // field before saving.
        assert!(editor.draft.add(FieldRole::CustomBoolean));
        assert!(editor.draft.add(FieldRole::CustomLinked));
        let added = editor.draft.fields.len() - 3;
        assert_eq!(editor.draft.fields[added].value, "false");
        assert_eq!(editor.draft.fields[added + 1].value, "");
        // Unnamed boolean/linked rows are ignored until given a label.
        assert_eq!(editor.draft.custom_fields().len(), 4);
        editor.draft.fields[added].label = "Agreed".into();
        editor.draft.fields[added + 1].label = "User".into();
        assert!(
            editor
                .draft
                .problem()
                .unwrap()
                .contains("select a target field")
        );
        editor.draft.fields[added + 1].value = "100".into();
        assert_eq!(editor.draft.problem(), None);
        assert_eq!(editor.draft.custom_fields().len(), 6);

        // Reprompt flag changes are tracked like any other property.
        let mut editor = editor_on(&login_item());
        assert!(!editor.draft.reprompt);
        editor.draft.reprompt = true;
        assert_eq!(kinds(&editor.changes()), ["reprompt"]);
        assert!(editor.new_item().reprompt);
    }

    #[test]
    fn what_is_saved_is_what_was_changed_and_nothing_else() {
        let item = login_item();
        let mut editor = editor_on(&item);
        assert!(editor.changes().is_empty());
        assert!(!editor.is_changed());
        assert!(!editor.can_save(), "unchanged draft cannot be saved");

        // Adding blank rows does not count as a change.
        editor.draft.add(FieldRole::Uri);
        editor.draft.add(FieldRole::Custom);
        assert!(editor.changes().is_empty());

        // Single field edit produces a single change; reverting it clears dirty state.
        field(&mut editor.draft, FieldRole::Password).value = "correct horse".into();
        assert_eq!(kinds(&editor.changes()), ["password"]);
        assert!(editor.can_save());
        field(&mut editor.draft, FieldRole::Password).value = "hunter2".into();
        assert!(!editor.is_changed());

        // Modify every login property at once.
        let draft = &mut editor.draft;
        draft.name = "GitHub (work)".into();
        field(draft, FieldRole::Username).value.clear();
        field(draft, FieldRole::Password).value = "correct horse".into();
        field(draft, FieldRole::Totp).value.clear();
        field(draft, FieldRole::Uri).value = "  https://github.com/login ".into();
        field(draft, FieldRole::Custom).value = "pro".into();
        field(draft, FieldRole::Notes).value = "another note".into();
        draft.folder = None;
        draft.favorite = false;
        let changes = editor.changes();
        assert_eq!(
            kinds(&changes),
            [
                "name", "username", "password", "totp", "uris", "fields", "notes", "folder",
                "favorite"
            ]
        );
        for change in &changes {
            match change {
                Change::Name(name) => assert_eq!(name, "GitHub (work)"),
                // Empty string maps to None (cleared).
                Change::Username(username) => assert_eq!(*username, None),
                Change::Password(password) => {
                    assert_eq!(password.as_deref(), Some("correct horse"))
                }
                Change::Totp(totp) => assert_eq!(*totp, None),
                // Trimmed URIs in order, omitting blank rows and preserving match rules.
                Change::Uris(uris) => {
                    assert_eq!(
                        uris,
                        &[
                            UriInput::from("https://github.com/login"),
                            UriInput {
                                uri: "https://gist.github.com".into(),
                                matching: UriMatch::Host,
                            },
                        ]
                    );
                }
                // Custom fields in order with concealment preserved.
                Change::Fields(fields) => {
                    let fields: Vec<(&str, &str, Option<bool>)> = fields
                        .iter()
                        .map(|field| (field.name.as_str(), field.value.as_str(), field.hidden))
                        .collect();
                    assert_eq!(
                        fields,
                        [("Plan", "pro", Some(false)), ("PIN", "1234", Some(true))]
                    );
                }
                Change::Notes(notes) => assert_eq!(notes.as_deref(), Some("another note")),
                Change::Folder(folder) => assert_eq!(*folder, None),
                Change::Favorite(favorite) => assert!(!favorite),
                _ => unreachable!(),
            }
        }

        // Duplicate URIs are deduplicated; removing a URI produces a change.
        let mut editor = editor_on(&item);
        editor.draft.add(FieldRole::Uri);
        editor.draft.fields[5].value = "https://github.com".into();
        assert!(editor.changes().is_empty());
        editor.draft.fields.remove(4);
        let changes = editor.changes();
        let [Change::Uris(uris)] = changes.as_slice() else {
            panic!("expected a single Change::Uris");
        };
        assert_eq!(uris, &[UriInput::from("https://github.com")]);

        // Custom fields can be renamed, concealed, and removed.
        let mut editor = editor_on(&item);
        editor.draft.fields[5].label = "Tier".into();
        editor.draft.fields[5].concealed = true;
        editor.draft.fields.remove(6);
        let changes = editor.changes();
        let [Change::Fields(fields)] = changes.as_slice() else {
            panic!("expected a single Change::Fields");
        };
        assert_eq!(fields.len(), 1);
        assert_eq!(
            (fields[0].name.as_str(), fields[0].hidden),
            ("Tier", Some(true))
        );

        // Non-login items never emit login-specific changes.
        let mut note = login_item();
        note.kind = ItemKind::SecureNote;
        note.login = None;
        let mut editor = editor_on(&note);
        field(&mut editor.draft, FieldRole::Notes).value.clear();
        assert_eq!(kinds(&editor.changes()), ["notes"]);
    }

    #[test]
    fn a_draft_that_is_missing_something_cannot_be_saved() {
        let mut editor = editor_on(&login_item());
        editor.draft.name = "   ".into();
        assert!(editor.is_changed());
        assert_eq!(
            editor.draft.problem().as_deref(),
            Some("item name is required")
        );
        assert!(!editor.can_save());
        editor.draft.name = "GitHub".into();

        // A custom field with a value requires a name (blank rows are ignored).
        editor.draft.add(FieldRole::Custom);
        let added = editor.draft.fields.len() - 2;
        editor.draft.fields[added].value = "a value".into();
        assert_eq!(
            editor.draft.problem().as_deref(),
            Some("custom field name is required")
        );
        assert!(!editor.can_save());
        editor.draft.fields[added].label = "A name".into();
        assert_eq!(editor.draft.problem(), None);
        assert!(editor.can_save());
    }

    #[test]
    fn a_new_login_is_made_of_what_was_filled_in() {
        let draft = Draft::new(ItemKind::Login, vec!["Work".into()], None);
        let mut editor = Editor {
            item_id: None,
            original: draft.clone(),
            draft,
        };
        assert!(!editor.is_changed());
        assert!(!editor.can_save(), "a new login requires at least a name");

        editor.draft.name = "Example".into();
        assert!(editor.can_save());
        let new = editor.new_item();
        assert_eq!(new.name, "Example");
        assert!(new.username.is_none() && new.password.is_none() && new.totp.is_none());
        assert!(new.uris.is_empty() && new.fields.is_empty() && new.notes.is_none());
        assert!(new.folder.is_none() && !new.favorite);

        let draft = &mut editor.draft;
        field(draft, FieldRole::Username).value = "someone".into();
        field(draft, FieldRole::Password).value = "correct horse".into();
        field(draft, FieldRole::Uri).value = "https://example.com".into();
        draft.add(FieldRole::Uri);
        draft.add(FieldRole::Custom);
        let added = draft.fields.len() - 2;
        draft.fields[added].label = "PIN".into();
        draft.fields[added].value = "1234".into();
        draft.fields[added].concealed = true;
        field(draft, FieldRole::Notes).value = "a note".into();
        draft.folder = Some("Work".into());
        draft.favorite = true;
        let new = editor.new_item();
        assert_eq!(new.username.as_deref(), Some("someone"));
        assert_eq!(new.password.as_deref(), Some("correct horse"));
        assert_eq!(new.kind, ItemKind::Login);
        assert_eq!(new.uris, [UriInput::from("https://example.com")]);
        assert!(new.properties.is_empty() && new.ssh_key.is_none());
        assert_eq!(new.fields.len(), 1);
        assert_eq!(new.fields[0].name, "PIN");
        assert_eq!(new.fields[0].hidden, Some(true));
        assert_eq!(new.notes.as_deref(), Some("a note"));
        assert_eq!(new.folder.as_deref(), Some("Work"));
        assert!(new.favorite);
    }

    /// Creates an editor for a blank new item of `kind`.
    fn editor_on_new(kind: ItemKind, ssh_key: Option<SshKeyInput>) -> Editor {
        let draft = Draft::new(kind, vec!["Work".into()], ssh_key);
        Editor {
            item_id: None,
            original: draft.clone(),
            draft,
        }
    }

    #[test]
    fn a_card_and_an_identity_are_edited_field_by_field() {
        let mut editor = editor_on_new(ItemKind::Card, None);
        let roles: Vec<FieldRole> = editor.draft.fields.iter().map(|field| field.role).collect();
        assert_eq!(
            roles,
            [
                FieldRole::CardholderName,
                FieldRole::CardBrand,
                FieldRole::CardNumber,
                FieldRole::CardExpiryMonth,
                FieldRole::CardExpiryYear,
                FieldRole::CardSecurityCode,
                FieldRole::Notes,
            ]
        );
        // Card number and security code are concealed in the editor, matching the detail view.
        let concealed: Vec<bool> = editor
            .draft
            .fields
            .iter()
            .map(|field| field.concealed)
            .collect();
        assert_eq!(concealed, [false, false, true, false, false, true, false]);
        // Brand and expiration month are choice fields.
        assert_eq!(
            field(&mut editor.draft, FieldRole::CardBrand).choices.len(),
            10
        );
        assert_eq!(
            field(&mut editor.draft, FieldRole::CardExpiryMonth).choices,
            [
                "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12"
            ]
        );
        assert!(
            field(&mut editor.draft, FieldRole::CardNumber)
                .choices
                .is_empty()
        );
        assert!(!editor.draft.can_add(FieldRole::Uri) && editor.draft.can_add(FieldRole::Custom));

        editor.draft.name = "Visa".into();
        field(&mut editor.draft, FieldRole::CardNumber).value = "4111111111111111".into();
        field(&mut editor.draft, FieldRole::CardBrand).value = "Visa".into();
        field(&mut editor.draft, FieldRole::CardExpiryMonth).value = "7".into();
        let new = editor.new_item();
        assert_eq!(new.kind, ItemKind::Card);
        assert_eq!(
            new.properties,
            [
                (Property::CardBrand, "Visa".to_owned()),
                (Property::CardNumber, "4111111111111111".to_owned()),
                (Property::CardExpiryMonth, "7".to_owned()),
            ]
        );
        assert!(new.username.is_none() && new.uris.is_empty() && new.ssh_key.is_none());

        // Existing card: edits emit property-level changes, and non-standard values remain in
        // `choices`.
        let mut item = login_item();
        item.kind = ItemKind::Card;
        item.login = None;
        item.card = Some(crate::model::CardView {
            cardholder_name: Some("A. Holder".into()),
            brand: Some("Some Bank".into()),
            number: Some("4111111111111111".into()),
            exp_month: Some("07".into()),
            exp_year: Some("2030".into()),
            code: Some("123".into()),
        });
        let mut editor = editor_on(&item);
        assert!(editor.changes().is_empty());
        let brand = field(&mut editor.draft, FieldRole::CardBrand);
        assert_eq!(brand.choices.last().map(String::as_str), Some("Some Bank"));
        assert_eq!(brand.choices.len(), 11);
        assert_eq!(
            field(&mut editor.draft, FieldRole::CardExpiryMonth)
                .choices
                .last()
                .map(String::as_str),
            Some("07")
        );
        field(&mut editor.draft, FieldRole::CardExpiryYear).value = "2031".into();
        field(&mut editor.draft, FieldRole::CardSecurityCode)
            .value
            .clear();
        let changes = editor.changes();
        assert_eq!(kinds(&changes), ["set", "set"]);
        assert!(matches!(
            &changes[0],
            Change::Set(Property::CardExpiryYear, Some(year)) if year == "2031"
        ));
        assert!(matches!(
            &changes[1],
            Change::Set(Property::CardSecurityCode, None)
        ));
        // Detail view uses the same field order as the editor.
        let shown: Vec<FieldRole> = detail_of(&item, true, false, false)
            .fields
            .iter()
            .map(|f| f.role)
            .collect();
        assert_eq!(&shown[..6], &roles[..6]);

        // Identity: 18 identity fields plus notes, 3 concealed ID numbers, and title choices.
        let mut editor = editor_on_new(ItemKind::Identity, None);
        assert_eq!(editor.draft.fields.len(), 19);
        assert_eq!(
            editor
                .draft
                .fields
                .iter()
                .filter(|field| field.concealed)
                .count(),
            3
        );
        assert_eq!(
            field(&mut editor.draft, FieldRole::IdentityTitle).choices,
            TITLES
        );
        editor.draft.name = "Me".into();
        field(&mut editor.draft, FieldRole::IdentityFirstName).value = "Ada".into();
        field(&mut editor.draft, FieldRole::IdentityCountry).value = "GB".into();
        assert_eq!(
            editor.new_item().properties,
            [
                (Property::IdentityFirstName, "Ada".to_owned()),
                (Property::IdentityCountry, "GB".to_owned()),
            ]
        );

        // Secure notes have only the Notes field.
        let editor = editor_on_new(ItemKind::SecureNote, None);
        assert_eq!(rows(&editor.draft), [(FieldRole::Notes, "", "", false)]);
    }

    /// A login like [`login_item`] that holds a passkey for GitHub.
    fn login_with_a_passkey() -> Item {
        let mut item = login_item();
        item.login.as_mut().unwrap().passkeys = vec![crate::PasskeyView {
            credential_id: "EBESExQVFhcYGRobHB0eHw".into(),
            rp_id: "github.com".into(),
            rp_name: Some("GitHub".into()),
            user_handle: Some("b2N0b2NhdA".into()),
            user_name: Some("octocat".into()),
            user_display_name: None,
            discoverable: true,
            counter: 0,
            created: Some(1_772_600_767),
        }];
        item
    }

    #[test]
    fn a_logins_passkey_is_shown_in_the_editor_and_can_only_be_removed() {
        let item = login_with_a_passkey();
        let mut editor = editor_on(&item);
        let index = editor
            .draft
            .fields
            .iter()
            .position(|field| field.role == FieldRole::Passkey)
            .expect("the passkey is one of the login's fields");
        // It comes after the authenticator key and names the website it signs in to.
        assert_eq!(editor.draft.fields[index - 1].role, FieldRole::Totp);
        let shown = &editor.draft.fields[index];
        assert_eq!(shown.value, "github.com");
        assert!(shown.fixed && !shown.concealed);
        assert_eq!(shown.control(), crate::app::Control::Shown);
        assert!(editor.draft.can_remove(index));
        assert!(!editor.draft.can_add(FieldRole::Passkey));
        assert!(!editor.is_changed());

        // Removing it is the one change, and the rest of the login is left alone.
        editor.draft.fields.remove(index);
        assert_eq!(kinds(&editor.changes()), ["remove passkey"]);
        assert!(editor.can_save());

        // A login without one has no such field, and nothing is removed from it.
        let mut editor = editor_on(&login_item());
        assert!(
            editor
                .draft
                .fields
                .iter()
                .all(|field| field.role != FieldRole::Passkey)
        );
        field(&mut editor.draft, FieldRole::Username).value = "someone else".into();
        assert_eq!(kinds(&editor.changes()), ["username"]);
        // Nor does a new login: a passkey is made by a website, not typed in.
        let editor = editor_on_new(ItemKind::Login, None);
        assert!(
            editor
                .draft
                .fields
                .iter()
                .all(|field| field.role != FieldRole::Passkey)
        );
    }

    #[test]
    fn the_key_of_an_ssh_key_item_is_made_or_pasted_and_the_rest_follows() {
        let made = generate_ssh_key().unwrap();
        let mut editor = editor_on_new(ItemKind::SshKey, Some(made.clone()));
        let roles: Vec<(FieldRole, bool, bool)> = editor
            .draft
            .fields
            .iter()
            .map(|field| (field.role, field.concealed, field.fixed))
            .collect();
        assert_eq!(
            roles,
            [
                (FieldRole::SshPrivateKey, true, false),
                (FieldRole::SshPublicKey, false, true),
                (FieldRole::SshFingerprint, false, true),
                (FieldRole::Notes, false, false),
            ]
        );
        // The pre-generated key is the baseline; a name is still required before saving.
        assert!(!editor.is_changed() && !editor.can_save());
        editor.draft.name = "Server".into();
        assert!(editor.can_save());
        let new = editor.new_item();
        let key = new.ssh_key.expect("initial key should be present");
        assert_eq!(key.public_key, made.public_key);
        assert_eq!(key.fingerprint, made.fingerprint);
        assert_eq!(key.private_key, made.private_key);

        // Pasting another private key updates the derived public key and fingerprint.
        let other = generate_ssh_key().unwrap();
        field(&mut editor.draft, FieldRole::SshPrivateKey).value =
            format!("  {}  ", other.private_key);
        assert!(
            editor.draft.follow_private_key(),
            "derived fields should update"
        );
        assert_eq!(
            field(&mut editor.draft, FieldRole::SshPublicKey).value,
            other.public_key
        );
        assert_eq!(
            field(&mut editor.draft, FieldRole::SshFingerprint).value,
            other.fingerprint
        );
        assert!(
            !editor.draft.follow_private_key(),
            "subsequent call should be a no-op"
        );
        let key = editor
            .new_item()
            .ssh_key
            .expect("pasted key should be used");
        assert_eq!(
            key.private_key, other.private_key,
            "private key should be normalized with a trailing newline"
        );

        // Invalid or empty private keys clear derived fields and block saving.
        field(&mut editor.draft, FieldRole::SshPrivateKey).value = "hunter2".into();
        assert!(editor.draft.follow_private_key());
        assert_eq!(field(&mut editor.draft, FieldRole::SshPublicKey).value, "");
        assert!(
            editor
                .draft
                .problem()
                .unwrap()
                .contains("not a private key")
        );
        assert!(!editor.can_save());
        field(&mut editor.draft, FieldRole::SshPrivateKey)
            .value
            .clear();
        assert!(!editor.draft.follow_private_key());
        assert!(
            editor
                .draft
                .problem()
                .unwrap()
                .contains("require a private key")
        );

        // Existing SSH key items are left untouched until the private key is edited, even if the
        // stored key uses an unsupported format.
        let mut item = login_item();
        item.kind = ItemKind::SshKey;
        item.login = None;
        item.ssh_key = Some(crate::model::SshKeyView {
            private_key: Some("in a format from elsewhere".into()),
            public_key: Some("ssh-ed25519 AAAA".into()),
            fingerprint: Some("SHA256:abc".into()),
        });
        let mut editor = editor_on(&item);
        assert!(editor.changes().is_empty() && editor.draft.problem().is_none());
        editor.draft.name = "Renamed".into();
        assert_eq!(kinds(&editor.changes()), ["name"]);
        editor.draft.set_ssh_key(made.clone());
        assert_eq!(kinds(&editor.changes()), ["name", "ssh key"]);
    }
}
