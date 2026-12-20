//! Presentation layer: state snapshots for a UI shell and the commands behind its controls.
//!
//! A UI shell built on this holds no business logic. It renders the [`View`] it receives, calls
//! an [`App`] method on user actions, and re-renders whenever notified that the view changed.
//! Screen selection, list filtering, visible item fields, and secret concealment are all decided
//! here.
//!
//! Two rules shape this interface:
//!
//! - **Commands do not block and do not return results.** Operations like logging in or unlocking
//!   run asynchronously, so commands return immediately and report their outcome through view
//!   updates: a new screen or a [`Problem`].
//! - **Views never contain secrets.** Concealed fields omit their value in [`View`]. Shells fetch
//!   a secret on demand via [`App::reveal`] when the user chooses to view or copy it.
//!
//! Editing works the same way. The item being edited is held here as a [`Draft`], which tracks
//! editable fields, add/remove rules, dirty state, and validation. Because a draft contains item
//! secrets, it is kept out of [`View`]; the view reports that an editor is open and bumps a
//! revision when its structure changes, and the shell fetches the draft with [`App::draft`].

use std::{
    sync::{Arc, Mutex, MutexGuard, Weak},
    time::Duration,
};

use tokio::runtime::Handle;

use std::path::Path;

use crate::{
    error::{Error, Result},
    generator::generate_password,
    icons::{Claim, Icon, Icons, icon_host},
    model::{ItemQuery, TwoFactorAnswer, TwoFactorProvider},
    session::{Core, LoginRequest, VaultState},
    write::Change,
};

mod code;
mod commands;
mod confirm;
mod detail;
mod draft;
mod editor;
mod login;
mod save;
mod sends;
mod settings;
mod ssh;
mod typing;
mod view;

pub use code::{CodeUse, OfferedCode};
pub use commands::{Command, Commands};
use confirm::Confirming;
pub use confirm::{Confirm, Confirmation};
pub use detail::{
    Detail, DetailField, FieldGroup, FieldRole, PasswordAsk, TotpCode, ValueKind, Wanted,
    linked_role,
};
pub use draft::{Control, Draft, DraftField, DraftGroup, DraftPart, Makes};
pub use editor::Editing;
pub use save::{SaveKind, SaveOffer};
pub use settings::{Setting, SettingKind};
pub use ssh::{DeviceAnswer, SshHostSetup, SshQuestion, SshSetup};
pub use typing::{Typing, TypingStage};
pub use view::{
    AccountView, Activity, Challenge, Emptiness, LoginForm, Notice, Place, PlaceSection, Problem,
    Row, Scope, Screen, StatusLine, View, item_kinds,
};

use commands::commands_of;
use detail::detail_of;
use editor::Editor;
use view::{in_scope, matches, places_of};

/// Presentation layer wrapping a [`Core`].
///
/// Other components may drive the same core concurrently—such as the local agent serving the CLI
/// or the idle-lock timer. `App` subscribes to core updates so its view stays in sync regardless
/// of what made the change.
pub struct App {
    core: Arc<Core>,
    runtime: Handle,
    ui: Mutex<Ui>,
    icons: Icons,
    on_change: Box<dyn Fn() + Send + Sync>,
}

impl Drop for App {
    fn drop(&mut self) {
        // Without a UI shell, nothing can prompt the user for SSH approval.
        self.core.set_ssh_can_ask(false);
    }
}

/// UI-only state that belongs to the shell rather than the vault.
struct Ui {
    activity: Activity,
    problem: Option<Problem>,
    /// Pending login waiting for a verification code. Retains the password so the user does not
    /// have to re-enter it, and is cleared as soon as login succeeds or is canceled.
    pending: Option<PendingLogin>,
    /// Counter distinguishing successive pending login attempts.
    attempts: u64,
    /// Login form state (see [`LoginForm`]).
    login_server: String,
    login_allows_unencrypted: bool,
    chosen_method: usize,
    search: String,
    scope: Scope,
    selected: Option<String>,
    editor: Option<Editor>,
    /// Monotonically increasing draft revision across editors (see [`View::draft_revision`]).
    draft_revision: u64,
    /// See [`View::icons_revision`].
    icons_revision: u64,
    /// Folder currently being renamed (`(old_name, new_name)`), so the list keeps showing it
    /// under either name while the update is in flight.
    renaming: Option<(String, String)>,
    /// Item ID that has passed master password reprompt while selected.
    verified: Option<String>,
    /// Active master password reprompt state for the selected item.
    asking: Option<Asking>,
    /// Action deferred until master password reprompt succeeds, retrieved by the shell via
    /// [`App::take_granted`].
    granted: Option<Wanted>,
    /// Pending confirmation prompt (see [`View::confirm`]).
    confirming: Option<Confirming>,
    /// SSH request ID for which device authentication has already been attempted.
    ssh_device_asked: Option<u64>,
    /// Whether the user returned to the app while locked and device unlock should be requested
    /// automatically (see [`View::asks_device`]).
    device_wanted: bool,
    /// Whether automatic device unlock has already been attempted since the vault was locked.
    /// Prompted automatically once per lock; after that, the user triggers it manually.
    device_asked: bool,
    /// See [`View::settings_revision`].
    settings_revision: u64,
    /// Settings snapshot used to compute the last view; any change bumps `settings_revision`.
    settings_shown: crate::Settings,
    /// Active auto-type request (see [`View::typing`]).
    typing: Option<typing::TypingRequest>,
    /// Counter assigning unique IDs to auto-type requests.
    typing_count: u64,
    /// Active TOTP code offer (see [`View::code`]).
    code: Option<code::CodeOffer>,
    /// Counter for TOTP code offers and the ID of the last offer with a timeout scheduled.
    code_count: u64,
    code_timed: u64,
    /// Active browser save-login offer (see [`View::save`]), offer counter, and the ID of the
    /// last offer with a timeout scheduled.
    save: Option<save::SaveRequest>,
    save_count: u64,
    save_timed: u64,
    view: Arc<View>,
}

/// Active master password reprompt state (see [`PasswordAsk`]).
struct Asking {
    /// ID of the selected item requiring reprompt.
    item: String,
    wrong: bool,
    checking: bool,
    /// Action to perform once the password is verified.
    wanted: Wanted,
}

/// Query matching a single item by ID.
fn by_id(id: &str, in_trash: bool) -> ItemQuery {
    ItemQuery {
        text: id.to_owned(),
        in_trash,
        ..ItemQuery::default()
    }
}

struct PendingLogin {
    request: LoginRequest,
    challenge: Challenge,
    /// Attempt counter so the timeout only clears this specific login attempt.
    attempt: u64,
}

/// How long a pending login waits for a verification code. The master password is kept in memory
/// only for this window so it can be resent with the code, rather than indefinitely.
const CODE_AWAITED_FOR: Duration = Duration::from_secs(10 * 60);

impl App {
    /// Creates an [`App`] backed by `core`. `on_change` is invoked (from any thread) whenever the
    /// view changes; the shell then reads the latest snapshot with [`App::view`].
    pub fn new(
        core: Arc<Core>,
        runtime: Handle,
        on_change: impl Fn() + Send + Sync + 'static,
    ) -> Arc<Self> {
        let settings_shown = core.settings();
        let app = Arc::new(Self {
            core,
            runtime,
            ui: Mutex::new(Ui {
                activity: Activity::Idle,
                problem: None,
                pending: None,
                attempts: 0,
                login_server: crate::ServerUrls::DEFAULT.to_owned(),
                login_allows_unencrypted: false,
                chosen_method: 0,
                search: String::new(),
                scope: Scope::All,
                selected: None,
                editor: None,
                draft_revision: 0,
                icons_revision: 0,
                renaming: None,
                verified: None,
                asking: None,
                granted: None,
                confirming: None,
                ssh_device_asked: None,
                device_wanted: false,
                device_asked: false,
                settings_revision: 0,
                settings_shown,
                typing: None,
                typing_count: 0,
                code: None,
                code_count: 0,
                code_timed: 0,
                save: None,
                save_count: 0,
                save_timed: 0,
                view: Arc::new(View {
                    revision: 0,
                    screen: Screen::LoggedOut,
                    activity: Activity::Idle,
                    problem: None,
                    status: StatusLine::Nothing,
                    challenge: None,
                    login: LoginForm {
                        server: crate::ServerUrls::DEFAULT.to_owned(),
                        ..LoginForm::default()
                    },
                    account: None,
                    last_sync: None,
                    search: String::new(),
                    scope: Scope::All,
                    places: Arc::new(Vec::new()),
                    places_revision: 0,
                    place: None,
                    icons_revision: 0,
                    settings_revision: 0,
                    device_unlock: false,
                    asks_device: false,
                    device_unlock_asked: 0,
                    items: Arc::new(Vec::new()),
                    empty: None,
                    items_revision: 0,
                    detail: None,
                    detail_revision: 0,
                    can_change: false,
                    can: Commands::default(),
                    offers: Commands::default(),
                    editing: None,
                    draft_revision: 0,
                    draft_changed: false,
                    draft_can_save: false,
                    ssh_request: None,
                    ssh_question: SshQuestion::None,
                    password_ask: None,
                    confirm: None,
                    notice: None,
                    typing: None,
                    code: None,
                    save: None,
                }),
            }),
            icons: Icons::new(),
            on_change: Box::new(on_change),
        });
        // A UI shell is present, so the SSH agent can prompt the user for approval.
        app.core.set_ssh_can_ask(true);
        // The shell can also request device authentication (e.g., biometrics) where supported.
        app.core.set_asks_device(true);
        // The shell can show floating offers (TOTP codes and save-login prompts).
        app.core.set_shows_offers(true);
        // Compute initial logged-out commands so the shell is only notified on actual changes.
        {
            let mut ui = app.ui();
            let mut first = View::clone(&ui.view);
            (first.can, first.offers) = commands_of(&first);
            ui.view = Arc::new(first);
        }
        app.refresh();

        // Watch core state changes from any source. Hold a weak reference so this task exits
        // when the shell drops the app.
        let mut changes = app.core.subscribe();
        let weak: Weak<App> = Arc::downgrade(&app);
        app.runtime.spawn(async move {
            while changes.changed().await.is_ok() {
                match weak.upgrade() {
                    Some(app) => {
                        app.refresh();
                        // Core updates may include a new TOTP code or save-login offer.
                        app.forget_code_in_time();
                        app.forget_save_in_time();
                    }
                    None => break,
                }
            }
        });
        app
    }

    /// Returns the current view snapshot.
    pub fn view(&self) -> Arc<View> {
        self.ui().view.clone()
    }

    /// Number of seconds a copied secret should stay on the clipboard before the shell clears it,
    /// or `0` to never clear. The core stores the preference; the shell manages the clipboard.
    pub fn clear_clipboard_secs(&self) -> u64 {
        self.core.settings().clear_clipboard_secs
    }

    /// Starts logging in. The outcome arrives as a screen change, a [`Challenge`], or a
    /// [`Problem`].
    ///
    /// Plain HTTP servers (other than localhost) are rejected unless `allow_unencrypted` is
    /// `true`, confirming the user explicitly accepted the risk. Shells can check
    /// [`crate::ServerUrls::is_unencrypted`] beforehand.
    pub fn login(
        self: &Arc<Self>,
        server: &str,
        email: &str,
        password: &str,
        allow_unencrypted: bool,
    ) {
        let request = LoginRequest {
            server: server.to_owned(),
            email: email.to_owned(),
            password: password.to_owned().into(),
            allow_unencrypted,
            two_factor: None,
            device_verification_code: None,
        };
        self.ui().pending = None;
        self.attempt_login(request);
    }

    /// Answers a two-step login challenge with a code from `provider`.
    pub fn answer_two_factor(self: &Arc<Self>, provider: TwoFactorProvider, code: &str) {
        let Some(mut request) = self.pending_request() else {
            return self.fail(&Error::InvalidInput(
                "no login is waiting for a code".into(),
            ));
        };
        request.two_factor = Some(TwoFactorAnswer {
            provider,
            code: code.to_owned(),
        });
        self.attempt_login(request);
    }

    /// Answers a new-device verification challenge with the code emailed by the server.
    pub fn answer_device_verification(self: &Arc<Self>, code: &str) {
        let Some(mut request) = self.pending_request() else {
            return self.fail(&Error::InvalidInput(
                "no login is waiting for a code".into(),
            ));
        };
        request.device_verification_code = Some(code.to_owned());
        self.attempt_login(request);
    }

    /// Requests that the server email a two-step login code for the pending login.
    pub fn request_email_code(self: &Arc<Self>) {
        let Some(request) = self.pending_request() else {
            return self.fail(&Error::InvalidInput(
                "no login is waiting for a code".into(),
            ));
        };
        self.run(Activity::LoggingIn, move |app: Arc<App>| async move {
            app.core
                .request_email_code(&request.server, &request.email, &request.password)
                .await
        });
    }

    /// Cancels a pending login waiting for a verification code.
    pub fn cancel_login(&self) {
        {
            let mut ui = self.ui();
            ui.pending = None;
            ui.problem = None;
        }
        self.refresh();
    }

    /// Starts unlocking the vault with the master password.
    pub fn unlock(self: &Arc<Self>, password: &str) {
        // Zeroized on drop, like all other copies of the password.
        let password = zeroize::Zeroizing::new(password.to_owned());
        self.run(Activity::Unlocking, move |app: Arc<App>| async move {
            app.core.unlock(&password).await.map(|_| ())
        });
    }

    /// Enables device unlock (e.g., Touch ID or Windows Hello) for this vault.
    ///
    /// `secret` is a device-bound secret released after OS/biometric verification, and `handle`
    /// is opaque platform metadata needed to reproduce it (see [`Core::enable_device_unlock`]).
    /// The vault must be unlocked and `password` must match the master password so unlock methods
    /// cannot be added without re-authenticating. Verification runs in the background; on
    /// completion, [`View::device_unlock`] becomes `true` or a [`Problem`] is reported.
    pub fn enable_device_unlock(self: &Arc<Self>, secret: &[u8], handle: &[u8], password: &str) {
        self.core.note_use();
        let secret = zeroize::Zeroizing::new(secret.to_vec());
        let handle = handle.to_vec();
        let password = zeroize::Zeroizing::new(password.to_owned());
        self.run(Activity::Verifying, move |app: Arc<App>| async move {
            app.core
                .enable_device_unlock(&secret, &handle, &password)
                .await
        });
    }

    /// Disables device unlock for this vault.
    pub fn disable_device_unlock(&self) {
        let result = self.core.disable_device_unlock();
        self.ui().problem = result.as_ref().err().map(Problem::from);
        self.refresh();
    }

    /// Returns the opaque platform handle saved when device unlock was enabled.
    pub fn device_unlock_handle(&self) -> Option<Vec<u8>> {
        self.core.device_unlock_handle()
    }

    /// Unlocks the vault using a device-produced secret.
    ///
    /// Because no KDF is required, this completes synchronously, leaving the vault unlocked or
    /// setting a [`Problem`]. If device authentication was triggered for a pending SSH request,
    /// call [`App::device_answered`] instead.
    pub fn unlock_with_device(&self, secret: &[u8]) {
        let result = self.core.unlock_with_device(secret);
        self.ui().problem = result.as_ref().err().map(Problem::from);
        self.refresh();
    }

    /// Locks the vault.
    pub fn lock(&self) {
        self.ui().problem = None;
        self.core.lock();
        // Core only notifies if the vault was unlocked, but we always clear any visible problem.
        self.refresh();
    }

    /// Notifies the core that the user stepped away (system sleep, screen lock, or session
    /// switch). Whether this locks the vault is controlled by [`Setting::LockWhenAway`].
    pub fn note_away(&self) {
        if self.core.note_away() {
            self.ui().problem = None;
            self.refresh();
        }
    }

    /// Notifies the core that the app window came to the foreground.
    ///
    /// If the vault is locked and device unlock is enabled, the core sets [`View::asks_device`]
    /// once per lock cycle so the shell can prompt for biometric unlock automatically.
    ///
    /// Manually locking the vault does not trigger a prompt; the user is only prompted again when
    /// they return to the app.
    pub fn note_present(&self) {
        // Refresh first so any recent lock transition resets `device_asked`.
        self.refresh();
        let status = self.core.status();
        {
            let mut ui = self.ui();
            if status.state != VaultState::Locked
                || !status.device_unlock
                || ui.device_asked
                || ui.device_wanted
            {
                return;
            }
            ui.device_wanted = true;
        }
        self.refresh();
    }

    /// Prompts to confirm logging out, which removes all local account data. Sets
    /// [`View::confirm`]; confirming logs out. No-op when logged out.
    pub fn logout(&self) {
        self.ask_to(Confirming::LogOut);
    }

    fn log_out_now(&self) {
        let result = self.core.logout();
        {
            let mut ui = self.ui();
            ui.pending = None;
            ui.problem = result.as_ref().err().map(Problem::from);
        }
        self.refresh();
    }

    /// Starts syncing the vault with the server.
    pub fn sync(self: &Arc<Self>) {
        self.run(Activity::Syncing, move |app: Arc<App>| async move {
            app.core.sync().await.map(|_| ())
        });
    }

    /// Filters the item list to items whose name, username, or URI contains `text`.
    pub fn set_search(&self, text: &str) {
        self.core.note_use();
        self.ui().search = text.to_owned();
        self.refresh();
    }

    /// Returns the cached website icon for `host` (from [`Row::icon`] or [`Detail::icon`]) as
    /// raw image bytes (PNG, ICO, etc.).
    ///
    /// Never blocks. Returns `None` if no icon is cached yet or if website icons are disabled.
    /// Missing icons are fetched in the background; when one arrives, [`View::icons_revision`]
    /// increments so the shell can re-query.
    pub fn icon(self: &Arc<Self>, host: &str) -> Option<Icon> {
        if !self.core.settings().website_icons || !crate::icons::is_public_name(host) {
            return None;
        }
        match self.icons.claim(host) {
            Claim::Known(icon) => icon,
            Claim::Loading => None,
            Claim::Mine => {
                let (app, host) = (self.clone(), host.to_owned());
                self.runtime.spawn(async move {
                    if app.icons.load(&app.core, &host).await {
                        app.ui().icons_revision += 1;
                        app.refresh();
                    }
                });
                None
            }
        }
    }

    /// Creates a folder with the given name.
    pub fn create_folder(self: &Arc<Self>, name: &str) {
        let name = name.to_owned();
        self.run(Activity::Saving, move |app: Arc<App>| async move {
            app.core.create_folder(&name).await
        });
    }

    /// Renames the folder `name` to `new_name`, keeping it selected if the list is currently
    /// showing it.
    pub fn rename_folder(self: &Arc<Self>, name: &str, new_name: &str) {
        let (name, new_name) = (name.to_owned(), new_name.trim().to_owned());
        {
            // The background subscriber may see the renamed folder before this command finishes.
            let mut ui = self.ui();
            if ui.scope == Scope::Folder(name.clone()) {
                ui.renaming = Some((name.clone(), new_name.clone()));
            }
        }
        self.run(Activity::Saving, move |app: Arc<App>| async move {
            let result = app.core.rename_folder(&name, &new_name).await;
            let mut ui = app.ui();
            let was_showing = ui.renaming.take().is_some();
            if result.is_ok() && was_showing && ui.scope == Scope::Folder(name) {
                ui.scope = Scope::Folder(new_name);
            }
            result
        });
    }

    /// Prompts to confirm deleting the folder `name` via [`View::confirm`]. Items in the folder
    /// remain in the vault without a folder. If the folder does not exist, fails immediately
    /// without prompting.
    pub fn delete_folder(self: &Arc<Self>, name: &str) {
        let is_there = self
            .core
            .peek_folders()
            .is_ok_and(|folders| folders.iter().any(|folder| folder == name));
        if is_there {
            self.ask_to(Confirming::DeleteFolder {
                name: name.to_owned(),
            });
        } else {
            self.delete_folder_now(name.to_owned());
        }
    }

    fn delete_folder_now(self: &Arc<Self>, name: String) {
        self.run(Activity::Saving, move |app: Arc<App>| async move {
            app.core.delete_folder(&name).await
        });
    }

    /// Downloads and decrypts an attachment of the selected item (by index in
    /// [`Detail::attachments`]) and writes it to `destination`, overwriting any existing file.
    pub fn save_attachment(self: &Arc<Self>, attachment: usize, destination: &Path) {
        let detail = self.ui().view.detail.clone();
        if detail.as_ref().is_some_and(|detail| detail.needs_password) {
            return self.fail(&Error::InvalidInput(
                "this item requires the master password first".into(),
            ));
        }
        let chosen = detail.as_ref().and_then(|detail| {
            let attachment = detail.attachments.get(attachment)?;
            Some((detail.id.clone(), detail.trashed, attachment.id.clone()))
        });
        let Some((item, trashed, attachment)) = chosen else {
            return self.fail(&Error::NoSuchField("such attachment".into()));
        };
        let destination = destination.to_owned();
        self.run(Activity::Downloading, move |app: Arc<App>| async move {
            app.core
                .save_attachment(&by_id(&item, trashed), &attachment, &destination, true)
                .await
                .map(|_| ())
        });
    }

    /// Encrypts and attaches the file at `path` (must be an absolute path) to the selected item
    /// under its filename. Sets activity to [`Activity::Saving`] until complete.
    pub fn attach_file(self: &Arc<Self>, path: &Path) {
        let selected = self.ui().view.detail.clone();
        let Some(detail) = selected.filter(|detail| detail.send.is_none()) else {
            return self.fail(&Error::NotFound("selected item".into()));
        };
        let path = path.to_owned();
        self.run(Activity::Saving, move |app: Arc<App>| async move {
            app.core
                .attach(&by_id(&detail.id, detail.trashed), &path)
                .await
                .map(|_| ())
        });
    }

    /// Prompts to confirm permanently removing an attachment (by index in
    /// [`Detail::attachments`]) via [`View::confirm`]. Rejected if the item requires master
    /// password reprompt and has not been verified yet.
    pub fn remove_attachment(self: &Arc<Self>, attachment: usize) {
        if let Err(error) = self.check_password_given_for_selected() {
            return self.fail(&error);
        }
        let detail = self.ui().view.detail.clone();
        let chosen = detail.as_ref().and_then(|detail| {
            let attachment = detail.attachments.get(attachment)?;
            Some((detail.id.clone(), attachment.id.clone()))
        });
        let Some((item, attachment)) = chosen else {
            return self.fail(&Error::NoSuchField("such attachment".into()));
        };
        self.ask_to(Confirming::RemoveAttachment { item, attachment });
    }

    fn remove_attachment_now(self: &Arc<Self>, item: String, attachment: String) {
        // Only remove from the item if it is still selected.
        let detail = self.ui().view.detail.clone();
        let Some(trashed) = detail
            .filter(|detail| detail.id == item)
            .map(|detail| detail.trashed)
        else {
            return self.refresh();
        };
        self.run(Activity::Saving, move |app: Arc<App>| async move {
            app.core
                .remove_attachment(&by_id(&item, trashed), &attachment)
                .await
                .map(|_| ())
        });
    }

    /// Sets which items are shown in the list. Clears the selection if it is no longer in scope.
    /// Ignored while the editor is open.
    pub fn set_scope(&self, scope: Scope) {
        self.core.note_use();
        {
            let mut ui = self.ui();
            if ui.editor.is_some() {
                return;
            }
            ui.scope = scope;
        }
        self.refresh();
    }

    /// Switches to a scope from [`View::places`] by index (e.g., from a sidebar click). The
    /// active index is reported in [`View::place`].
    pub fn choose_place(&self, place: usize) {
        let scope = self
            .ui()
            .view
            .places
            .get(place)
            .map(|place| place.scope.clone());
        match scope {
            Some(scope) => self.set_scope(scope),
            None => self.fail(&Error::InvalidInput("invalid place index".into())),
        }
    }

    /// Selects the item to display in detail, or clears the selection. Ignored while the editor
    /// is open.
    pub fn select(&self, item_id: Option<&str>) {
        self.core.note_use();
        {
            let mut ui = self.ui();
            if ui.editor.is_some() {
                return;
            }
            ui.selected = item_id.map(str::to_owned);
            // Master password verification only applies to the currently selected item.
            if ui.verified != ui.selected {
                ui.verified = None;
                ui.granted = None;
            }
            if ui.asking.as_ref().map(|asking| &asking.item) != ui.selected.as_ref() {
                ui.asking = None;
            }
        }
        self.refresh();
    }

    /// Generates a password using the current generator settings. Nothing is stored; each call
    /// generates a new password.
    pub fn generate_password(&self) -> Result<String> {
        generate_password(&self.core.settings().generator)
    }

    // -----------------------------------------------------------------------------------------
    // Changing the vault
    // -----------------------------------------------------------------------------------------

    /// Removes the password from the selected Send so the link alone can open it.
    pub fn remove_send_password(self: &Arc<Self>) {
        self.change_selected(false, |app: Arc<App>, id: String| async move {
            app.core.remove_send_password(&id).await.map(|_| ())
        });
    }

    /// Sets or clears the favorite flag on the selected item.
    pub fn set_favorite(self: &Arc<Self>, favorite: bool) {
        self.change_selected(false, move |app: Arc<App>, id: String| async move {
            app.core
                .edit(&by_id(&id, false), vec![Change::Favorite(favorite)])
                .await
                .map(|_| ())
        });
    }

    /// Moves the selected item to the trash. Fails if the item requires master password reprompt
    /// and has not been verified (see [`App::ready_for`]).
    pub fn trash_selected(self: &Arc<Self>) {
        if let Err(error) = self.check_password_given_for_selected() {
            return self.fail(&error);
        }
        self.change_selected(false, |app: Arc<App>, id: String| async move {
            app.core.trash(&by_id(&id, false)).await.map(|_| ())
        });
    }

    /// Restores the selected item from the trash.
    pub fn restore_selected(self: &Arc<Self>) {
        self.change_selected(true, |app: Arc<App>, id: String| async move {
            app.core.restore(&by_id(&id, true)).await.map(|_| ())
        });
    }

    /// Prompts to confirm permanently deleting the selected item or Send via [`View::confirm`].
    ///
    /// Vault items must be in the trash first; Sends have no trash and are deleted directly.
    /// Fails without prompting if deletion is not allowed or if master password reprompt has not
    /// been verified (see [`App::ready_for`]).
    pub fn delete_selected(self: &Arc<Self>) {
        if let Err(error) = self.check_password_given_for_selected() {
            return self.fail(&error);
        }
        let (item, can_delete) = {
            let ui = self.ui();
            (
                ui.view.detail.as_ref().map(|detail| detail.id.clone()),
                ui.view.can.has(Command::Delete),
            )
        };
        match item {
            Some(item) if can_delete => self.ask_to(Confirming::Delete { item }),
            // Not eligible for confirmation: attempt directly so the error is reported.
            _ => self.delete_now(),
        }
    }

    fn delete_now(self: &Arc<Self>) {
        let is_send = self
            .ui()
            .view
            .detail
            .as_ref()
            .is_some_and(|detail| detail.send.is_some());
        if is_send {
            return self.change_selected(false, |app: Arc<App>, id: String| async move {
                app.core.delete_send(&id).await.map(|_| ())
            });
        }
        self.change_selected(true, |app: Arc<App>, id: String| async move {
            app.core.delete(&by_id(&id, true)).await.map(|_| ())
        });
    }

    /// Runs an edit operation on the selected item, requiring its trash state to match
    /// `in_trash`. Ignored while the editor is open.
    fn change_selected<F, Fut>(self: &Arc<Self>, in_trash: bool, change: F)
    where
        F: FnOnce(Arc<App>, String) -> Fut + Send + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        let (detail, is_editing) = {
            let ui = self.ui();
            (ui.view.detail.clone(), ui.editor.is_some())
        };
        if is_editing {
            return;
        }
        let Some(detail) = detail else {
            return self.fail(&Error::InvalidInput("no item is selected".into()));
        };
        if detail.trashed != in_trash {
            let reason = if in_trash {
                "the item is not in the trash"
            } else {
                "the item is in the trash"
            };
            return self.fail(&Error::InvalidInput(reason.into()));
        }
        let id = detail.id.clone();
        self.run(Activity::Saving, move |app: Arc<App>| change(app, id));
    }

    fn ui(&self) -> MutexGuard<'_, Ui> {
        // Recover from lock poisoning; UI state has no cross-field invariants that panic can corrupt.
        self.ui
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn pending_request(&self) -> Option<LoginRequest> {
        self.ui()
            .pending
            .as_ref()
            .map(|pending| pending.request.clone())
    }

    /// Records a synchronous validation error as a [`Problem`].
    fn fail(&self, error: &Error) {
        self.ui().problem = Some(Problem::from(error));
        self.refresh();
    }

    fn attempt_login(self: &Arc<Self>, request: LoginRequest) {
        self.begin(Activity::LoggingIn);
        let app = self.clone();
        self.runtime.spawn(async move {
            let result = app.core.login(request.clone()).await;
            {
                let mut ui = app.ui();
                ui.activity = Activity::Idle;
                // Verification codes are single-use; retain the base request without them.
                let first_request = LoginRequest {
                    two_factor: None,
                    device_verification_code: None,
                    ..request
                };
                let challenge = match &result {
                    Err(Error::TwoFactorRequired(providers)) => {
                        // Filter and order supported providers once here for all shells.
                        Some(Challenge::TwoFactor(TwoFactorProvider::offered(providers)))
                    }
                    Err(Error::DeviceVerificationRequired) => Some(Challenge::DeviceVerification),
                    _ => None,
                };
                match (result, challenge) {
                    (Ok(_), _) => {
                        ui.pending = None;
                        // Reset the login form for future logins.
                        login::start_over(&mut ui);
                    }
                    (Err(_), Some(challenge)) => app.await_code(&mut ui, first_request, challenge),
                    // Keep any pending challenge active on failure (e.g., wrong code) so the user
                    // can retry.
                    (Err(error), None) => ui.problem = Some(Problem::from(&error)),
                }
            }
            app.refresh();
        });
    }

    /// Stores a pending login waiting for a verification code and schedules a timeout so the
    /// master password is not held in memory indefinitely. After [`CODE_AWAITED_FOR`], the
    /// attempt is cleared and a timeout problem is shown.
    fn await_code(self: &Arc<Self>, ui: &mut Ui, request: LoginRequest, challenge: Challenge) {
        ui.attempts += 1;
        let attempt = ui.attempts;
        // Start on the first two-step method and clear the one-time unencrypted HTTP confirmation.
        ui.chosen_method = 0;
        ui.login_allows_unencrypted = false;
        ui.pending = Some(PendingLogin {
            request,
            challenge,
            attempt,
        });
        let app = Arc::downgrade(self);
        self.runtime.spawn(async move {
            tokio::time::sleep(CODE_AWAITED_FOR).await;
            let Some(app) = app.upgrade() else { return };
            {
                let mut ui = app.ui();
                // Do not clear if a newer login attempt has started or the challenge already ended.
                if ui.pending.as_ref().map(|pending| pending.attempt) != Some(attempt) {
                    return;
                }
                ui.pending = None;
                ui.problem = Some(Problem::from(&Error::InvalidInput(
                    "login timed out waiting for a verification code; please start again".into(),
                )));
            }
            app.refresh();
        });
    }

    /// Runs an async command in the background and records any error as a [`Problem`].
    fn run<F, Fut>(self: &Arc<Self>, activity: Activity, command: F)
    where
        F: FnOnce(Arc<App>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        self.begin(activity);
        let app = self.clone();
        self.runtime.spawn(async move {
            let result = command(app.clone()).await;
            {
                let mut ui = app.ui();
                ui.activity = Activity::Idle;
                ui.problem = result.as_ref().err().map(Problem::from);
            }
            app.refresh();
        });
    }

    fn begin(&self, activity: Activity) {
        {
            let mut ui = self.ui();
            ui.activity = activity;
            ui.problem = None;
        }
        self.refresh();
    }

    /// Recomputes the view and notifies the shell if anything changed.
    fn refresh(&self) {
        let changed = {
            let mut ui = self.ui();
            let status = self.core.status();
            let screen = match status.state {
                VaultState::LoggedOut => Screen::LoggedOut,
                VaultState::Locked => Screen::Locked,
                VaultState::Unlocked => Screen::Unlocked,
            };
            // Reset automatic device-unlock state on lock transitions.
            if screen != Screen::Locked {
                ui.device_wanted = false;
            } else if ui.view.screen != Screen::Locked {
                ui.device_wanted = false;
                ui.device_asked = false;
            }
            if screen != Screen::Unlocked {
                // Close any open editor, clear reprompt state, and reset scope when not unlocked.
                ui.editor = None;
                ui.scope = Scope::All;
                ui.verified = None;
                ui.asking = None;
                ui.granted = None;
                self.icons.clear();
            }

            let everything = self.core.peek_list().unwrap_or_default();
            let folders = self.core.peek_folders().unwrap_or_default();
            if let Scope::Folder(name) = &ui.scope
                && !folders.contains(name)
            {
                ui.scope = match &ui.renaming {
                    Some((old, new)) if old == name && folders.contains(new) => {
                        Scope::Folder(new.clone())
                    }
                    // The folder was deleted locally or remotely.
                    _ => Scope::All,
                };
            }
            let collections = self.core.peek_collections().unwrap_or_default();
            if let Scope::Collection(id) = &ui.scope
                && !collections.iter().any(|collection| collection.id == *id)
            {
                // The collection was deleted or is no longer shared with this account.
                ui.scope = Scope::All;
            }
            let scope = ui.scope.clone();
            let shared = self.core.peek_sends().unwrap_or_default();
            let places = places_of(
                &everything,
                &folders,
                &collections,
                shared.len(),
                screen == Screen::Unlocked,
            );
            let settings = self.core.settings();
            let (shows_icons, types) = (settings.website_icons, settings.autotype);
            let needle = ui.search.trim().to_lowercase();
            let (rows, detail): (Vec<Row>, Option<Detail>) = if scope == Scope::Sends {
                let rows = shared
                    .iter()
                    .filter(|send| sends::matches(send, &needle))
                    .map(sends::row_of)
                    .collect();
                let selected = ui.selected.as_ref();
                let detail = selected
                    .and_then(|id| shared.iter().find(|send| send.id == *id))
                    .map(sends::detail_of);
                (rows, detail)
            } else {
                let rows = everything
                    .iter()
                    .filter(|item| in_scope(&scope, item))
                    .filter(|item| matches(item, &needle))
                    .map(|item| Row {
                        id: item.id.clone(),
                        name: item.name.clone(),
                        subtitle: item.username.clone().unwrap_or_default(),
                        kind: item.kind,
                        favorite: item.favorite,
                        icon: icon_host(&item.uris).filter(|_| shows_icons),
                        send: None,
                    })
                    .collect();
                let detail = ui
                    .selected
                    .as_ref()
                    .and_then(|id| self.core.peek_item(id).ok())
                    // Items moved into or out of the trash no longer match the current scope.
                    .filter(|item| item.trashed == (scope == Scope::Trash))
                    .map(|item| {
                        let given = ui.verified.as_deref() == Some(item.id.as_str());
                        detail_of(&item, shows_icons, item.reprompt && !given, types)
                    });
                (rows, detail)
            };
            if detail.is_none() {
                // Clear selection and reprompt state if the item disappeared or the vault locked.
                ui.selected = None;
                ui.verified = None;
                ui.granted = None;
            }
            // Keep the master password prompt active only while the target item is selected and
            // still requires reprompt.
            let password_ask = match (&ui.asking, &detail) {
                (Some(asking), Some(detail))
                    if detail.id == asking.item && detail.needs_password =>
                {
                    Some(PasswordAsk {
                        item_name: detail.name.clone(),
                        wrong: asking.wrong,
                        checking: asking.checking,
                    })
                }
                _ => None,
            };
            if password_ask.is_none() {
                ui.asking = None;
            }
            let edited = ui
                .editor
                .as_ref()
                .and_then(|editor| editor.item_id.as_ref());
            if let Some(id) = edited
                && detail.as_ref().is_none_or(|detail| detail.id != *id)
            {
                // The item was removed remotely while being edited.
                ui.editor = None;
                ui.problem = Some(Problem::from(&Error::NotFound(
                    "the item being edited".into(),
                )));
            }

            let ssh_request = self.core.ssh_requests().into_iter().next();
            let ssh_question = ssh::question(
                ssh_request.as_ref(),
                screen,
                status.device_unlock,
                ui.ssh_device_asked,
            );

            // Settings can change outside `App::set_setting` (e.g., signature verification on
            // unlock or reset on logout); bump the revision so the shell reloads them.
            let settings = self.core.settings();
            if settings != ui.settings_shown {
                ui.settings_shown = settings;
                ui.settings_revision += 1;
            }

            // Clear any pending confirmation whose target no longer exists.
            let confirm = ui.confirming.as_ref().and_then(|confirming| {
                confirm::confirmation(
                    confirming,
                    screen,
                    status.email.as_deref(),
                    detail.as_ref(),
                    &folders,
                    ui.editor.is_some(),
                )
            });
            if confirm.is_none() {
                ui.confirming = None;
            }

            // Reconcile floating offers with current vault state. Process TOTP offers before
            // auto-type because a new TOTP offer dismisses an active auto-type prompt.
            let code = code::settle(&mut ui, &self.core, screen);
            let typing = typing::settle(&mut ui, &self.core, screen);
            let save = save::settle(&mut ui, &self.core, screen);

            let old = &ui.view;
            let items_changed = *old.items != rows;
            let places_changed = *old.places != places;
            let detail_changed = old.detail.as_deref() != detail.as_ref();
            let mut view = View {
                revision: old.revision,
                screen,
                activity: ui.activity,
                problem: ui.problem.clone(),
                // Computed after editor fields are populated (see `show_editor`).
                status: StatusLine::Nothing,
                challenge: ui.pending.as_ref().map(|pending| pending.challenge.clone()),
                login: login::form(&ui),
                account: status
                    .email
                    .zip(status.server)
                    .map(|(email, server)| AccountView { email, server }),
                last_sync: status.last_sync,
                search: ui.search.clone(),
                place: places.iter().position(|place| place.scope == scope),
                scope,
                places: if places_changed {
                    Arc::new(places)
                } else {
                    old.places.clone()
                },
                places_revision: old.places_revision + u64::from(places_changed),
                icons_revision: ui.icons_revision,
                settings_revision: ui.settings_revision,
                device_unlock: status.device_unlock,
                asks_device: screen == Screen::Locked && status.device_unlock && ui.device_wanted,
                device_unlock_asked: self.core.device_unlock_asked(),
                // Only report empty-list state while unlocked.
                empty: (screen == Screen::Unlocked && rows.is_empty()).then_some(
                    if needle.is_empty() {
                        Emptiness::NothingThere
                    } else {
                        Emptiness::NothingFound
                    },
                ),
                items: if items_changed {
                    Arc::new(rows)
                } else {
                    old.items.clone()
                },
                items_revision: old.items_revision + u64::from(items_changed),
                detail: if detail_changed {
                    detail.map(Arc::new)
                } else {
                    old.detail.clone()
                },
                detail_revision: old.detail_revision + u64::from(detail_changed),
                can_change: screen == Screen::Unlocked && self.core.check_writable().is_ok(),
                // Computed after editor fields are populated (see `show_editor`).
                can: Commands::default(),
                offers: Commands::default(),
                editing: None,
                draft_revision: 0,
                draft_changed: false,
                draft_can_save: false,
                ssh_request: match ssh_request {
                    // Reuse the existing Arc when unchanged.
                    Some(request) if old.ssh_request.as_deref() == Some(&request) => {
                        old.ssh_request.clone()
                    }
                    request => request.map(Arc::new),
                },
                ssh_question,
                password_ask,
                confirm,
                notice: status.settings_reset.then_some(Notice::SettingsReset),
                typing: match typing {
                    // Reuse the existing Arc when unchanged.
                    Some(typing) if old.typing.as_deref() == Some(&typing) => old.typing.clone(),
                    typing => typing.map(Arc::new),
                },
                code,
                save,
            };
            show_editor(&mut view, &ui);
            let changed = view != **old;
            if changed {
                view.revision += 1;
                ui.view = Arc::new(view);
            }
            changed
        };
        if changed {
            (self.on_change)();
        }
    }

    /// Updates only the editor-related fields of the view. Called on every keystroke in the
    /// editor, avoiding recomputing the item list.
    fn refresh_editor(&self) {
        let changed = {
            let mut ui = self.ui();
            let mut view = View::clone(&ui.view);
            view.problem = ui.problem.clone();
            show_editor(&mut view, &ui);
            let changed = view != *ui.view;
            if changed {
                view.revision += 1;
                ui.view = Arc::new(view);
            }
            changed
        };
        if changed {
            (self.on_change)();
        }
    }
}

/// Populates editor flags, derived command availability, and status line on `view`.
fn show_editor(view: &mut View, ui: &Ui) {
    let editor = ui.editor.as_ref();
    view.editing = editor.map(|editor| match editor.item_id {
        Some(_) => Editing::Item,
        None => Editing::NewItem,
    });
    view.draft_revision = ui.draft_revision;
    view.draft_changed = editor.is_some_and(Editor::is_changed);
    view.draft_can_save = editor.is_some_and(Editor::can_save);
    // Recompute enabled/offered commands now that editor state is set.
    (view.can, view.offers) = commands_of(view);
    view.status = if view.activity != Activity::Idle {
        StatusLine::Busy
    } else if view.problem.is_some() && view.editing.is_none() {
        StatusLine::Problem
    } else if view.last_sync.is_some() {
        StatusLine::Synced
    } else {
        StatusLine::Nothing
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FieldKind, FieldView, Item, ItemKind, LoginView, UriMatch};

    pub(super) fn login_item() -> Item {
        Item {
            id: "id".into(),
            name: "GitHub".into(),
            kind: ItemKind::Login,
            folder: Some("Work".into()),
            organization: None,
            favorite: true,
            trashed: false,
            notes: Some("a note".into()),
            login: Some(LoginView {
                username: Some("octocat".into()),
                password: Some("hunter2".into()),
                totp: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into()),
                uris: vec![
                    "https://github.com".into(),
                    "https://gist.github.com".into(),
                ],
                uri_matches: vec![UriMatch::Default, UriMatch::Host],
                passkeys: Vec::new(),
            }),
            card: None,
            identity: None,
            ssh_key: None,
            fields: vec![
                FieldView {
                    name: "Plan".into(),
                    value: Some("free".into()),
                    kind: FieldKind::Text,
                    linked_id: None,
                },
                FieldView {
                    name: "PIN".into(),
                    value: Some("1234".into()),
                    kind: FieldKind::Hidden,
                    linked_id: None,
                },
            ],
            attachments: Vec::new(),
            created: Some(1_700_000_000),
            revised: Some(1_700_000_600),
            reprompt: false,
            password_history: Vec::new(),
            collections: Vec::new(),
        }
    }

    /// Extracts `(role, label, value, concealed)` tuples from a draft for assertions.
    pub(super) fn rows(draft: &Draft) -> Vec<(FieldRole, &str, &str, bool)> {
        draft
            .fields
            .iter()
            .map(|field| {
                (
                    field.role,
                    field.label.as_str(),
                    field.value.as_str(),
                    field.concealed,
                )
            })
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn a_login_that_waits_for_its_code_is_forgotten_after_a_while() {
        let directory = tempfile::tempdir().unwrap();
        let core = Arc::new(Core::open(crate::Paths::in_dir(directory.path())).unwrap());
        let app = App::new(core, Handle::current(), || {});
        let request = || LoginRequest {
            server: "https://vault.example".into(),
            email: "someone@example.com".into(),
            password: "the master password".to_owned().into(),
            allow_unencrypted: false,
            two_factor: None,
            device_verification_code: None,
        };
        let settle = || async {
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
        };
        // Yield so the spawned timeout task registers its sleep before time advances.
        let waits = |app: Arc<App>| async move {
            {
                let mut ui = app.ui();
                app.await_code(&mut ui, request(), Challenge::DeviceVerification);
            }
            app.refresh();
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
        };

        // Challenge active: the request (including password) is held for resend.
        waits(app.clone()).await;
        assert_eq!(app.view().challenge, Some(Challenge::DeviceVerification));
        assert!(app.pending_request().is_some());

        // After the timeout, the pending attempt is cleared and a problem is reported.
        tokio::time::advance(CODE_AWAITED_FOR - Duration::from_secs(1)).await;
        settle().await;
        assert!(app.pending_request().is_some());
        tokio::time::advance(Duration::from_secs(2)).await;
        settle().await;
        assert!(app.pending_request().is_none());
        let view = app.view();
        assert_eq!(view.challenge, None);
        assert!(
            view.problem
                .as_ref()
                .is_some_and(|problem| problem.message.contains("timed out")),
            "{:?}",
            view.problem
        );

        // A newer login attempt gets its own timeout and is not cleared by an older timer.
        waits(app.clone()).await;
        tokio::time::advance(CODE_AWAITED_FOR - Duration::from_secs(60)).await;
        settle().await;
        waits(app.clone()).await;
        tokio::time::advance(Duration::from_secs(120)).await;
        settle().await;
        assert!(
            app.pending_request().is_some(),
            "newer attempt should still be pending"
        );
        tokio::time::advance(CODE_AWAITED_FOR).await;
        settle().await;
        assert!(app.pending_request().is_none());
    }
}
