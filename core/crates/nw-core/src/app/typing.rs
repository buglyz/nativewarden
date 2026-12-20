//! Presentation layer support for auto-typing a login into another application's window.
//!
//! Clients own the platform mechanics: global shortcut registration, active-window inspection,
//! and keystroke synthesis. A client starts a session with [`App::type_into`] when the global
//! shortcut is pressed in another app, or with [`App::type_selected`] for the login selected in
//! the app ([`Command::TypeIntoApp`]). It renders [`View::typing`](super::View::typing) and
//! drives each stage:
//!
//! - [`TypingStage::Target`]: a login chosen in the app waits for the window to type it into.
//!   Step aside so the app the person was using comes back to the front, and report the first
//!   other window that does with [`App::typing_target`].
//! - [`TypingStage::Unlock`]: the vault is locked; show the unlock UI while the request waits.
//! - [`TypingStage::Choose`]: let the user pick a login, forward search text with
//!   [`App::typing_search`], and submit the selection with [`App::typing_choose`].
//! - [`TypingStage::Password`]: the selected login requires master password reprompt; prompt for
//!   the password and submit it via [`App::typing_password`].
//! - [`TypingStage::Fields`]: display the login's typeable fields in a non-activating overlay
//!   that does not steal focus from the target window. When the user triggers a field, fetch its
//!   text via [`App::take_typing`] and type it at the cursor.
//! - [`TypingStage::Unreachable`]: inform the user that keystrokes cannot reach the target
//!   window (for example, an elevated process).
//!
//! [`App::typing_cancel`] ends a session at any stage. Sessions also end automatically on a new
//! request, on vault lock, if the item disappears, on inactivity timeout, or when the global
//! shortcut is pressed again in the same target window during [`TypingStage::Fields`].
//!
//! The global shortcut, and the field shortcuts while the panel is open, are only in use while
//! [`App::uses_typing_shortcut`]; without it, a session starts only from the app.
//!
//! During [`TypingStage::Choose`], the user can optionally associate the chosen login with the
//! window title via [`Typing::remember`]. The core updates the login item and reports the
//! outcome in the view.
//!
//! Matching and field rules live in [`crate::autotype`]. Policy enforcement (user initiation,
//! unlocked vault, and master password reprompt) stays here: secrets are only returned one field
//! at a time by [`App::take_typing`] during [`TypingStage::Fields`].

use std::{sync::Arc, time::Duration};

// Use Tokio's clock so expiration checks match the timeout task.
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::{Activity, App, Command, Problem, Screen, Ui, by_id};
use crate::{
    Change, Core, FillCandidate, Shortcut,
    autotype::{self, TypeCaution, TypeTarget, TypedField},
    error::Error,
    session::VaultState,
    store::unix_now,
};

/// Inactivity timeout for an auto-type session. Expires idle sessions so an unattended
/// login picker or field list cannot be triggered later by someone else.
const KEPT_FOR: Duration = Duration::from_secs(120);

/// Internal state of an active auto-type request.
pub(super) struct TypingRequest {
    /// Monotonically increasing request ID, starting at 1.
    id: u64,
    target: TypeTarget,
    /// Last user interaction timestamp.
    touched: Instant,
    /// Current search query filtering vault logins.
    search: String,
    stage: Stage,
    /// Whether initial matching has run while unlocked (so a unique match can auto-advance once).
    settled: bool,
    /// Pending window association `(apptitle URI, title words)` to save once the login is active.
    to_remember: Option<(String, String)>,
    /// Outcome of attempting to save the window association.
    remembered: Option<std::result::Result<String, Problem>>,
}

enum Stage {
    /// A login chosen in the app, waiting for the window to type it into.
    Target {
        item: String,
    },
    Locked,
    Choosing,
    /// Waiting for master password reprompt on the chosen login.
    Asking {
        item: String,
        name: String,
        wrong: bool,
        checking: bool,
    },
    /// Ready to type fields from this login.
    Fields {
        item: String,
    },
    Unreachable,
}

/// View snapshot of an active auto-type session (see the [module](self) docs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Typing {
    /// Request ID. Clients associate target-window metadata with this ID and pass it back to
    /// [`App::take_typing`].
    pub request: u64,
    /// Title of the target window (empty during [`TypingStage::Target`]).
    pub window: String,
    /// Current stage of the auto-type workflow.
    pub stage: TypingStage,
    /// Optional warning explaining why manual selection is required (e.g. a browser window).
    pub caution: Option<TypeCaution>,
    /// Current search query filtering logins.
    pub search: String,
    /// Matching logins offered during [`TypingStage::Choose`]: window matches when `search` is
    /// empty, or vault-wide search results otherwise.
    pub logins: Vec<FillCandidate>,
    /// Name of the chosen login during [`TypingStage::Target`], [`TypingStage::Password`], and
    /// [`TypingStage::Fields`].
    pub login: Option<String>,
    /// True if the last submitted master password was incorrect.
    pub wrong: bool,
    /// Ordered list of typeable fields during [`TypingStage::Fields`]. Clients pass an index
    /// from this list to [`App::take_typing`].
    pub fields: Vec<TypedField>,
    /// Suggested window-title substring offered during [`TypingStage::Choose`] to remember the
    /// login for this window. `None` for browser windows or read-only vaults.
    pub remember: Option<String>,
    /// Window-title words saved to the login once the association succeeds.
    pub remembered: Option<String>,
    /// Error from validating or saving the window association. During [`TypingStage::Choose`],
    /// indicates invalid words (selection is not accepted); during [`TypingStage::Fields`],
    /// indicates saving failed while typing remains available.
    pub remember_problem: Option<Problem>,
}

/// Current stage of an auto-type session (see the [module](self) docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TypingStage {
    /// A login chosen in the app ([`Typing::login`]) waits for the person to go to the window
    /// to type it into; report it with [`App::typing_target`].
    Target,
    /// Vault is locked; waiting for the user to unlock it.
    Unlock,
    /// Waiting for the user to choose a login.
    Choose,
    /// Waiting for master password reprompt on the chosen login.
    Password,
    /// Ready to type individual fields from the chosen login.
    Fields,
    /// Target window cannot receive simulated keystrokes.
    Unreachable,
}

impl TypingRequest {
    fn was_left_too_long(&self) -> bool {
        self.touched.elapsed() >= KEPT_FOR
    }

    /// Advances to the fields stage, or to master password reprompt if required by the login.
    fn choose(&mut self, login: &FillCandidate) {
        self.touched = Instant::now();
        self.stage = if login.reprompt {
            Stage::Asking {
                item: login.id.clone(),
                name: login.name.clone(),
                wrong: false,
                checking: false,
            }
        } else {
            Stage::Fields {
                item: login.id.clone(),
            }
        };
    }
}

/// Reconciles the active auto-type request with vault state and builds its [`Typing`] snapshot.
/// Called during every view recomputation.
pub(super) fn settle(ui: &mut Ui, core: &Core, screen: Screen) -> Option<Typing> {
    let is_over = {
        let request = ui.typing.as_ref()?;
        request.was_left_too_long()
            || !core.settings().autotype
            || match (&request.stage, screen) {
                (_, Screen::LoggedOut) => true,
                // Only requests started while locked (or unreachable) survive a locked vault;
                // locking mid-session cancels any active selection or field list.
                (Stage::Locked | Stage::Unreachable, _) => false,
                (_, Screen::Locked) => true,
                (_, Screen::Unlocked) => false,
            }
    };
    if is_over {
        ui.typing = None;
        return None;
    }
    let request = ui.typing.as_mut()?;
    if matches!(request.stage, Stage::Locked) && screen == Screen::Unlocked {
        request.stage = Stage::Choosing;
        request.touched = Instant::now();
    }
    let mut logins = Vec::new();
    if matches!(request.stage, Stage::Choosing) {
        logins = core
            .type_candidates(&request.target.title, &request.search)
            .unwrap_or_default();
        if !request.settled {
            // Auto-select a unique window match once on unlock unless the target requires caution.
            request.settled = true;
            if autotype::opens_at_once(&request.target, logins.len()) {
                let login = logins.remove(0);
                request.choose(&login);
                logins.clear();
            }
        }
    }
    let remember = (matches!(request.stage, Stage::Choosing) && core.check_writable().is_ok())
        .then(|| autotype::remembered_words(&request.target))
        .flatten();
    let (remembered, remember_problem) = match &request.remembered {
        Some(Ok(words)) => (Some(words.clone()), None),
        Some(Err(problem)) => (None, Some(problem.clone())),
        None => (None, None),
    };
    let (stage, login, wrong, fields) = match &request.stage {
        Stage::Target { item } => {
            // End the session if the login was deleted or trashed while waiting.
            let Some(name) = core
                .peek_item(item)
                .ok()
                .filter(|item| !item.trashed)
                .map(|item| item.name)
            else {
                ui.typing = None;
                return None;
            };
            (TypingStage::Target, Some(name), false, Vec::new())
        }
        Stage::Locked => (TypingStage::Unlock, None, false, Vec::new()),
        Stage::Choosing => (TypingStage::Choose, None, false, Vec::new()),
        Stage::Asking { name, wrong, .. } => (
            TypingStage::Password,
            Some(name.clone()),
            *wrong,
            Vec::new(),
        ),
        Stage::Fields { item } => {
            let found = core
                .peek_item(item)
                .ok()
                .map(|item| (autotype::fields(&item, unix_now()), item.name))
                .filter(|(fields, _)| !fields.is_empty());
            // End the session if the login was deleted, trashed, or has no typeable fields left.
            let Some((fields, name)) = found else {
                ui.typing = None;
                return None;
            };
            (TypingStage::Fields, Some(name), false, fields)
        }
        Stage::Unreachable => (TypingStage::Unreachable, None, false, Vec::new()),
    };
    Some(Typing {
        request: request.id,
        window: request.target.title.clone(),
        stage,
        caution: autotype::caution(&request.target),
        search: request.search.clone(),
        logins,
        login,
        wrong,
        fields,
        remember,
        remembered,
        remember_problem,
    })
}

impl App {
    /// Schedules a view refresh after [`KEPT_FOR`] so idle auto-type requests expire promptly.
    fn forget_typing_in_time(self: &Arc<Self>) {
        let app = Arc::downgrade(self);
        self.runtime.spawn(async move {
            tokio::time::sleep(KEPT_FOR).await;
            if let Some(app) = app.upgrade() {
                app.refresh();
            }
        });
    }

    /// Starts an auto-type session for the active window when the global shortcut is pressed.
    ///
    /// Returns the new request ID, or `0` if the shortcut is not in use
    /// ([`App::uses_typing_shortcut`]), the user is logged out, or pressing the shortcut again in
    /// the same target window dismissed an active [`TypingStage::Fields`] overlay. Replaces any
    /// previous auto-type request.
    pub fn type_into(self: &Arc<Self>, target: TypeTarget) -> u64 {
        if !self.uses_typing_shortcut() {
            return 0;
        }
        let screen = match self.core.status().state {
            VaultState::LoggedOut => return 0,
            VaultState::Locked => Screen::Locked,
            VaultState::Unlocked => Screen::Unlocked,
        };
        let id = {
            let mut ui = self.ui();
            // Pressing the shortcut again in the same window dismisses the non-activating
            // field overlay, since it never takes keyboard focus.
            let is_there = ui.typing.as_ref().is_some_and(|request| {
                matches!(request.stage, Stage::Fields { .. }) && request.target == target
            });
            if is_there {
                ui.typing = None;
                drop(ui);
                self.refresh();
                return 0;
            }
            ui.typing_count += 1;
            let id = ui.typing_count;
            let stage = if !target.reachable {
                Stage::Unreachable
            } else if screen == Screen::Locked {
                Stage::Locked
            } else {
                Stage::Choosing
            };
            // Only one floating overlay is shown at a time; dismiss any pending code offer.
            ui.code = None;
            ui.typing = Some(TypingRequest {
                id,
                target,
                touched: Instant::now(),
                search: String::new(),
                stage,
                settled: false,
                to_remember: None,
                remembered: None,
            });
            id
        };
        self.forget_typing_in_time();
        self.refresh();
        id
    }

    /// Starts typing the selected login into another app ([`Command::TypeIntoApp`]): the session
    /// waits at [`TypingStage::Target`] for the window the person goes to next, which the client
    /// reports with [`App::typing_target`]. The client steps aside first, so the app the person
    /// was using comes back to the front.
    ///
    /// Call [`App::ready_for`] with [`Wanted::TypeIntoApp`](super::Wanted::TypeIntoApp) first: a
    /// login that requires master password reprompt is refused until it has been given. Returns
    /// the new request ID, replacing any previous auto-type request, or `0` (recording why in
    /// [`Problem`]) if the command is not available.
    pub fn type_selected(self: &Arc<Self>) -> u64 {
        let item = {
            let ui = self.ui();
            let view = &ui.view;
            match view.detail.as_ref() {
                Some(detail) if view.can.has(Command::TypeIntoApp) => Ok(detail.id.clone()),
                _ => Err(Error::InvalidInput(
                    "the selected item cannot be typed into another app".into(),
                )),
            }
        };
        let checked = item.and_then(|item| {
            let found = self.core.peek_item(&item)?;
            self.check_password_given(&found)?;
            Ok(item)
        });
        let item = match checked {
            Ok(item) => item,
            Err(error) => {
                self.fail(&error);
                return 0;
            }
        };
        let id = {
            let mut ui = self.ui();
            ui.typing_count += 1;
            let id = ui.typing_count;
            // Only one floating overlay is shown at a time; dismiss any pending code offer.
            ui.code = None;
            ui.problem = None;
            ui.typing = Some(TypingRequest {
                id,
                // Known once the person goes to it; see `typing_target`.
                target: TypeTarget {
                    title: String::new(),
                    program: None,
                    reachable: true,
                },
                touched: Instant::now(),
                search: String::new(),
                stage: Stage::Target { item },
                settled: true,
                to_remember: None,
                remembered: None,
            });
            id
        };
        self.forget_typing_in_time();
        self.refresh();
        id
    }

    /// Reports the window the person went to while `request` waits at [`TypingStage::Target`]:
    /// the session moves on to [`TypingStage::Fields`] for that window, or to
    /// [`TypingStage::Unreachable`] if keystrokes cannot reach it. Does nothing for any other
    /// request or stage. Do not report NativeWarden's own windows.
    pub fn typing_target(self: &Arc<Self>, request: u64, target: TypeTarget) {
        {
            let mut ui = self.ui();
            let Some(waiting) = ui.typing.as_mut().filter(|waiting| waiting.id == request) else {
                return;
            };
            let Stage::Target { item } = &waiting.stage else {
                return;
            };
            // The login was chosen in the app, after any master password it asks for.
            waiting.stage = if target.reachable {
                Stage::Fields { item: item.clone() }
            } else {
                Stage::Unreachable
            };
            waiting.target = target;
            waiting.touched = Instant::now();
        }
        self.forget_typing_in_time();
        self.refresh();
    }

    /// Filters logins vault-wide by name, username, or URI during [`TypingStage::Choose`].
    /// Passing an empty string restores the window-matched login list.
    pub fn typing_search(self: &Arc<Self>, text: &str) {
        let is_looking = match self.ui().typing.as_mut() {
            Some(request) if matches!(request.stage, Stage::Choosing) => {
                request.search = text.to_owned();
                request.touched = Instant::now();
                true
            }
            _ => false,
        };
        if is_looking {
            self.forget_typing_in_time();
        }
        self.refresh();
    }

    /// Selects a login by ID from the logins currently offered in [`Typing::logins`].
    /// Logins requiring master password reprompt advance to [`TypingStage::Password`] first
    /// (see [`App::typing_password`]).
    ///
    /// If `remember` is provided, validates those title words and adds an `apptitle://` URI to
    /// the login once it enters [`TypingStage::Fields`]. Invalid words are rejected without
    /// advancing, reporting the error in [`Typing::remember_problem`] rather than the global
    /// app problem.
    pub fn typing_choose(self: &Arc<Self>, item: &str, remember: Option<&str>) {
        let chosen = {
            let mut ui = self.ui();
            match ui.typing.as_mut() {
                Some(request) if matches!(request.stage, Stage::Choosing) => {
                    let to_remember = match remember {
                        Some(words) => autotype::remembering(words, &request.target)
                            .map(|address| Some((address, words.trim().to_owned()))),
                        None => Ok(None),
                    };
                    let login = self
                        .core
                        .type_candidates(&request.target.title, &request.search)
                        .unwrap_or_default()
                        .into_iter()
                        .find(|login| login.id == item);
                    match (to_remember, login) {
                        (Ok(to_remember), Some(login)) => {
                            request.to_remember = to_remember;
                            // Clear any validation error from a previous attempt.
                            request.remembered = None;
                            request.choose(&login);
                            Ok(true)
                        }
                        (Err(error), _) => {
                            request.remembered = Some(Err(Problem::from(&error)));
                            Ok(false)
                        }
                        (_, None) => Err(Error::InvalidInput(
                            "selected login is not in the current auto-type list".into(),
                        )),
                    }
                }
                _ => Err(Error::InvalidInput(
                    "no auto-type login selection is active".into(),
                )),
            }
        };
        match chosen {
            Ok(is_chosen) => {
                if is_chosen {
                    // Clear any previous app-level error on a successful command.
                    self.ui().problem = None;
                    self.remember_typing();
                }
                self.forget_typing_in_time();
                self.refresh();
            }
            Err(error) => self.fail(&error),
        }
    }

    /// Persists any pending `apptitle://` URI association for the active login once it reaches
    /// [`TypingStage::Fields`]. Does nothing while still waiting on master password reprompt.
    fn remember_typing(self: &Arc<Self>) {
        let wanted = {
            let mut ui = self.ui();
            match ui.typing.as_mut() {
                Some(request) => match (&request.stage, request.to_remember.take()) {
                    (Stage::Fields { item }, Some((address, words))) => {
                        Some((request.id, item.clone(), address, words))
                    }
                    (_, kept) => {
                        request.to_remember = kept;
                        None
                    }
                },
                None => None,
            }
        };
        let Some((id, item, address, words)) = wanted else {
            return;
        };
        let app = self.clone();
        self.runtime.spawn(async move {
            let saved = app
                .core
                .edit(&by_id(&item, false), vec![Change::AddUri(address)])
                .await;
            if let Some(request) = app.ui().typing.as_mut().filter(|request| request.id == id) {
                request.remembered = Some(match &saved {
                    Ok(_) => Ok(words),
                    Err(error) => Err(Problem::from(error)),
                });
            }
            app.refresh();
        });
    }

    /// Verifies the master password for a login in [`TypingStage::Password`]. Sets activity to
    /// [`Activity::Verifying`]; advances to [`TypingStage::Fields`] on success or sets
    /// [`Typing::wrong`] on an incorrect password.
    pub fn typing_password(self: &Arc<Self>, password: &str) {
        let request = {
            let mut ui = self.ui();
            match ui.typing.as_mut() {
                Some(request) => match &mut request.stage {
                    Stage::Asking { checking, .. } if !*checking => {
                        *checking = true;
                        request.touched = Instant::now();
                        Some(request.id)
                    }
                    _ => None,
                },
                None => None,
            }
        };
        let Some(id) = request else {
            return self.fail(&Error::InvalidInput(
                "master password is not currently requested".into(),
            ));
        };
        let password = Zeroizing::new(password.to_owned());
        self.run(Activity::Verifying, move |app: Arc<App>| async move {
            let checked = app.core.verify_password(&password).await;
            let is_given = {
                let mut ui = app.ui();
                // Ignore the result if the session was replaced or canceled while verifying.
                let Some(request) = ui.typing.as_mut().filter(|request| request.id == id) else {
                    return Ok(());
                };
                let Stage::Asking {
                    item,
                    wrong,
                    checking,
                    ..
                } = &mut request.stage
                else {
                    return Ok(());
                };
                match checked {
                    Ok(()) => {
                        let item = item.clone();
                        request.stage = Stage::Fields { item };
                        request.touched = Instant::now();
                        true
                    }
                    Err(Error::WrongPassword) => {
                        *wrong = true;
                        *checking = false;
                        request.touched = Instant::now();
                        false
                    }
                    Err(error) => {
                        ui.typing = None;
                        return Err(error);
                    }
                }
            };
            if is_given {
                app.forget_typing_in_time();
                app.remember_typing();
            }
            Ok(())
        });
    }

    /// Returns the keyboard shortcut for typing the field at index `field` in [`Typing::fields`]
    /// (combining the modifiers of [`App::typing_shortcut`] with the field's digit), or `None`
    /// if that index has no shortcut or the shortcut is not in use
    /// ([`App::uses_typing_shortcut`]).
    pub fn typing_field_shortcut(&self, field: usize) -> Option<Shortcut> {
        self.uses_typing_shortcut()
            .then(|| self.typing_shortcut().for_field(field))
            .flatten()
    }

    /// Cancels the active auto-type session at any stage.
    pub fn typing_cancel(&self) {
        self.ui().typing = None;
        self.refresh();
    }

    /// Returns the text to type for the field at index `field` in [`Typing::fields`] when
    /// `request` is active and in [`TypingStage::Fields`]. Returns `None` if the request ID does
    /// not match, the session expired or is locked, or `field` is out of bounds. TOTP codes are
    /// computed for the current time.
    ///
    /// Clients should verify the target window is still focused before typing. The session
    /// stays active so additional fields can be typed.
    pub fn take_typing(self: &Arc<Self>, request: u64, field: usize) -> Option<Zeroizing<String>> {
        let item = {
            let mut ui = self.ui();
            let waiting = ui.typing.as_mut()?;
            if waiting.id != request || waiting.was_left_too_long() {
                return None;
            }
            let Stage::Fields { item } = &waiting.stage else {
                return None;
            };
            let item = item.clone();
            waiting.touched = Instant::now();
            item
        };
        if !self.core.settings().autotype {
            return None;
        }
        let text = self
            .core
            .peek_item(&item)
            .ok()
            .and_then(|item| autotype::text(&item, field, unix_now()))?;
        self.core.note_use();
        self.forget_typing_in_time();
        Some(text)
    }
}

#[cfg(test)]
mod tests {
    use tokio::runtime::Handle;

    use super::*;
    use crate::{
        FieldInput, ItemKind, NewItem, Paths, Setting, TypedFieldKind,
        testing::{CLASSIC, account_on_disk, items_on_disk},
    };

    /// Creates an unlocked test app with auto-type and its shortcut on and four sample logins:
    /// Remote Desktop (with TOTP and custom fields), two VPN logins, and one requiring
    /// master password reprompt. Returns the temp dir, app, item IDs, and master password.
    async fn app() -> (tempfile::TempDir, Arc<App>, Vec<String>, String) {
        let directory = tempfile::tempdir().unwrap();
        let paths = Paths::in_dir(directory.path());
        let password = account_on_disk(CLASSIC, &paths);
        let login = |name: &str, username: &str, secret: &str, address: &str| {
            let mut new = NewItem::named(ItemKind::Login, name);
            new.username = Some(username.to_owned()).filter(|it| !it.is_empty());
            new.password = Some(secret.to_owned());
            new.uris = vec![address.into()];
            new
        };
        let mut remote = login(
            "Remote Desktop",
            "admin",
            "rdp-password",
            "apptitle://Remote Desktop",
        );
        remote.totp = Some("JBSWY3DPEHPK3PXP".into());
        let field = |name: &str, value: &str, is_hidden| FieldInput {
            name: name.into(),
            value: value.into(),
            hidden: Some(is_hidden),
            kind: None,
            linked_id: None,
        };
        remote.fields = vec![field("Domain", "CORP", false), field("PIN", "4321", true)];
        let mut guarded = login(
            "Guarded",
            "root",
            "guarded-password",
            "apptitle://Guarded Tool",
        );
        guarded.reprompt = true;
        let ids = items_on_disk(
            CLASSIC,
            &paths,
            &[
                remote,
                login("VPN one", "one", "vpn-one", "apptitle://Example VPN"),
                login("VPN two", "two", "vpn-two", "apptitle://example vpn"),
                guarded,
            ],
        );
        let core = Arc::new(Core::open(paths).unwrap());
        core.unlock(&password).await.unwrap();
        let app = App::new(core, Handle::current(), || {});
        app.set_setting(Setting::Autotype, 1);
        // Auto-Type is already on by default on Windows, where its shortcut is not.
        app.set_setting(Setting::AutotypeByShortcut, 1);
        (directory, app, ids, password)
    }

    fn window(title: &str) -> TypeTarget {
        TypeTarget {
            title: title.to_owned(),
            program: Some(r"C:\Windows\System32\mstsc.exe".into()),
            reachable: true,
        }
    }

    fn typed(app: &Arc<App>, request: u64, field: usize) -> Option<String> {
        app.take_typing(request, field)
            .map(|text| text.as_str().to_owned())
    }

    fn stage(app: &App) -> Option<TypingStage> {
        app.view().typing.as_ref().map(|typing| typing.stage)
    }

    fn names(app: &App) -> Vec<String> {
        app.view().typing.as_ref().map_or_else(Vec::new, |typing| {
            typing.logins.iter().map(|it| it.name.clone()).collect()
        })
    }

    /// Waits for background tasks to finish.
    async fn idle(app: &App) {
        for _ in 0..2_000 {
            if app.view().activity == Activity::Idle {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("app did not become idle in time");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_one_login_for_a_window_is_there_to_be_typed_one_thing_at_a_time() {
        let (_directory, app, _, _) = app().await;
        let title = "Remote Desktop Connection";

        // Disabled by default when auto-type is turned off.
        app.set_setting(Setting::Autotype, 0);
        assert_eq!(app.type_into(window(title)), 0);
        assert_eq!(app.view().typing, None);
        app.set_setting(Setting::Autotype, 1);

        // Unique match advances straight to Fields without exposing secret values in the view.
        let request = app.type_into(window(title));
        assert_eq!(request, 1);
        let view = app.view();
        let typing = view.typing.as_ref().unwrap();
        assert_eq!(typing.stage, TypingStage::Fields);
        assert_eq!((typing.request, typing.window.as_str()), (1, title));
        assert_eq!(typing.login.as_deref(), Some("Remote Desktop"));
        assert!(typing.logins.is_empty() && typing.caution.is_none());
        let listed: Vec<_> = typing
            .fields
            .iter()
            .map(|field| (field.kind, field.label.as_str(), field.shown.as_deref()))
            .collect();
        assert_eq!(
            listed,
            [
                (TypedFieldKind::Username, "", Some("admin")),
                (TypedFieldKind::Password, "", None),
                (TypedFieldKind::Code, "", None),
                (TypedFieldKind::Custom, "Domain", Some("CORP")),
                (TypedFieldKind::Custom, "PIN", None),
            ]
        );

        // Fields can be fetched on demand in any order while the session remains active.
        assert_eq!(typed(&app, request, 1).as_deref(), Some("rdp-password"));
        assert_eq!(typed(&app, request, 0).as_deref(), Some("admin"));
        assert_eq!(typed(&app, request, 0).as_deref(), Some("admin"));
        let code = typed(&app, request, 2).unwrap();
        assert!(code.len() == 6 && code.chars().all(|digit| digit.is_ascii_digit()));
        assert_eq!(typed(&app, request, 3).as_deref(), Some("CORP"));
        assert_eq!(typed(&app, request, 4).as_deref(), Some("4321"));
        assert_eq!(stage(&app), Some(TypingStage::Fields));
        // Out-of-bounds indices and mismatched request IDs return None.
        assert_eq!(typed(&app, request, 5), None);
        assert_eq!(typed(&app, request + 1, 0), None);

        // Canceling clears the session and prevents further field fetches.
        app.typing_cancel();
        assert_eq!(app.view().typing, None);
        assert_eq!(typed(&app, request, 0), None);

        // Unreachable windows report Unreachable and expose no fields.
        let mut elevated = window(title);
        elevated.reachable = false;
        let request = app.type_into(elevated);
        assert_eq!(stage(&app), Some(TypingStage::Unreachable));
        assert_eq!(typed(&app, request, 0), None);
        app.typing_cancel();
        assert_eq!(app.view().typing, None);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_person_says_which_login_where_there_is_a_choice_or_a_browser() {
        let (_directory, app, ids, _) = app().await;

        // Multiple matches prompt the user to choose.
        let request = app.type_into(window("Example VPN - Sign in"));
        assert_eq!(stage(&app), Some(TypingStage::Choose));
        assert_eq!(names(&app), ["VPN one", "VPN two"]);
        assert_eq!(typed(&app, request, 0), None, "nothing has been chosen");
        // Searching looks vault-wide; clearing the search restores window matches.
        app.typing_search("remote");
        assert_eq!(names(&app), ["Remote Desktop"]);
        assert_eq!(app.view().typing.as_ref().unwrap().search, "remote");
        app.typing_search("");
        assert_eq!(names(&app), ["VPN one", "VPN two"]);
        // Only currently offered logins can be selected.
        app.typing_choose(&ids[0], None);
        assert!(app.view().problem.is_some());
        assert_eq!(stage(&app), Some(TypingStage::Choose));
        app.typing_choose("no such login", None);
        assert_eq!(stage(&app), Some(TypingStage::Choose));
        // Pick one of the two matches.
        app.typing_choose(&ids[2], None);
        let view = app.view();
        let typing = view.typing.as_ref().unwrap();
        assert_eq!(typing.stage, TypingStage::Fields);
        assert_eq!(typing.login.as_deref(), Some("VPN two"));
        assert_eq!(typing.fields.len(), 2);
        assert!(typing.logins.is_empty());
        assert_eq!(typed(&app, request, 0).as_deref(), Some("two"));
        assert_eq!(typed(&app, request, 1).as_deref(), Some("vpn-two"));

        // Browser windows never auto-select a single match and include a Browser caution.
        let mut browser = window("Remote Desktop Connection - Example");
        browser.program = Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".into());
        let request = app.type_into(browser);
        let view = app.view();
        let typing = view.typing.as_ref().unwrap();
        assert_eq!(typing.stage, TypingStage::Choose);
        assert_eq!(typing.caution, Some(TypeCaution::Browser));
        assert_eq!(names(&app), ["Remote Desktop"]);
        app.typing_choose(&ids[0], None);
        assert_eq!(typed(&app, request, 0).as_deref(), Some("admin"));

        // Unmatched windows open an empty chooser; starting a new request replaces the old one.
        let request = app.type_into(window("Some other program"));
        assert_eq!(stage(&app), Some(TypingStage::Choose));
        assert!(names(&app).is_empty());
        app.typing_search("vpn one");
        assert_eq!(names(&app), ["VPN one"]);
        app.typing_choose(&ids[1], None);
        assert_eq!(typed(&app, request, 0).as_deref(), Some("one"));

        // Canceling clears the session.
        app.type_into(window("Example VPN"));
        app.typing_cancel();
        assert_eq!(app.view().typing, None);
    }

    /// Selecting a login lets the user associate it with the window title. Invalid words block
    /// selection, while server save failures report a problem without blocking typing.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_login_that_is_chosen_can_be_remembered_for_the_window() {
        let (_directory, app, ids, _) = app().await;
        let offered = |app: &App| {
            app.view()
                .typing
                .as_ref()
                .and_then(|it| it.remember.clone())
        };

        // Suggests the application-name portion of the window title during Choose.
        let request = app.type_into(window("Sign in - Example VPN"));
        assert_eq!(stage(&app), Some(TypingStage::Choose));
        assert_eq!(offered(&app).as_deref(), Some("Example VPN"));
        // Words not present in the window title are rejected without advancing.
        let refused = |app: &App| {
            app.view()
                .typing
                .as_ref()
                .and_then(|it| it.remember_problem.clone())
        };
        assert_eq!(refused(&app), None);
        app.typing_choose(&ids[1], Some("Another program"));
        assert!(
            refused(&app).is_some(),
            "request reports the validation error"
        );
        assert!(
            app.view().problem.is_none(),
            "does not overwrite the app-level problem"
        );
        assert_eq!(stage(&app), Some(TypingStage::Choose));
        app.typing_choose(&ids[1], Some("   "));
        assert!(refused(&app).is_some());
        assert_eq!(stage(&app), Some(TypingStage::Choose));
        assert_eq!(
            offered(&app).as_deref(),
            Some("Example VPN"),
            "suggested words remain available"
        );
        // Valid title words advance to Fields immediately; saving fails offline and reports
        // remember_problem without interrupting typing.
        app.typing_choose(&ids[1], Some(" sign IN "));
        assert_eq!(stage(&app), Some(TypingStage::Fields));
        assert_eq!(
            offered(&app),
            None,
            "suggestion is cleared once a login is chosen"
        );
        assert_eq!(typed(&app, request, 0).as_deref(), Some("one"));
        for _ in 0..2_000 {
            if app
                .view()
                .typing
                .as_ref()
                .is_some_and(|it| it.remember_problem.is_some())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let view = app.view();
        let typing = view.typing.as_ref().unwrap();
        assert!(
            typing.remember_problem.is_some(),
            "reports failure to save the association"
        );
        assert_eq!(typing.remembered, None);
        assert_eq!(typing.stage, TypingStage::Fields);
        assert!(view.problem.is_none(), "does not set an app-level problem");
        assert_eq!(typed(&app, request, 1).as_deref(), Some("vpn-one"));
        app.typing_cancel();

        // Browser windows neither suggest nor accept title associations.
        let mut browser = window("Example VPN - Chrome");
        browser.program = Some("chrome.exe".into());
        app.type_into(browser);
        assert_eq!(stage(&app), Some(TypingStage::Choose));
        assert_eq!(offered(&app), None);
        app.typing_choose(&ids[1], Some("Example VPN"));
        assert!(refused(&app).is_some());
        assert_eq!(stage(&app), Some(TypingStage::Choose));
        app.typing_choose(&ids[1], None);
        assert_eq!(stage(&app), Some(TypingStage::Fields));
        assert_eq!(refused(&app), None, "previous validation error is cleared");
    }

    /// The non-activating field overlay is driven by per-field shortcuts and dismissed by
    /// pressing the main shortcut again in the same window.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_list_is_typed_from_and_put_away_with_shortcuts() {
        let (_directory, app, _, _) = app().await;
        let keys = |field| app.typing_field_shortcut(field).map(|it| it.to_text());
        assert_eq!(keys(0).as_deref(), Some("ctrl+alt+1"));
        assert_eq!(keys(4).as_deref(), Some("ctrl+alt+5"));
        assert_eq!(keys(9), None);
        app.set_typing_shortcut(Shortcut::parse("ctrl+shift+2").unwrap());
        assert_eq!(keys(0).as_deref(), Some("ctrl+shift+1"));
        assert_eq!(
            keys(1),
            None,
            "digit conflicting with the main shortcut is skipped"
        );

        // Pressing the shortcut again in the same window toggles the field overlay off.
        let title = "Remote Desktop Connection";
        let first = app.type_into(window(title));
        assert_eq!(stage(&app), Some(TypingStage::Fields));
        assert_eq!(app.type_into(window(title)), 0);
        assert_eq!(app.view().typing, None);
        let again = app.type_into(window(title));
        assert!(again > first);
        assert_eq!(stage(&app), Some(TypingStage::Fields));
        // Pressing in a different window starts a new request for that window.
        let other = app.type_into(window("Example VPN"));
        assert!(other > again);
        assert_eq!(stage(&app), Some(TypingStage::Choose));
        // Pressing again during Choose starts a fresh request.
        let asked_again = app.type_into(window("Example VPN"));
        assert!(asked_again > other);
        assert_eq!(stage(&app), Some(TypingStage::Choose));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_login_that_asks_for_the_master_password_is_typed_once_that_is_given() {
        let (_directory, app, _, password) = app().await;

        // Unique match with reprompt enabled enters the Password stage.
        let request = app.type_into(window("Guarded Tool"));
        let view = app.view();
        let typing = view.typing.as_ref().unwrap();
        assert_eq!(typing.stage, TypingStage::Password);
        assert_eq!(typing.login.as_deref(), Some("Guarded"));
        assert!(!typing.wrong && typing.fields.is_empty());
        assert_eq!(typed(&app, request, 0), None, "blocked until verified");

        app.typing_password("not the master password");
        idle(&app).await;
        let view = app.view();
        let typing = view.typing.as_ref().unwrap();
        assert_eq!(typing.stage, TypingStage::Password);
        assert!(typing.wrong, "wrong password prompts again");
        assert!(view.problem.is_none(), "does not set an app-level problem");
        assert_eq!(typed(&app, request, 1), None);

        app.typing_password(&password);
        idle(&app).await;
        assert_eq!(stage(&app), Some(TypingStage::Fields));
        assert_eq!(typed(&app, request, 0).as_deref(), Some("root"));
        assert_eq!(typed(&app, request, 1).as_deref(), Some("guarded-password"));

        // Submitting a password when not in the Password stage reports an error.
        app.typing_password(&password);
        assert!(app.view().problem.is_some());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_request_waits_for_a_locked_vault_and_not_for_one_locked_under_it() {
        let (_directory, app, ids, password) = app().await;
        let title = "Remote Desktop Connection";

        // Requests started while locked wait for unlock, then proceed normally.
        app.core.lock();
        app.refresh();
        let request = app.type_into(window(title));
        assert_eq!(stage(&app), Some(TypingStage::Unlock));
        assert_eq!(typed(&app, request, 0), None);
        app.core.unlock(&password).await.unwrap();
        app.refresh();
        assert_eq!(stage(&app), Some(TypingStage::Fields));
        assert_eq!(typed(&app, request, 1).as_deref(), Some("rdp-password"));

        // Locking while in Fields cancels the request so it doesn't survive re-unlocking.
        app.core.lock();
        assert_eq!(typed(&app, request, 1), None);
        app.refresh();
        assert_eq!(app.view().typing, None);
        app.core.unlock(&password).await.unwrap();
        app.refresh();
        assert_eq!(app.view().typing, None);
        assert_eq!(typed(&app, request, 1), None);

        // Locking during Choose cancels the request too.
        app.type_into(window("Example VPN"));
        assert_eq!(stage(&app), Some(TypingStage::Choose));
        app.core.lock();
        app.refresh();
        assert_eq!(app.view().typing, None);
        app.core.unlock(&password).await.unwrap();
        app.refresh();

        // Disabling auto-type or removing the underlying item ends the session.
        let request = app.type_into(window(title));
        assert_eq!(stage(&app), Some(TypingStage::Fields));
        app.set_setting(Setting::Autotype, 0);
        assert_eq!(app.view().typing, None);
        assert_eq!(typed(&app, request, 0), None);
        app.set_setting(Setting::Autotype, 1);
        let request = app.type_into(window(title));
        assert_eq!(stage(&app), Some(TypingStage::Fields));
        let mut cache = crate::store::load_vault(app.core.paths()).unwrap().unwrap();
        cache.data["ciphers"]
            .as_array_mut()
            .unwrap()
            .retain(|cipher| cipher["id"] != ids[0].as_str());
        crate::store::save_vault(app.core.paths(), &cache).unwrap();
        app.core.lock();
        app.core.unlock(&password).await.unwrap();
        app.refresh();
        assert_eq!(typed(&app, request, 0), None);
    }

    /// The shortcut is a setting of its own: off, nothing listens for it or for the field
    /// shortcuts, while Auto-Type itself stays on. Turning Auto-Type on turns it on again.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_shortcut_comes_on_with_auto_type_and_goes_off_on_its_own() {
        let (_directory, app, _, _) = app().await;
        let title = "Remote Desktop Connection";
        assert!(app.uses_typing_shortcut());

        app.set_setting(Setting::AutotypeByShortcut, 0);
        assert_eq!(app.setting(Setting::AutotypeByShortcut).0, 0);
        assert_eq!(app.setting(Setting::Autotype).0, 1);
        assert!(!app.uses_typing_shortcut());
        assert_eq!(
            app.type_into(window(title)),
            0,
            "the shortcut is not in use"
        );
        assert_eq!(app.view().typing, None);
        assert_eq!(app.typing_field_shortcut(0), None);
        // The shortcut itself is kept to show in Settings.
        assert_eq!(app.typing_shortcut(), Shortcut::USUAL);

        // Turning Auto-Type off and on again brings the shortcut back.
        app.set_setting(Setting::Autotype, 0);
        assert!(!app.uses_typing_shortcut());
        assert_eq!(app.setting(Setting::AutotypeByShortcut).0, 0);
        app.set_setting(Setting::Autotype, 1);
        assert_eq!(app.setting(Setting::AutotypeByShortcut).0, 1);
        assert!(app.uses_typing_shortcut());
        assert!(app.type_into(window(title)) != 0);
        app.typing_cancel();

        // With Auto-Type off, the shortcut setting can still change, and turning Auto-Type on
        // brings it on again unless that same change says otherwise.
        app.set_setting(Setting::Autotype, 0);
        app.set_setting(Setting::AutotypeByShortcut, 0);
        app.set_setting(Setting::Autotype, 1);
        assert_eq!(app.setting(Setting::AutotypeByShortcut).0, 1);
        app.set_setting(Setting::Autotype, 0);
        app.core
            .set_settings(crate::Settings {
                autotype: true,
                autotype_by_shortcut: false,
                ..app.core.settings()
            })
            .unwrap();
        assert_eq!(app.setting(Setting::Autotype).0, 1);
        assert!(!app.uses_typing_shortcut());
    }

    /// A login chosen in the app waits for the window the person goes to next, then is typed
    /// there like one found by the shortcut, without the shortcut being in use.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_login_chosen_in_the_app_is_typed_into_the_window_gone_to_next() {
        let (_directory, app, ids, _) = app().await;
        app.set_setting(Setting::AutotypeByShortcut, 0);
        app.select(Some(&ids[0]));
        let view = app.view();
        assert!(view.offers.has(Command::TypeIntoApp));
        assert!(view.can.has(Command::TypeIntoApp));
        assert!(app.ready_for(super::super::Wanted::TypeIntoApp));

        let request = app.type_selected();
        assert!(request != 0);
        let view = app.view();
        let typing = view.typing.as_ref().unwrap();
        assert_eq!(typing.request, request);
        assert_eq!(typing.stage, TypingStage::Target);
        assert_eq!(typing.login.as_deref(), Some("Remote Desktop"));
        assert_eq!(typing.window, "");
        assert!(typing.fields.is_empty() && typing.logins.is_empty());
        assert_eq!(typed(&app, request, 0), None, "no window yet");
        // A window reported for another request changes nothing.
        app.typing_target(request + 1, window("Notepad"));
        assert_eq!(stage(&app), Some(TypingStage::Target));

        // The window gone to is typed into, whatever its title.
        app.typing_target(request, window("notes.txt - Notepad"));
        let view = app.view();
        let typing = view.typing.as_ref().unwrap();
        assert_eq!(typing.stage, TypingStage::Fields);
        assert_eq!(typing.window, "notes.txt - Notepad");
        assert_eq!(typing.fields.len(), 5);
        assert_eq!(typed(&app, request, 0).as_deref(), Some("admin"));
        assert_eq!(typed(&app, request, 1).as_deref(), Some("rdp-password"));
        // Once there, a later window does not move it.
        app.typing_target(request, window("Example VPN"));
        assert_eq!(
            app.view().typing.as_ref().unwrap().window,
            "notes.txt - Notepad"
        );

        // The login was chosen in the app, so a browser window is typed into too, with the
        // usual caution; a window keystrokes cannot reach is reported as such.
        let request = app.type_selected();
        let mut browser = window("Sign in - Example");
        browser.program = Some(r"C:\Program Files\Mozilla Firefox\firefox.exe".into());
        app.typing_target(request, browser);
        let view = app.view();
        let typing = view.typing.as_ref().unwrap();
        assert_eq!(typing.stage, TypingStage::Fields);
        assert_eq!(typing.caution, Some(TypeCaution::Browser));
        let request = app.type_selected();
        let mut elevated = window("Administrator: Command Prompt");
        elevated.reachable = false;
        app.typing_target(request, elevated);
        assert_eq!(stage(&app), Some(TypingStage::Unreachable));
        assert_eq!(typed(&app, request, 0), None);

        // A session waiting for its window ends when the vault locks.
        app.type_selected();
        assert_eq!(stage(&app), Some(TypingStage::Target));
        app.core.lock();
        app.refresh();
        assert_eq!(app.view().typing, None);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_login_chosen_in_the_app_asks_for_the_master_password_there_first() {
        let (_directory, app, ids, password) = app().await;
        let guarded = &ids[3];
        app.select(Some(guarded));
        assert!(app.view().can.has(Command::TypeIntoApp));

        // Without the master password, the core refuses to start.
        assert_eq!(app.type_selected(), 0);
        assert!(app.view().problem.is_some());
        assert_eq!(app.view().typing, None);

        // Asked for in the app, as for copying a password, and granted once given.
        assert!(!app.ready_for(super::super::Wanted::TypeIntoApp));
        assert!(app.view().password_ask.is_some());
        app.confirm_password(&password);
        idle(&app).await;
        assert_eq!(app.take_granted(), Some(super::super::Wanted::TypeIntoApp));
        let request = app.type_selected();
        assert!(request != 0);
        assert!(app.view().problem.is_none());
        // It is not asked for again in the panel.
        app.typing_target(request, window("Guarded Tool"));
        assert_eq!(stage(&app), Some(TypingStage::Fields));
        assert_eq!(typed(&app, request, 1).as_deref(), Some("guarded-password"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn only_a_login_with_something_to_type_is_typed_from_the_app_and_only_with_auto_type_on()
    {
        let (_directory, app, ids, _) = app().await;
        app.select(Some(&ids[0]));
        app.set_setting(Setting::Autotype, 0);
        let view = app.view();
        assert!(!view.offers.has(Command::TypeIntoApp));
        assert!(!view.can.has(Command::TypeIntoApp));
        assert_eq!(app.type_selected(), 0);
        assert!(app.view().problem.is_some());
        assert_eq!(app.view().typing, None);

        // Nothing selected, nothing to type.
        app.set_setting(Setting::Autotype, 1);
        app.select(None);
        assert_eq!(app.type_selected(), 0);

        // A waiting session ends when Auto-Type is turned off, and when it is left alone.
        app.select(Some(&ids[0]));
        app.type_selected();
        assert_eq!(stage(&app), Some(TypingStage::Target));
        app.set_setting(Setting::Autotype, 0);
        assert_eq!(app.view().typing, None);
        app.set_setting(Setting::Autotype, 1);
        app.type_selected();
        app.ui().typing.as_mut().unwrap().touched = Instant::now()
            .checked_sub(KEPT_FOR + Duration::from_secs(1))
            .unwrap();
        app.refresh();
        assert_eq!(app.view().typing, None);
    }

    /// A build that may not type into other apps (a Mac App Store build) never has Auto-Type
    /// on: it reads as off, cannot be turned on, and a request to type is ignored.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_build_that_may_not_type_never_types() {
        let (_directory, app, _, _) = app().await;
        assert_eq!(app.setting(Setting::Autotype).0, 1);
        app.core.set_types_into_apps(false);
        assert_eq!(app.setting(Setting::Autotype).0, 0);
        app.set_setting(Setting::Autotype, 1);
        assert_eq!(app.setting(Setting::Autotype).0, 0);
        let refused = app.core.set_settings(crate::Settings {
            autotype: true,
            ..app.core.settings()
        });
        assert!(
            matches!(refused, Err(crate::Error::Unsupported(_))),
            "{refused:?}"
        );
        assert_eq!(app.type_into(window("Remote Desktop Connection")), 0);
        assert_eq!(app.view().typing, None);

        // Other settings can still be changed, and Auto-Type stays off in what is saved.
        app.set_setting(Setting::WebsiteIcons, 0);
        assert_eq!(app.setting(Setting::WebsiteIcons).0, 0);
        assert_eq!(app.setting(Setting::Autotype).0, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_that_nothing_is_done_about_is_forgotten_after_a_while() {
        let directory = tempfile::tempdir().unwrap();
        let paths = Paths::in_dir(directory.path());
        account_on_disk(CLASSIC, &paths);
        // Before unlock, the autotype setting is loaded from the settings file on trust.
        std::fs::write(paths.settings_file(), r#"{"autotype": true}"#).unwrap();
        let core = Arc::new(Core::open(paths).unwrap());
        let app = App::new(core, Handle::current(), || {});
        let settle = || async {
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
        };

        let request = app.type_into(window("Remote Desktop Connection"));
        assert_eq!(request, 1);
        assert_eq!(stage(&app), Some(TypingStage::Unlock));
        settle().await;
        tokio::time::advance(KEPT_FOR - Duration::from_secs(1)).await;
        settle().await;
        assert_eq!(stage(&app), Some(TypingStage::Unlock));
        tokio::time::advance(Duration::from_secs(2)).await;
        settle().await;
        assert_eq!(app.view().typing, None);
    }

    /// Typing a field resets the inactivity timer; leaving the session idle expires it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_login_that_is_being_typed_from_is_kept_and_one_left_alone_is_not() {
        let (_directory, app, _, _) = app().await;
        let request = app.type_into(window("Remote Desktop Connection"));
        assert_eq!(stage(&app), Some(TypingStage::Fields));
        // Simulate inactivity by moving the last-touched timestamp backward.
        let leave = |app: &App, ago: Duration| {
            let mut ui = app.ui();
            let request = ui.typing.as_mut().unwrap();
            request.touched = Instant::now().checked_sub(ago).unwrap();
        };
        leave(&app, KEPT_FOR - Duration::from_secs(5));
        assert_eq!(typed(&app, request, 0).as_deref(), Some("admin"));
        // Fetching a field refreshes the timestamp so the session stays active.
        tokio::time::sleep(Duration::from_millis(20)).await;
        app.refresh();
        assert_eq!(stage(&app), Some(TypingStage::Fields));
        leave(&app, KEPT_FOR + Duration::from_secs(1));
        assert_eq!(typed(&app, request, 0), None);
        app.refresh();
        assert_eq!(app.view().typing, None);
    }
}
