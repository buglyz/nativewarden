//! Presentation layer for offering a login's TOTP code after the login has been filled.
//!
//! Websites often ask for username and password on one page and the authenticator code on the
//! next, after the browser extension or system AutoFill prompt has closed. When a login with a
//! TOTP secret is filled without filling its code, the core offers the code to the user (see
//! [`Core::offer_code`]). A shell renders [`View::code`](super::View::code) while active:
//!
//! - The live code itself, fetched via [`App::offered_code`] and refreshed as each code expires,
//!   displayed in a non-focus-stealing floating panel.
//! - An action to auto-type the code at the cursor via [`App::take_code`] with [`CodeUse::Type`],
//!   when [`OfferedCode::types`] is `true`.
//! - An action to copy the code via [`App::take_code`] with [`CodeUse::Copy`], applying the
//!   shell's normal clipboard-clearing behavior.
//! - An action to dismiss the offer via [`App::dismiss_code`].
//!
//! Because the floating panel does not take keyboard focus, shells also register global shortcuts
//! from [`App::code_shortcut`] while the offer is visible and display them alongside each action.
//!
//! An offer ends once the code is used, or automatically when another login's code is offered,
//! the code is filled directly into a page, an auto-type session starts, the vault locks, the
//! login is deleted, or the timeout expires. The core enforces that codes are only released for
//! active offers and only typed when auto-type is enabled.

use std::{sync::Arc, time::Duration};

// Use the same clock as the expiration timer so elapsed checks stay in sync.
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::{App, Screen, TotpCode, Ui};
use crate::{
    Core, ScreenBox, Shortcut,
    error::{Error, Result},
    store::unix_now,
    totp,
};

/// How long an unused TOTP code offer remains active before expiring.
const KEPT_FOR: Duration = Duration::from_secs(120);

/// Internal state for an active TOTP code offer.
pub(super) struct CodeOffer {
    /// Monotonically increasing offer ID, starting from 1.
    id: u64,
    /// ID of the login item whose code is offered.
    item: String,
    /// Screen region where the login was filled, if reported by the caller.
    near: Option<ScreenBox>,
    made: Instant,
}

/// How an offered TOTP code will be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeUse {
    /// Type the code at the cursor in the active window.
    Type,
    /// Copy the code to the clipboard.
    Copy,
}

/// Public snapshot of a TOTP code offer shown after filling a login without a code field (see the
/// [module documentation](self)). Contains no secrets; fetch the live code via
/// [`App::offered_code`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfferedCode {
    /// Offer ID passed back when querying or consuming the code.
    pub offer: u64,
    /// Name of the login item whose code is offered.
    pub login: String,
    /// Whether auto-typing is enabled in settings. Shells should only offer the Type action when
    /// this is `true`.
    pub types: bool,
    /// Screen rectangle of the filled login fields (in browser screen coordinates), if reported.
    /// Shells can position the floating panel near this area, or fall back to the active input
    /// focus or pointer location when `None`.
    pub near: Option<ScreenBox>,
}

/// Returns `(item_name, totp_secret)` if the item exists, is not trashed, and has a valid TOTP
/// secret.
fn key_of(core: &Core, item: &str) -> Option<(String, String)> {
    let item = core.peek_item(item).ok().filter(|item| !item.trashed)?;
    let key = item.login.as_ref()?.totp.clone()?;
    totp::code(&key, unix_now()).ok()?;
    Some((item.name, key))
}

/// Reconciles pending TOTP code events from `core` with the current vault state and returns the
/// offer to display, if any. Called on every view refresh before settling auto-type state.
pub(super) fn settle(ui: &mut Ui, core: &Core, screen: Screen) -> Option<OfferedCode> {
    if let Some(offered) = core.take_code_offered() {
        ui.code_count += 1;
        ui.code = Some(CodeOffer {
            id: ui.code_count,
            item: offered.item,
            near: offered.near,
            made: Instant::now(),
        });
        // Only one floating prompt is active at a time; a new TOTP offer replaces auto-type.
        ui.typing = None;
    }
    if let Some(item) = core.take_code_given() {
        // The code was filled directly into a page, so dismiss the matching offer.
        ui.code.take_if(|offer| offer.item == item);
    }
    let offer = ui.code.as_ref()?;
    let found = (screen == Screen::Unlocked && offer.made.elapsed() < KEPT_FOR)
        .then(|| key_of(core, &offer.item))
        .flatten();
    let Some((login, _)) = found else {
        ui.code = None;
        return None;
    };
    Some(OfferedCode {
        offer: offer.id,
        login,
        types: core.settings().autotype,
        near: offer.near,
    })
}

impl App {
    /// Schedules a view refresh when the active TOTP offer expires so unused offers dismiss
    /// automatically.
    pub(super) fn forget_code_in_time(self: &Arc<Self>) {
        {
            let mut ui = self.ui();
            match ui.code.as_ref().map(|offer| offer.id) {
                Some(id) if ui.code_timed != id => ui.code_timed = id,
                _ => return,
            }
        }
        let app = Arc::downgrade(self);
        self.runtime.spawn(async move {
            tokio::time::sleep(KEPT_FOR).await;
            if let Some(app) = app.upgrade() {
                app.refresh();
            }
        });
    }

    /// Returns the item ID for an active, unexpired offer matching `offer`.
    fn offered(&self, offer: u64) -> Option<String> {
        let ui = self.ui();
        ui.code
            .as_ref()
            .filter(|kept| kept.id == offer && kept.made.elapsed() < KEPT_FOR)
            .map(|kept| kept.item.clone())
    }

    /// Returns the current TOTP code and remaining lifetime for an active offer. Shells call this
    /// again each time the code rotates while the offer remains visible.
    ///
    /// Like [`App::totp`], this does not count as vault activity and will not prevent auto-lock.
    pub fn offered_code(&self, offer: u64) -> Result<TotpCode> {
        let no = || Error::InvalidInput("no verification code is currently offered".into());
        let item = self.offered(offer).ok_or_else(no)?;
        let (_, key) = key_of(&self.core, &item).ok_or_else(no)?;
        let now = unix_now();
        Ok(TotpCode {
            code: totp::code(&key, now)?,
            seconds_left: totp::seconds_left(&key, now)?,
            period: totp::period(&key)?,
        })
    }

    /// Returns the keyboard shortcut for an offered code action: uses the same modifiers as
    /// [`App::typing_shortcut`] with `V` for [`CodeUse::Type`] and `C` for [`CodeUse::Copy`]
    /// (by default, Ctrl+Alt+V and Ctrl+Alt+C). Returns `None` if that key conflicts with the
    /// auto-type shortcut itself.
    pub fn code_shortcut(&self, to: CodeUse) -> Option<Shortcut> {
        let keys = self.typing_shortcut();
        match to {
            CodeUse::Type => keys.with_key('V'),
            CodeUse::Copy => keys.with_key('C'),
        }
    }

    /// Returns the current TOTP code for `offer` to be typed or copied, and dismisses the offer.
    ///
    /// Returns `None` if the offer ID does not match, the offer expired, the vault is locked, or
    /// `to` is [`CodeUse::Type`] while auto-type is disabled.
    ///
    /// For [`CodeUse::Type`], the shell types the code at the cursor in the foreground window
    /// (after confirming it is not the app itself). For [`CodeUse::Copy`], the shell places it on
    /// the clipboard using its standard secret-clearing behavior.
    pub fn take_code(&self, offer: u64, to: CodeUse) -> Option<Zeroizing<String>> {
        let item = self.offered(offer)?;
        if to == CodeUse::Type && !self.core.settings().autotype {
            return None;
        }
        let (_, key) = key_of(&self.core, &item)?;
        let code = totp::code(&key, unix_now()).ok()?;
        self.core.note_use();
        self.ui().code = None;
        self.refresh();
        Some(Zeroizing::new(code))
    }

    /// Dismisses the active TOTP code offer.
    pub fn dismiss_code(&self) {
        self.ui().code = None;
        self.refresh();
    }
}

#[cfg(test)]
mod tests {
    use tokio::runtime::Handle;

    use super::*;
    use crate::{
        FillWanted, ItemKind, NewItem, Paths, Setting, TypeTarget, TypingStage,
        testing::{CLASSIC, account_on_disk, items_on_disk},
    };

    /// Creates an app with an unlocked vault containing two logins with TOTP secrets and one
    /// without. Returns `(temp_dir, app, item_ids, master_password)`.
    async fn app() -> (tempfile::TempDir, Arc<App>, Vec<String>, String) {
        let directory = tempfile::tempdir().unwrap();
        let paths = Paths::in_dir(directory.path());
        let password = account_on_disk(CLASSIC, &paths);
        let login = |name: &str, key: Option<&str>| {
            let mut new = NewItem::named(ItemKind::Login, name);
            new.username = Some("somebody".into());
            new.password = Some("a password".into());
            new.totp = key.map(str::to_owned);
            new
        };
        let ids = items_on_disk(
            CLASSIC,
            &paths,
            &[
                login("With a code", Some("JBSWY3DPEHPK3PXP")),
                login("With another", Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")),
                login("Without one", None),
            ],
        );
        let core = Arc::new(Core::open(paths).unwrap());
        core.unlock(&password).await.unwrap();
        let app = App::new(core, Handle::current(), || {});
        (directory, app, ids, password)
    }

    /// Waits until the view's TOTP code offer satisfies `is_so`.
    async fn until(app: &App, what: &str, is_so: impl Fn(Option<&OfferedCode>) -> bool) {
        for _ in 0..2_000 {
            if is_so(app.view().code.as_ref()) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        panic!("the view never reflected {what}: {:?}", app.view().code);
    }

    fn is_a_code(text: &str) -> bool {
        text.len() == 6 && text.chars().all(|it| it.is_ascii_digit())
    }

    /// A build that may not type into other apps offers to copy a code but never to type it,
    /// even with Auto-Type on in the settings file.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_build_that_may_not_type_only_offers_to_copy_a_code() {
        let (_directory, app, ids, _) = app().await;
        app.set_setting(Setting::Autotype, 1);
        app.core.set_types_into_apps(false);
        app.core.note_filled(&ids[0], FillWanted::Password);
        until(&app, "that a code is offered", |code| code.is_some()).await;
        assert!(!app.view().code.as_ref().unwrap().types);
        assert_eq!(app.take_code(1, CodeUse::Type), None);
        assert!(
            app.take_code(1, CodeUse::Copy)
                .is_some_and(|code| is_a_code(&code))
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_login_that_was_filled_in_without_its_code_has_the_code_offered_until_it_is_used() {
        let (_directory, app, ids, _) = app().await;
        assert_eq!(app.view().code, None);
        // Auto-Type is on by default on Windows.
        app.set_setting(Setting::Autotype, 0);

        // Logins without a TOTP secret produce no offer; logins with one are offered by name.
        app.core.note_filled(&ids[2], FillWanted::Password);
        app.core.note_filled(&ids[0], FillWanted::Password);
        until(&app, "that a code is offered", |code| code.is_some()).await;
        let offered = app.view().code.clone().unwrap();
        assert_eq!(
            offered,
            OfferedCode {
                offer: 1,
                login: "With a code".into(),
                // Auto-Type is off, so typing the code is disabled.
                types: false,
                // System AutoFill does not report field screen coordinates.
                near: None,
            }
        );

        // The live code is only returned for the active offer ID.
        let shown = app.offered_code(1).unwrap();
        assert!(is_a_code(&shown.code), "{}", shown.code);
        assert!((1..=30).contains(&shown.seconds_left) && shown.period == 30);
        assert!(app.offered_code(2).is_err());
        assert!(app.offered_code(0).is_err());

        // Typing is refused while auto-type is disabled; once enabled, taking the code ends the
        // offer.
        assert_eq!(app.take_code(1, CodeUse::Type), None);
        assert_eq!(app.take_code(2, CodeUse::Copy), None);
        assert!(app.view().code.is_some());
        app.set_setting(Setting::Autotype, 1);
        assert!(app.view().code.as_ref().unwrap().types);
        let typed = app.take_code(1, CodeUse::Type).unwrap();
        assert!(is_a_code(&typed));
        assert_eq!(app.view().code, None);
        assert_eq!(app.take_code(1, CodeUse::Type), None);
        assert_eq!(app.take_code(1, CodeUse::Copy), None);
        assert!(app.offered_code(1).is_err());

        // Screen coordinates reported by the caller are passed through to the shell.
        let fields = ScreenBox {
            x: 700,
            y: 300,
            width: 220,
            height: 64,
        };
        app.core.offer_code(&ids[1], Some(fields));
        until(&app, "that another code is offered", |code| {
            code.is_some_and(|code| code.login == "With another")
        })
        .await;
        assert_eq!(app.view().code.as_ref().unwrap().near, Some(fields));
        app.dismiss_code();

        // Copying works even when auto-type is disabled, and ends the offer.
        app.set_setting(Setting::Autotype, 0);
        app.core.note_filled(&ids[0], FillWanted::Password);
        until(&app, "that it is offered again", |code| {
            code.is_some_and(|code| code.offer == 3)
        })
        .await;
        assert_eq!(app.view().code.as_ref().unwrap().near, None);
        let copied = app.take_code(3, CodeUse::Copy).unwrap();
        assert!(is_a_code(&copied));
        assert_eq!(app.view().code, None);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_shortcuts_for_a_code_are_the_keys_that_type_a_login_with_one_more() {
        let (_directory, app, _, _) = app().await;
        let keys = app.typing_shortcut();
        assert_eq!(
            app.code_shortcut(CodeUse::Type),
            Some(Shortcut { key: 'V', ..keys })
        );
        assert_eq!(
            app.code_shortcut(CodeUse::Copy),
            Some(Shortcut { key: 'C', ..keys })
        );
        // If the auto-type shortcut uses C or V, that colliding action gets no shortcut.
        app.set_typing_shortcut(Shortcut { key: 'C', ..keys });
        assert_eq!(app.code_shortcut(CodeUse::Copy), None);
        assert!(app.code_shortcut(CodeUse::Type).is_some());
        app.set_typing_shortcut(Shortcut { key: 'V', ..keys });
        assert_eq!(app.code_shortcut(CodeUse::Type), None);
        assert_eq!(
            app.code_shortcut(CodeUse::Copy),
            Some(Shortcut { key: 'C', ..keys })
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_offer_ends_by_itself_when_there_is_no_more_use_for_it() {
        let (_directory, app, ids, password) = app().await;
        let offer = |item: usize| app.core.note_filled(&ids[item], FillWanted::Password);
        let offered = |number: u64| {
            let app = app.clone();
            async move {
                until(&app, "that a code is offered", |code| {
                    code.is_some_and(|code| code.offer == number)
                })
                .await;
            }
        };
        let gone = || {
            let app = app.clone();
            async move { until(&app, "that no code is offered", |code| code.is_none()).await }
        };

        // Filling the code directly dismisses the matching offer.
        offer(0);
        offered(1).await;
        app.core.note_filled(&ids[0], FillWanted::Code);
        gone().await;
        // Filling a different login's code does not affect the current offer.
        offer(0);
        offered(2).await;
        app.core.note_filled(&ids[1], FillWanted::Code);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(app.view().code.as_ref().map(|code| code.offer), Some(2));

        // Offering another login's code replaces the previous offer.
        offer(1);
        offered(3).await;
        assert_eq!(app.view().code.as_ref().unwrap().login, "With another");
        assert!(app.offered_code(2).is_err());

        // Starting auto-type replaces the code offer, and a new code offer replaces auto-type.
        // (Auto-Type is already on by default on Windows, where its shortcut is not.)
        app.set_setting(Setting::Autotype, 1);
        app.set_setting(Setting::AutotypeByShortcut, 1);
        let request = app.type_into(TypeTarget {
            title: "Some window".into(),
            program: None,
            reachable: true,
        });
        assert_ne!(request, 0);
        assert_eq!(app.view().code, None);
        assert_eq!(
            app.view().typing.as_ref().map(|typing| typing.stage),
            Some(TypingStage::Choose)
        );
        offer(0);
        offered(4).await;
        assert_eq!(app.view().typing, None);

        // User dismissal clears the offer.
        app.dismiss_code();
        assert_eq!(app.view().code, None);
        assert!(app.offered_code(4).is_err());

        // Locking the vault clears the offer permanently (unlocking does not restore it).
        offer(0);
        offered(5).await;
        app.lock();
        gone().await;
        assert_eq!(app.take_code(5, CodeUse::Copy), None);
        app.core.unlock(&password).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(app.view().code, None);

        // Expired offers are rejected and cleared on refresh.
        offer(0);
        offered(6).await;
        app.ui().code.as_mut().unwrap().made = Instant::now()
            .checked_sub(KEPT_FOR + Duration::from_secs(1))
            .unwrap();
        assert_eq!(app.take_code(6, CodeUse::Copy), None);
        assert!(app.offered_code(6).is_err());
        app.refresh();
        assert_eq!(app.view().code, None);
    }
}
