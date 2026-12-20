//! FFI tests exercising the exported C ABI through raw pointers, callbacks, and edge-case inputs
//! (null pointers, invalid UTF-8, out-of-range indices).

use std::{
    ffi::{CStr, c_char},
    ptr,
    sync::{
        atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

use nw_agent::protocol::Reply;
use nw_core::{Paths, VaultState};

use nw_agent::{Client, protocol::Request};

use super::*;

/// Per-shell state stored behind the opaque `context` pointer.
#[derive(Default)]
struct Context {
    changes: Mutex<u64>,
    changed: Condvar,
    dispatched: AtomicUsize,
}

extern "C" fn on_change(context: *mut c_void) {
    // SAFETY: `context` is the `Context` that the test, or the queued call this runs in, holds.
    let context = unsafe { &*context.cast::<Context>() };
    *context.changes.lock().unwrap() += 1;
    context.changed.notify_all();
}

/// Simulates posting a callback to a UI thread by spawning a worker thread, matching the minimal
/// guarantees the core assumes about `dispatch`.
///
/// The queued task holds an `Arc<Context>` clone so it stays valid even if the test frees the
/// app before the queued callback runs.
extern "C" fn dispatch(
    context: *mut c_void,
    function: extern "C" fn(*mut c_void),
    argument: *mut c_void,
) {
    // SAFETY: `context` came from `Arc::as_ptr`, and the core calls this only before
    // `nw_app_free` returns, which is while the test still holds the `Arc`.
    let context = unsafe {
        Arc::increment_strong_count(context.cast::<Context>());
        Arc::from_raw(context.cast::<Context>())
    };
    context.dispatched.fetch_add(1, Ordering::SeqCst);
    let argument = argument as usize;
    thread::spawn(move || {
        function(argument as *mut c_void);
        drop(context);
    });
}

/// Test harness wrapping an `NwApp` instance with an isolated temporary data directory.
struct Shell {
    app: *mut NwApp,
    context: Arc<Context>,
    dir: tempfile::TempDir,
}

impl Shell {
    fn new(host_agent: bool) -> Self {
        Self::in_dir(tempfile::tempdir().unwrap(), host_agent)
    }

    /// Creates an app with an unlocked local test vault on disk (no server required).
    fn open(host_agent: bool) -> Self {
        Self::opened(host_agent).0
    }

    /// Same as `open`, also returning the master password for re-unlocking.
    fn opened(host_agent: bool) -> (Self, CString) {
        let dir = tempfile::tempdir().unwrap();
        let paths = nw_core::Paths::in_dir(dir.path());
        let password = nw_core::testing::account_on_disk(nw_core::testing::CLASSIC, &paths);
        let shell = Self::in_dir(dir, host_agent);
        let password = c(&password);
        shell.unlock(&password);
        (shell, password)
    }

    /// Unlocks the vault with `password` and waits until the unlocked screen settles.
    fn unlock(&self, password: &CStr) {
        // SAFETY: `self.app` is valid and `password` is NUL-terminated.
        unsafe { nw_app_unlock(self.app, password.as_ptr()) };
        self.until("unlocked vault", |snapshot| unsafe {
            nw_snapshot_screen(snapshot) == NwScreen::Unlocked
                && nw_snapshot_activity(snapshot) == NwActivity::Idle
        });
    }

    fn in_dir(dir: tempfile::TempDir, host_agent: bool) -> Self {
        let context = Arc::<Context>::default();
        let data_dir = text(dir.path().to_str().unwrap());
        let options = NwAppOptions {
            data_dir: data_dir.as_ptr(),
            host_agent,
            on_change: Some(on_change),
            dispatch: Some(dispatch),
            context: Arc::as_ptr(&context).cast_mut().cast(),
        };
        let mut error = ptr::null_mut();
        // SAFETY: the options are valid for the call, and `error` is writable.
        let app = unsafe { nw_app_new(&options, &mut error) };
        assert!(!app.is_null(), "{:?}", unsafe { str_from(error) });
        Self { app, context, dir }
    }

    /// Takes a snapshot, passes it to `read`, and frees it.
    fn read<T>(&self, read: impl FnOnce(*const NwSnapshot) -> T) -> T {
        // SAFETY: `self.app` is valid and the snapshot is freed before returning.
        unsafe {
            let snapshot = nw_app_snapshot(self.app);
            assert!(!snapshot.is_null());
            let result = read(snapshot);
            nw_snapshot_free(snapshot);
            result
        }
    }

    /// Fetches the active draft, passes it to `read`, and frees it.
    fn draft<T>(&self, read: impl FnOnce(*const NwDraft) -> T) -> T {
        // SAFETY: `self.app` is valid and the draft is freed before returning.
        unsafe {
            let draft = nw_app_draft(self.app);
            assert!(!draft.is_null(), "editor is not open");
            let result = read(draft);
            nw_draft_free(draft);
            result
        }
    }

    /// Returns the roles of all fields in the active draft in display order.
    fn draft_roles(&self) -> Vec<NwFieldRole> {
        self.draft(|draft| unsafe {
            (0..nw_draft_field_count(draft))
                .map(|index| nw_draft_field_role(draft, index))
                .collect()
        })
    }

    /// Returns the index of the last field with `role` in the active draft.
    fn last_field(&self, role: NwFieldRole) -> usize {
        self.draft_roles()
            .iter()
            .rposition(|&found| found == role)
            .expect("draft should contain a field with that role")
    }

    /// Returns all visible item names in list order.
    fn names(&self) -> Vec<String> {
        self.read(|snapshot| unsafe {
            (0..nw_snapshot_item_count(snapshot))
                .map(|index| string(nw_snapshot_item_name(snapshot, index)).unwrap())
                .collect()
        })
    }

    /// Selects the item with `name` from the current list.
    fn select(&self, name: &str) {
        let id = self.read(|snapshot| unsafe {
            (0..nw_snapshot_item_count(snapshot))
                .find(|&index| {
                    string(nw_snapshot_item_name(snapshot, index)).as_deref() == Some(name)
                })
                .map(|index| c(&string(nw_snapshot_item_id(snapshot, index)).unwrap()))
        });
        let id = id.unwrap_or_else(|| panic!("{name} is not in the list"));
        // SAFETY: `self.app` is valid and `id` is NUL-terminated.
        unsafe { nw_app_select(self.app, id.as_ptr()) };
    }

    /// Waits for background activity to return to idle and returns the resulting problem code.
    fn settled(&self, what: &str) -> NwProblem {
        self.until(what, |snapshot| unsafe {
            nw_snapshot_activity(snapshot) == NwActivity::Idle
        });
        self.read(|snapshot| unsafe { nw_snapshot_problem(snapshot) })
    }

    /// Waits on change notifications until a snapshot satisfies `wanted`.
    fn until(&self, what: &str, wanted: impl Fn(*const NwSnapshot) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut changes = self.context.changes.lock().unwrap();
        loop {
            if self.read(&wanted) {
                return;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "timed out waiting for {what}");
            changes = self.context.changed.wait_timeout(changes, left).unwrap().0;
        }
    }
}

impl Drop for Shell {
    fn drop(&mut self) {
        // SAFETY: `self.app` is valid and unused afterward. No new callbacks fire after
        // `nw_app_free` returns; queued tasks retain their own `Arc<Context>`.
        unsafe { nw_app_free(self.app) };
    }
}

/// Copies a borrowed C string returned by an accessor into a `String`, or `None` for null.
fn string(pointer: *const c_char) -> Option<String> {
    // SAFETY: Accessors return null or a NUL-terminated string valid for this call.
    unsafe { str_from(pointer) }.map(str::to_owned)
}

fn c(text_: &str) -> CString {
    text(text_)
}

/// Submits a login request (allowing unencrypted HTTP if the test server uses plain HTTP).
///
/// # Safety
///
/// `app` must be null or valid.
unsafe fn log_in(app: *const NwApp, server: &CString, email: &CString, password: &CString) {
    // SAFETY: the caller promises `app` is null or valid; the strings are NUL-terminated.
    unsafe {
        nw_app_set_login_server(app, server.as_ptr());
        nw_app_set_login_allows_unencrypted(app, true);
        nw_app_login(app, email.as_ptr(), password.as_ptr());
    }
}

#[test]
fn the_version_is_the_cores() {
    // SAFETY: `nw_version` returns a NUL-terminated string that lives for the whole process.
    let version = unsafe { CStr::from_ptr(nw_version()) };
    assert_eq!(version.to_str(), Ok(nw_core::VERSION));
}

#[test]
fn a_shell_can_ask_where_a_login_goes_by_default_and_whether_it_would_be_in_the_clear() {
    let unencrypted = |server: &str| {
        let server = c(server);
        // SAFETY: the argument is a NUL-terminated string that outlives the call.
        unsafe { nw_server_is_unencrypted(server.as_ptr()) }
    };
    // SAFETY: `nw_default_server` returns a NUL-terminated string that lives for the process.
    let default = unsafe { CStr::from_ptr(nw_default_server()) };
    assert_eq!(default.to_str(), Ok("https://vault.bitwarden.com"));
    assert!(!unencrypted(default.to_str().unwrap()));

    assert!(unencrypted("http://vault.example.com"));
    assert!(!unencrypted("https://vault.example.com"));
    // Loopback HTTP is local and not warned about.
    assert!(!unencrypted("http://127.0.0.1:8181"));
    // Invalid URLs don't trigger the HTTP warning; login rejects them directly.
    assert!(!unencrypted(""));
    assert!(!unencrypted("ftp://example.com"));
    // SAFETY: null is allowed.
    assert!(!unsafe { nw_server_is_unencrypted(ptr::null()) });
}

#[test]
fn a_new_app_is_logged_out_and_its_snapshot_can_be_read_in_full() {
    let shell = Shell::new(false);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::LoggedOut);
        assert_eq!(nw_snapshot_activity(snapshot), NwActivity::Idle);
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::None);
        assert!(nw_snapshot_problem_message(snapshot).is_null());
        assert!(nw_snapshot_problem_detail(snapshot).is_null());
        assert_eq!(nw_snapshot_status(snapshot), NwStatusLine::Nothing);
        assert_eq!(nw_snapshot_challenge(snapshot), NwChallenge::None);
        assert_eq!(nw_snapshot_two_factor_count(snapshot), 0);
        assert!(nw_snapshot_email(snapshot).is_null());
        assert!(nw_snapshot_server(snapshot).is_null());
        assert_eq!(nw_snapshot_last_sync(snapshot), -1);
        assert_eq!(string(nw_snapshot_search(snapshot)).as_deref(), Some(""));
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::All);
        assert_eq!(nw_snapshot_item_count(snapshot), 0);
        // With no vault open, the list does not report an empty-state placeholder.
        assert_eq!(nw_snapshot_items_empty(snapshot), NwEmptiness::No);
        assert!(!nw_snapshot_has_detail(snapshot));
        assert!(nw_snapshot_detail_id(snapshot).is_null());
        assert_eq!(nw_snapshot_detail_field_count(snapshot), 0);
        assert!(!nw_snapshot_detail_trashed(snapshot));
        // Read-only and no active editor while logged out.
        assert!(!nw_snapshot_can_change(snapshot));
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::None);
        assert_eq!(nw_snapshot_draft_revision(snapshot), 0);
        assert!(!nw_snapshot_draft_changed(snapshot));
        assert!(!nw_snapshot_draft_can_save(snapshot));
        // Out-of-range indices return safe defaults.
        assert!(nw_snapshot_item_id(snapshot, 0).is_null());
        assert!(nw_snapshot_item_name(snapshot, 7).is_null());
        assert_eq!(nw_snapshot_item_kind(snapshot, 7), NwItemKind::Other);
        assert!(!nw_snapshot_item_favorite(snapshot, 7));
        assert!(nw_snapshot_detail_field_value(snapshot, 3).is_null());
        assert_eq!(
            nw_snapshot_two_factor_provider(snapshot, 0),
            NwTwoFactorProvider::Other
        );
    });
    // Secret accessors return null while logged out.
    let id = c("some-id");
    unsafe {
        assert!(nw_app_reveal(shell.app, id.as_ptr(), 0).is_null());
        assert!(nw_app_totp(shell.app, id.as_ptr(), ptr::null_mut(), ptr::null_mut()).is_null());
        assert!(nw_app_draft(shell.app).is_null());
        // Settings return defaults even while logged out.
        assert_eq!(nw_app_clear_clipboard_seconds(shell.app), 90);
    }
}

/// Wrapper opening the editor for a new login with a single `NwApp` parameter.
unsafe extern "C" fn new_login(app: *const NwApp) {
    // SAFETY: the caller promises `app` is null or valid.
    unsafe { nw_app_new_item(app, NwItemKind::Login as u32) };
}

#[test]
fn with_no_vault_open_there_is_nothing_to_edit_and_asking_says_so() {
    let shell = Shell::new(false);
    let problem = |command: unsafe extern "C" fn(*const NwApp)| {
        // SAFETY: the app is valid.
        unsafe { command(shell.app) };
        shell.read(|snapshot| unsafe {
            assert_eq!(nw_snapshot_editing(snapshot), NwEditing::None);
            assert_eq!(nw_snapshot_activity(snapshot), NwActivity::Idle);
            nw_snapshot_problem(snapshot)
        })
    };
    assert_eq!(problem(new_login), NwProblem::NotLoggedIn);
    assert_eq!(problem(nw_app_edit_selected), NwProblem::NotLoggedIn);
    assert_eq!(problem(nw_app_save), NwProblem::InvalidInput);
    assert_eq!(problem(nw_app_trash_selected), NwProblem::InvalidInput);
    assert_eq!(problem(nw_app_restore_selected), NwProblem::InvalidInput);
    assert_eq!(problem(nw_app_delete_selected), NwProblem::InvalidInput);

    // Draft mutations are ignored when the editor is closed.
    let text = c("text");
    unsafe {
        nw_app_draft_set_name(shell.app, text.as_ptr());
        nw_app_draft_set_value(shell.app, 0, text.as_ptr());
        nw_app_draft_set_label(shell.app, 0, text.as_ptr());
        nw_app_draft_set_concealed(shell.app, 0, true);
        nw_app_draft_add_field(shell.app, NwFieldRole::Uri as u32);
        nw_app_draft_remove_field(shell.app, 0);
        nw_app_draft_set_folder(shell.app, text.as_ptr());
        nw_app_draft_set_favorite(shell.app, true);
        nw_app_draft_generate_password(shell.app);
        nw_app_cancel_edit(shell.app);
        assert!(nw_app_draft(shell.app).is_null());
        // Invalid scope discriminants are ignored.
        nw_app_set_scope(shell.app, NwScope::Trash as u32);
        nw_app_set_scope(shell.app, 99);
    }
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::None);
        assert_eq!(nw_snapshot_draft_revision(snapshot), 0);
        // Scope stays All when no vault is open.
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::All);
    });
}

#[test]
fn null_arguments_are_answered_with_nulls_and_zeros() {
    let nothing: *const NwApp = ptr::null();
    let no_snapshot: *const NwSnapshot = ptr::null();
    unsafe {
        nw_app_free(ptr::null_mut());
        nw_snapshot_free(ptr::null_mut());
        nw_string_free(ptr::null_mut());
        assert!(nw_app_snapshot(nothing).is_null());
        nw_app_set_login_server(nothing, ptr::null());
        nw_app_set_login_allows_unencrypted(nothing, true);
        nw_app_login(nothing, ptr::null(), ptr::null());
        nw_app_choose_two_factor(nothing, 0);
        nw_app_request_email_code(nothing);
        nw_app_answer_code(nothing, ptr::null());
        nw_app_cancel_login(nothing);
        nw_app_unlock(nothing, ptr::null());
        nw_app_lock(nothing);
        nw_app_logout(nothing);
        nw_app_answer_confirm(nothing, true);
        nw_app_sync(nothing);
        nw_app_set_search(nothing, ptr::null());
        nw_app_select(nothing, ptr::null());
        assert!(nw_app_reveal(nothing, ptr::null(), 0).is_null());
        assert!(nw_app_totp(nothing, ptr::null(), ptr::null_mut(), ptr::null_mut()).is_null());
        nw_app_set_scope(nothing, 0);
        nw_app_set_favorite(nothing, true);
        nw_app_trash_selected(nothing);
        nw_app_restore_selected(nothing);
        nw_app_delete_selected(nothing);
        nw_app_new_item(nothing, NwItemKind::Login as u32);
        nw_app_edit_selected(nothing);
        nw_app_save(nothing);
        nw_app_cancel_edit(nothing);
        nw_app_draft_set_name(nothing, ptr::null());
        nw_app_draft_set_value(nothing, 0, ptr::null());
        nw_app_draft_set_label(nothing, 0, ptr::null());
        nw_app_draft_set_concealed(nothing, 0, true);
        nw_app_draft_add_field(nothing, 0);
        nw_app_draft_remove_field(nothing, 0);
        nw_app_draft_set_folder(nothing, ptr::null());
        nw_app_draft_set_favorite(nothing, true);
        nw_app_draft_generate_password(nothing);
        nw_app_draft_scan_totp(nothing, ptr::null());
        assert_eq!(nw_app_clear_clipboard_seconds(nothing), 0);
        assert!(nw_app_draft(nothing).is_null());

        let no_draft: *const NwDraft = ptr::null();
        nw_draft_free(ptr::null_mut());
        assert!(!nw_draft_field_scans(no_draft, 0));
        assert_eq!(nw_draft_kind(no_draft), NwItemKind::Other);
        assert!(nw_draft_name(no_draft).is_null());
        assert!(nw_draft_folder(no_draft).is_null());
        assert!(!nw_draft_favorite(no_draft));
        assert_eq!(nw_draft_folder_count(no_draft), 0);
        assert!(nw_draft_folder_name(no_draft, 0).is_null());
        assert!(!nw_draft_can_add(no_draft, NwFieldRole::Custom as u32));
        assert_eq!(nw_draft_field_count(no_draft), 0);
        assert_eq!(nw_draft_field_role(no_draft, 0), NwFieldRole::Custom);
        assert!(nw_draft_field_label(no_draft, 0).is_null());
        assert!(nw_draft_field_value(no_draft, 0).is_null());
        assert!(!nw_draft_field_concealed(no_draft, 0));
        assert!(!nw_draft_field_can_remove(no_draft, 0));

        assert_eq!(nw_snapshot_scope(no_snapshot), NwScope::All);
        assert!(!nw_snapshot_can_change(no_snapshot));
        assert_eq!(nw_snapshot_editing(no_snapshot), NwEditing::None);
        assert_eq!(nw_snapshot_draft_revision(no_snapshot), 0);
        assert!(!nw_snapshot_draft_changed(no_snapshot));
        assert!(!nw_snapshot_draft_can_save(no_snapshot));
        assert!(!nw_snapshot_detail_trashed(no_snapshot));

        assert_eq!(nw_snapshot_revision(no_snapshot), 0);
        assert_eq!(nw_snapshot_screen(no_snapshot), NwScreen::LoggedOut);
        assert_eq!(nw_snapshot_item_count(no_snapshot), 0);
        assert!(nw_snapshot_search(no_snapshot).is_null());
        assert!(nw_snapshot_item_id(no_snapshot, 0).is_null());
        assert!(!nw_snapshot_has_detail(no_snapshot));
        assert!(!nw_snapshot_detail_field_concealed(no_snapshot, 0));
    }

    // A live app safely ignores null strings and invalid UTF-8 as well.
    let shell = Shell::new(false);
    let not_utf8: [u8; 3] = [0xff, 0xfe, 0];
    unsafe {
        nw_app_unlock(shell.app, ptr::null());
        nw_app_answer_code(shell.app, ptr::null());
        nw_app_set_login_server(shell.app, ptr::null());
        nw_app_set_login_server(shell.app, not_utf8.as_ptr().cast());
        nw_app_set_search(shell.app, ptr::null());
        nw_app_set_search(shell.app, not_utf8.as_ptr().cast());
        nw_app_select(shell.app, ptr::null());
        assert!(nw_app_reveal(shell.app, ptr::null(), 0).is_null());
    }
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::LoggedOut);
        assert_eq!(string(nw_snapshot_search(snapshot)).as_deref(), Some(""));
    });
}

#[test]
fn a_command_returns_at_once_and_its_failure_arrives_as_an_announced_change() {
    let shell = Shell::new(false);
    // Login form state lives in the core and defaults to Bitwarden's hosted server.
    let form = || {
        shell.read(|snapshot| unsafe {
            (
                string(nw_snapshot_login_server(snapshot)).unwrap(),
                nw_snapshot_login_warns_unencrypted(snapshot),
                nw_snapshot_login_allows_unencrypted(snapshot),
            )
        })
    };
    let default = string(nw_default_server()).unwrap();
    assert_eq!(form(), (default, false, false));
    let (plain, other) = (c("http://vault.example"), c("https://vault.example"));
    unsafe {
        // Opting in to unencrypted HTTP has no effect when the URL is already HTTPS.
        nw_app_set_login_allows_unencrypted(shell.app, true);
        nw_app_set_login_server(shell.app, plain.as_ptr());
    }
    assert_eq!(form(), ("http://vault.example".to_owned(), true, false));
    unsafe { nw_app_set_login_allows_unencrypted(shell.app, true) };
    assert_eq!(form(), ("http://vault.example".to_owned(), true, true));
    // Changing the server URL resets the unencrypted opt-in.
    unsafe { nw_app_set_login_server(shell.app, other.as_ptr()) };
    assert_eq!(form(), ("https://vault.example".to_owned(), false, false));
    unsafe { nw_app_set_login_server(shell.app, plain.as_ptr()) };
    assert_eq!(form(), ("http://vault.example".to_owned(), true, false));
    // No two-factor methods or code input when no challenge is active.
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_two_factor_chosen(snapshot), 0);
        assert!(!nw_snapshot_login_offers_methods(snapshot));
        assert!(!nw_snapshot_login_offers_email_code(snapshot));
        assert!(!nw_snapshot_login_takes_code(snapshot));
    });
    let nobody: *const NwSnapshot = ptr::null();
    unsafe {
        assert!(nw_snapshot_login_server(nobody).is_null());
        assert!(!nw_snapshot_login_warns_unencrypted(nobody));
        assert!(!nw_snapshot_login_allows_unencrypted(nobody));
        assert_eq!(nw_snapshot_two_factor_chosen(nobody), 0);
        assert!(!nw_snapshot_login_offers_methods(nobody));
        assert!(!nw_snapshot_login_offers_email_code(nobody));
        assert!(!nw_snapshot_login_takes_code(nobody));
    }

    let before = shell.read(|snapshot| unsafe { nw_snapshot_revision(snapshot) });
    // Port 9 is unreachable, so login fails without needing a server.
    let (server, email, password) = (c("http://127.0.0.1:9"), c("nobody@example.com"), c("x"));
    let started = Instant::now();
    unsafe { log_in(shell.app, &server, &email, &password) };
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "commands must not block"
    );

    shell.until("network problem", |snapshot| unsafe {
        nw_snapshot_problem(snapshot) == NwProblem::Network
            && nw_snapshot_activity(snapshot) == NwActivity::Idle
    });
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::LoggedOut);
        assert!(nw_snapshot_revision(snapshot) > before);
        let message = string(nw_snapshot_problem_message(snapshot)).unwrap();
        assert!(message.contains("could not reach the server"), "{message}");
        // Network errors include diagnostic detail alongside the problem code.
        assert_eq!(
            string(nw_snapshot_problem_detail(snapshot)).as_deref(),
            Some(message.as_str())
        );
        // When idle after a failure, the status line reports the problem.
        assert_eq!(nw_snapshot_status(snapshot), NwStatusLine::Problem);
    });
    // Notifications went through the shell's dispatcher rather than calling `on_change` directly.
    assert!(shell.context.dispatched.load(Ordering::SeqCst) > 0);
    assert!(*shell.context.changes.lock().unwrap() > 0);

    // An empty email address fails input validation.
    let empty = c("");
    unsafe { log_in(shell.app, &server, &empty, &password) };
    shell.until("invalid input problem", |snapshot| unsafe {
        nw_snapshot_problem(snapshot) == NwProblem::InvalidInput
    });
}

#[test]
fn an_app_that_cannot_open_its_directory_says_why() {
    // Place a regular file where the data directory parent should be.
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("not-a-directory");
    std::fs::write(&file, "x").unwrap();
    let data_dir = c(file.join("inside").to_str().unwrap());
    let options = NwAppOptions {
        data_dir: data_dir.as_ptr(),
        host_agent: false,
        on_change: None,
        dispatch: None,
        context: ptr::null_mut(),
    };
    let mut error = ptr::null_mut();
    unsafe {
        assert!(nw_app_new(&options, &mut error).is_null());
        let message = string(error).expect("expected an error message");
        // Error message includes the failing path regardless of OS error text.
        assert!(message.contains("not-a-directory"), "{message}");
        nw_string_free(error);
        // Passing null for `error` is also allowed.
        assert!(nw_app_new(&options, ptr::null_mut()).is_null());
    }
}

/// Callback harness that blocks inside `on_change` until released by the test.
struct Slow {
    calls: AtomicUsize,
    entered: Mutex<mpsc::Sender<()>>,
    release: Mutex<mpsc::Receiver<()>>,
}

extern "C" fn slow_on_change(context: *mut c_void) {
    // SAFETY: `context` points to the `Slow` owned by the test until it finishes.
    let slow = unsafe { &*context.cast::<Slow>() };
    slow.calls.fetch_add(1, Ordering::SeqCst);
    let _ = slow.entered.lock().unwrap().send(());
    // Returns immediately once the sender is dropped so unexpected extra calls fail fast.
    let _ = slow.release.lock().unwrap().recv();
}

#[test]
fn freeing_waits_for_a_call_under_way_and_nothing_is_announced_afterwards() {
    let (entered, has_entered) = mpsc::channel();
    let (release, released) = mpsc::channel();
    let slow = Slow {
        calls: AtomicUsize::new(0),
        entered: Mutex::new(entered),
        release: Mutex::new(released),
    };
    let hooks = Arc::new(Hooks {
        on_change: Some(slow_on_change),
        dispatch: None,
        context: (&raw const slow).cast_mut().cast(),
        calls: Mutex::default(),
        returned: Condvar::new(),
    });

    // Core thread is mid-callback...
    let announcer = thread::spawn({
        let hooks = hooks.clone();
        move || hooks.changed()
    });
    has_entered.recv_timeout(Duration::from_secs(10)).unwrap();

    // ...when the shell frees the app. `close()` must block until the callback returns so the
    // shell can safely release its context afterward.
    let closed = Arc::new(AtomicBool::new(false));
    let closer = thread::spawn({
        let (hooks, closed) = (hooks.clone(), closed.clone());
        move || {
            hooks.close();
            closed.store(true, Ordering::SeqCst);
        }
    });
    thread::sleep(Duration::from_millis(100));
    assert!(
        !closed.load(Ordering::SeqCst),
        "close() did not wait for in-flight callback"
    );

    release.send(()).unwrap();
    drop(release);
    closer.join().unwrap();
    announcer.join().unwrap();
    assert!(closed.load(Ordering::SeqCst));

    // No further callbacks fire after `close()`.
    hooks.changed();
    assert_eq!(slow.calls.load(Ordering::SeqCst), 1);
}

/// Test callback that frees the `NwApp` from inside `on_change`.
struct Impatient {
    app: AtomicPtr<NwApp>,
    calls: AtomicUsize,
    /// If set, skip freeing when invoked on this thread.
    not_on: Option<thread::ThreadId>,
}

extern "C" fn impatient_on_change(context: *mut c_void) {
    // SAFETY: `context` points to the `Impatient` owned by the test.
    let impatient = unsafe { &*context.cast::<Impatient>() };
    impatient.calls.fetch_add(1, Ordering::SeqCst);
    if impatient.not_on == Some(thread::current().id()) {
        return;
    }
    let app = impatient.app.swap(ptr::null_mut(), Ordering::SeqCst);
    // SAFETY: Atomically swapped out so the app is freed at most once.
    unsafe { nw_app_free(app) };
}

/// Creates an app that invokes `impatient_on_change` synchronously (without a dispatcher).
fn impatient_app(impatient: &Impatient, dir: &tempfile::TempDir) -> *mut NwApp {
    let data_dir = c(dir.path().to_str().unwrap());
    let options = NwAppOptions {
        data_dir: data_dir.as_ptr(),
        host_agent: false,
        on_change: Some(impatient_on_change),
        dispatch: None,
        context: (&raw const *impatient).cast_mut().cast(),
    };
    // SAFETY: `options` is valid for the duration of the call.
    let app = unsafe { nw_app_new(&options, ptr::null_mut()) };
    assert!(!app.is_null());
    impatient.app.store(app, Ordering::SeqCst);
    app
}

#[test]
fn an_app_can_be_freed_from_inside_the_callback_a_command_runs() {
    let dir = tempfile::tempdir().unwrap();
    let impatient = Impatient {
        app: AtomicPtr::new(ptr::null_mut()),
        calls: AtomicUsize::new(0),
        not_on: None,
    };
    let app = impatient_app(&impatient, &dir);

    // Without a dispatcher, `on_change` runs synchronously on this thread and frees `app`
    // before `nw_app_set_search` returns.
    let search = c("anything");
    unsafe { nw_app_set_search(app, search.as_ptr()) };

    assert!(impatient.app.load(Ordering::SeqCst).is_null());
    assert_eq!(impatient.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn an_app_can_be_freed_from_inside_a_callback_on_one_of_the_cores_threads() {
    let dir = tempfile::tempdir().unwrap();
    let impatient = Impatient {
        app: AtomicPtr::new(ptr::null_mut()),
        calls: AtomicUsize::new(0),
        not_on: Some(thread::current().id()),
    };
    let app = impatient_app(&impatient, &dir);

    // Initial logging-in callback runs on this thread (skipped); failure arrives on a core
    // worker thread, which frees the app from inside the callback.
    let (server, email, password) = (c("http://127.0.0.1:9"), c("nobody@example.com"), c("x"));
    unsafe { log_in(app, &server, &email, &password) };

    let deadline = Instant::now() + Duration::from_secs(30);
    while !impatient.app.load(Ordering::SeqCst).is_null() {
        assert!(
            Instant::now() < deadline,
            "login failure was never announced"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let calls = impatient.calls.load(Ordering::SeqCst);
    assert!(calls >= 2, "{calls}");
    // No callbacks fire after the app is freed.
    thread::sleep(Duration::from_millis(200));
    assert_eq!(impatient.calls.load(Ordering::SeqCst), calls);
}

#[test]
fn an_app_that_hosts_the_agent_answers_the_command_line() {
    let shell = Shell::new(true);
    let mut client = command_line(&shell);
    assert_eq!(state_seen_by(&mut client), VaultState::LoggedOut);
}

/// Connects to the app's local agent socket just like the `nw` CLI does.
fn command_line(shell: &Shell) -> Client {
    let paths = Paths::in_dir(shell.dir.path());
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match Client::connect(&paths) {
            Ok(client) => {
                assert!(client.is_compatible());
                return client;
            }
            Err(error) => {
                assert!(
                    Instant::now() < deadline,
                    "agent never started listening: {error}"
                );
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

fn state_seen_by(client: &mut Client) -> VaultState {
    let Reply::Status(status) = client.call(Request::Status).unwrap() else {
        panic!("expected a Status reply");
    };
    status.state
}

/// GUI apps must remain responsive to OS termination signals. The standalone agent installs
/// `SIGTERM`/`SIGINT` handlers for graceful shutdown, which must never happen when embedded
/// inside a GUI process.
#[cfg(unix)]
#[test]
fn an_app_that_hosts_the_agent_leaves_the_signals_of_its_process_alone() {
    let shell = Shell::new(true);
    // Once a client connects, agent startup is complete.
    drop(command_line(&shell));
    for signal in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: Passing null for `act` only queries the current disposition.
        let current = unsafe {
            let mut current: libc::sigaction = std::mem::zeroed();
            assert_eq!(libc::sigaction(signal, ptr::null(), &mut current), 0);
            current
        };
        assert_eq!(
            current.sa_sigaction,
            libc::SIG_DFL,
            "signal {signal} handler was overwritten"
        );
    }
}

#[test]
#[ignore = "needs NW_TEST_SERVER"]
fn the_whole_first_slice_through_the_c_abi() {
    use nw_testkit::{LoginSpec, TestAccount, TestKdf};

    let server = nw_testkit::server().expect("set NW_TEST_SERVER to the address of a test server");
    let setup = tokio::runtime::Runtime::new().unwrap();
    let account = setup.block_on(async {
        let account = TestAccount::register(&server, TestKdf::Pbkdf2).await;
        account
            .create_login(&LoginSpec {
                name: "GitHub",
                username: Some("octocat"),
                password: Some("hunter2"),
                totp: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
                uris: &["https://github.com/login"],
                fields: &[("PIN", "1234", true)],
                ..LoginSpec::default()
            })
            .await;
        account
            .create_login(&LoginSpec {
                name: "Bank",
                username: Some("me"),
                ..LoginSpec::default()
            })
            .await;
        account
    });

    let shell = Shell::new(true);
    let (address, email, password) = (c(&account.server), c(&account.email), c(&account.password));
    unsafe { log_in(shell.app, &address, &email, &password) };
    shell.until("the unlocked vault", |snapshot| unsafe {
        nw_snapshot_screen(snapshot) == NwScreen::Unlocked
            && nw_snapshot_activity(snapshot) == NwActivity::Idle
    });

    // The list.
    let github = shell.read(|snapshot| unsafe {
        assert_eq!(
            string(nw_snapshot_email(snapshot)).as_deref(),
            Some(account.email.as_str())
        );
        assert!(nw_snapshot_last_sync(snapshot) > 0);
        assert_eq!(nw_snapshot_status(snapshot), NwStatusLine::Synced);
        assert_eq!(nw_snapshot_item_count(snapshot), 2);
        assert_eq!(
            string(nw_snapshot_item_name(snapshot, 0)).as_deref(),
            Some("Bank")
        );
        assert_eq!(
            string(nw_snapshot_item_name(snapshot, 1)).as_deref(),
            Some("GitHub")
        );
        assert_eq!(
            string(nw_snapshot_item_subtitle(snapshot, 1)).as_deref(),
            Some("octocat")
        );
        assert_eq!(nw_snapshot_item_kind(snapshot, 1), NwItemKind::Login);
        string(nw_snapshot_item_id(snapshot, 1)).unwrap()
    });

    // Searching.
    let needle = c("bank");
    unsafe { nw_app_set_search(shell.app, needle.as_ptr()) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_item_count(snapshot), 1);
        assert_eq!(
            string(nw_snapshot_search(snapshot)).as_deref(),
            Some("bank")
        );
    });
    // Empty-state reason distinguishes between no search matches and an empty scope.
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_items_empty(snapshot), NwEmptiness::No);
    });
    let nothing_like_it = c("  no such thing anywhere ");
    unsafe { nw_app_set_search(shell.app, nothing_like_it.as_ptr()) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_item_count(snapshot), 0);
        assert_eq!(nw_snapshot_items_empty(snapshot), NwEmptiness::NothingFound);
    });
    let only_spaces = c("   ");
    unsafe {
        nw_app_set_search(shell.app, only_spaces.as_ptr());
        nw_app_set_scope(shell.app, NwScope::Trash as u32);
    }
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_item_count(snapshot), 0);
        assert_eq!(nw_snapshot_items_empty(snapshot), NwEmptiness::NothingThere);
    });
    unsafe {
        nw_app_set_scope(shell.app, NwScope::All as u32);
        assert_eq!(nw_snapshot_items_empty(ptr::null()), NwEmptiness::No);
    }
    unsafe { nw_app_set_search(shell.app, ptr::null()) };

    // Selecting and deselecting toggles the Deselect command (used for Escape).
    let id = c(&github);
    shell.read(|snapshot| unsafe {
        assert!(!nw_snapshot_can(snapshot, NwCommand::Deselect as u32));
    });
    unsafe { nw_app_select(shell.app, id.as_ptr()) };
    shell.read(|snapshot| unsafe {
        assert!(nw_snapshot_has_detail(snapshot));
        assert!(nw_snapshot_can(snapshot, NwCommand::Deselect as u32));
    });
    unsafe { nw_app_select(shell.app, ptr::null()) };
    shell.read(|snapshot| unsafe {
        assert!(!nw_snapshot_has_detail(snapshot));
        assert!(nw_snapshot_detail_id(snapshot).is_null());
        assert!(!nw_snapshot_can(snapshot, NwCommand::Deselect as u32));
    });

    // The detail of one item, and its secrets on request.
    unsafe { nw_app_select(shell.app, id.as_ptr()) };
    shell.read(|snapshot| unsafe {
        assert!(nw_snapshot_has_detail(snapshot));
        assert_eq!(
            string(nw_snapshot_detail_name(snapshot)).as_deref(),
            Some("GitHub")
        );
        assert_eq!(nw_snapshot_detail_field_count(snapshot), 5);
        assert_eq!(
            nw_snapshot_detail_field_role(snapshot, 0),
            NwFieldRole::Username
        );
        assert_eq!(
            string(nw_snapshot_detail_field_value(snapshot, 0)).as_deref(),
            Some("octocat")
        );
        assert_eq!(
            nw_snapshot_detail_field_role(snapshot, 1),
            NwFieldRole::Password
        );
        assert!(nw_snapshot_detail_field_concealed(snapshot, 1));
        assert!(
            nw_snapshot_detail_field_value(snapshot, 1).is_null(),
            "no secret in a snapshot"
        );
        assert_eq!(
            nw_snapshot_detail_field_role(snapshot, 2),
            NwFieldRole::Totp
        );
        assert_eq!(nw_snapshot_detail_field_role(snapshot, 3), NwFieldRole::Uri);
        // Value kind, copyability, and openable URL are exposed per field.
        assert_eq!(
            nw_snapshot_detail_field_kind(snapshot, 0),
            NwValueKind::Text
        );
        assert!(nw_snapshot_detail_field_copies(snapshot, 0));
        assert!(nw_snapshot_detail_field_opens(snapshot, 0).is_null());
        let address = string(nw_snapshot_detail_field_value(snapshot, 3)).unwrap();
        assert_eq!(
            string(nw_snapshot_detail_field_opens(snapshot, 3)),
            Some(address)
        );
        assert!(nw_snapshot_detail_field_opens(snapshot, 99).is_null());
        assert!(!nw_snapshot_detail_field_copies(snapshot, 99));
        // Copy commands map to their corresponding detail field indices.
        let about = |command: NwCommand| nw_snapshot_detail_command_field(snapshot, command as u32);
        assert_eq!(about(NwCommand::CopyUsername), 0);
        assert_eq!(about(NwCommand::CopyPassword), 1);
        assert_eq!(about(NwCommand::CopySendLink), usize::MAX);
        assert_eq!(about(NwCommand::Sync), usize::MAX);
        assert_eq!(nw_snapshot_detail_command_field(snapshot, 999), usize::MAX);
        assert_eq!(
            nw_snapshot_detail_command_field(ptr::null(), NwCommand::CopyUsername as u32),
            usize::MAX
        );
        assert_eq!(
            nw_snapshot_detail_field_role(snapshot, 4),
            NwFieldRole::Custom
        );
        assert_eq!(
            string(nw_snapshot_detail_field_label(snapshot, 4)).as_deref(),
            Some("PIN")
        );
        assert!(nw_snapshot_detail_field_value(snapshot, 4).is_null());
    });
    unsafe {
        let revealed = nw_app_reveal(shell.app, id.as_ptr(), 1);
        assert_eq!(string(revealed).as_deref(), Some("hunter2"));
        nw_string_free(revealed);
        let (mut seconds_left, mut period) = (0u32, 0u32);
        let code = nw_app_totp(shell.app, id.as_ptr(), &mut seconds_left, &mut period);
        assert_eq!(string(code).unwrap().len(), 6);
        assert!((1..=30).contains(&seconds_left));
        // TOTP period is returned explicitly so shells don't hardcode 30s.
        assert_eq!(period, 30);
        nw_string_free(code);
        assert!(nw_app_reveal(shell.app, id.as_ptr(), 99).is_null());
    }
    // Character classification for password highlighting.
    assert_eq!(nw_character_kind('a' as u32), NwCharacterKind::Letter);
    assert_eq!(nw_character_kind('7' as u32), NwCharacterKind::Digit);
    assert_eq!(nw_character_kind('!' as u32), NwCharacterKind::Other);
    assert_eq!(nw_character_kind(0xD800), NwCharacterKind::Other);

    // Locking, wrong password, and unlocking again.
    unsafe { nw_app_lock(shell.app) };
    shell.until("lock screen", |snapshot| unsafe {
        nw_snapshot_screen(snapshot) == NwScreen::Locked
    });
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_item_count(snapshot), 0);
        assert!(!nw_snapshot_has_detail(snapshot));
    });
    unsafe { assert!(nw_app_reveal(shell.app, id.as_ptr(), 1).is_null()) };
    let wrong = c("not the password");
    unsafe { nw_app_unlock(shell.app, wrong.as_ptr()) };
    shell.until("wrong-password problem", |snapshot| unsafe {
        nw_snapshot_problem(snapshot) == NwProblem::WrongPassword
    });
    // WrongPassword is self-explanatory, so `problem_detail` is null.
    shell.read(|snapshot| unsafe {
        assert!(!nw_snapshot_problem_message(snapshot).is_null());
        assert!(nw_snapshot_problem_detail(snapshot).is_null());
    });
    unsafe { nw_app_unlock(shell.app, password.as_ptr()) };
    shell.until("unlocked vault again", |snapshot| unsafe {
        nw_snapshot_screen(snapshot) == NwScreen::Unlocked
            && nw_snapshot_problem(snapshot) == NwProblem::None
    });

    // The CLI shares the unlocked vault hosted by the app without prompting for a password...
    let mut client = command_line(&shell);
    assert_eq!(state_seen_by(&mut client), VaultState::Unlocked);
    let Reply::Items(items) = client
        .call(Request::List {
            trash: true,
            address: None,
        })
        .unwrap()
    else {
        panic!("expected Items reply");
    };
    assert_eq!(items.len(), 2);
    // ...and locking from the CLI immediately locks the app UI.
    client.call(Request::Lock).unwrap();
    shell.until("lock screen after CLI lock", |snapshot| unsafe {
        nw_snapshot_screen(snapshot) == NwScreen::Locked
    });
    assert_eq!(state_seen_by(&mut client), VaultState::Locked);
}

/// Logs a fresh shell in to a newly registered test account with two folders and one login.
fn logged_in_shell() -> (Shell, nw_testkit::TestAccount) {
    logged_in(Shell::new(false))
}

/// Logs `shell` in to a newly registered test account with two folders and one login.
fn logged_in(shell: Shell) -> (Shell, nw_testkit::TestAccount) {
    use nw_testkit::{LoginSpec, TestAccount, TestKdf};

    let server = nw_testkit::server().expect("set NW_TEST_SERVER to the address of a test server");
    let setup = tokio::runtime::Runtime::new().unwrap();
    let account = setup.block_on(async {
        let account = TestAccount::register(&server, TestKdf::Pbkdf2).await;
        account.create_folder("Work").await;
        account.create_folder("Personal").await;
        account
            .create_login(&LoginSpec {
                name: "GitHub",
                username: Some("octocat"),
                password: Some("hunter2"),
                totp: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
                uris: &["https://github.com/login", "https://gist.github.com"],
                notes: Some("A sample login."),
                fields: &[("Plan", "free", false), ("PIN", "1234", true)],
                ..LoginSpec::default()
            })
            .await;
        account
    });

    let (address, email, password) = (c(&account.server), c(&account.email), c(&account.password));
    unsafe { log_in(shell.app, &address, &email, &password) };
    shell.until("the unlocked vault", |snapshot| unsafe {
        nw_snapshot_screen(snapshot) == NwScreen::Unlocked
            && nw_snapshot_activity(snapshot) == NwActivity::Idle
    });
    (shell, account)
}

#[test]
#[ignore = "needs NW_TEST_SERVER"]
fn an_item_is_made_and_changed_through_the_c_abi() {
    let (shell, account) = logged_in_shell();
    let app = shell.app;
    let check = tokio::runtime::Runtime::new().unwrap();
    shell.read(|snapshot| unsafe {
        assert!(nw_snapshot_can_change(snapshot));
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::None);
    });

    // MARK: a new login

    unsafe { nw_app_new_item(app, NwItemKind::Login as u32) };
    let opened_at = shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::NewItem);
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::None);
        assert!(!nw_snapshot_draft_changed(snapshot));
        assert!(!nw_snapshot_draft_can_save(snapshot), "it has no name yet");
        nw_snapshot_draft_revision(snapshot)
    });
    assert!(opened_at > 0);
    shell.draft(|draft| unsafe {
        assert_eq!(nw_draft_kind(draft), NwItemKind::Login);
        assert_eq!(string(nw_draft_name(draft)).as_deref(), Some(""));
        assert!(nw_draft_folder(draft).is_null());
        assert!(!nw_draft_favorite(draft));
        // Available folders in alphabetical order.
        assert_eq!(nw_draft_folder_count(draft), 2);
        assert_eq!(
            string(nw_draft_folder_name(draft, 0)).as_deref(),
            Some("Personal")
        );
        assert_eq!(
            string(nw_draft_folder_name(draft, 1)).as_deref(),
            Some("Work")
        );
        assert!(nw_draft_folder_name(draft, 2).is_null());
        assert!(nw_draft_can_add(draft, NwFieldRole::Uri as u32));
        assert!(nw_draft_can_add(draft, NwFieldRole::Custom as u32));
        assert!(!nw_draft_can_add(draft, NwFieldRole::Password as u32));
        assert!(!nw_draft_can_add(draft, 9_999));
        // Out-of-range field indices.
        assert!(nw_draft_field_value(draft, 99).is_null());
        assert!(!nw_draft_field_can_remove(draft, 99));
    });
    assert_eq!(
        shell.draft_roles(),
        [
            NwFieldRole::Username,
            NwFieldRole::Password,
            NwFieldRole::Totp,
            NwFieldRole::Uri,
            NwFieldRole::Notes,
        ]
    );

    // Saving an invalid draft reports a problem and keeps the editor open.
    unsafe { nw_app_save(app) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::InvalidInput);
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::NewItem);
    });

    // User text edits do not increment `draft_revision`.
    let (name, username, address) = (c("Example"), c("someone"), c("https://example.com"));
    unsafe {
        nw_app_draft_set_name(app, name.as_ptr());
        nw_app_draft_set_value(app, 0, username.as_ptr());
        nw_app_draft_set_value(app, 3, address.as_ptr());
    }
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_draft_revision(snapshot), opened_at);
        assert!(nw_snapshot_draft_changed(snapshot));
        assert!(nw_snapshot_draft_can_save(snapshot));
    });

    // Generating a password increments `draft_revision` so the shell refreshes the field.
    unsafe { nw_app_draft_generate_password(app) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_draft_revision(snapshot), opened_at + 1);
    });
    let generated = shell.draft(|draft| unsafe {
        assert!(nw_draft_field_concealed(draft, 1));
        string(nw_draft_field_value(draft, 1)).unwrap()
    });
    assert_eq!(generated.len(), 20);

    // Added fields append after the last field of their role and increment `draft_revision`.
    unsafe {
        nw_app_draft_add_field(app, NwFieldRole::Uri as u32);
        nw_app_draft_add_field(app, NwFieldRole::Custom as u32);
        // Non-repeatable or unknown field roles are ignored.
        nw_app_draft_add_field(app, NwFieldRole::Password as u32);
        nw_app_draft_add_field(app, 9_999);
    }
    assert_eq!(
        shell.draft_roles(),
        [
            NwFieldRole::Username,
            NwFieldRole::Password,
            NwFieldRole::Totp,
            NwFieldRole::Uri,
            NwFieldRole::Uri,
            NwFieldRole::Custom,
            NwFieldRole::Notes,
        ]
    );
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_draft_revision(snapshot), opened_at + 3);
    });
    shell.draft(|draft| unsafe {
        let can_remove: Vec<bool> = (0..7)
            .map(|index| nw_draft_field_can_remove(draft, index))
            .collect();
        assert_eq!(can_remove, [false, false, false, true, true, true, false]);
    });
    let (label, pin, notes, folder) = (c("PIN"), c("4321"), c("Made in a test."), c("Work"));
    let no_such_folder = c("No such folder");
    unsafe {
        // Leave the second URI empty so it is omitted on save.
        nw_app_draft_set_label(app, 5, label.as_ptr());
        nw_app_draft_set_value(app, 5, pin.as_ptr());
        nw_app_draft_set_concealed(app, 5, true);
        nw_app_draft_set_value(app, 6, notes.as_ptr());
        nw_app_draft_set_folder(app, no_such_folder.as_ptr());
        nw_app_draft_set_folder(app, folder.as_ptr());
        nw_app_draft_set_favorite(app, true);
        // Built-in fields ignore `nw_app_draft_set_label`.
        nw_app_draft_set_label(app, 0, label.as_ptr());
    }
    shell.draft(|draft| unsafe {
        assert_eq!(string(nw_draft_name(draft)).as_deref(), Some("Example"));
        assert_eq!(string(nw_draft_folder(draft)).as_deref(), Some("Work"));
        assert!(nw_draft_favorite(draft));
        assert_eq!(string(nw_draft_field_label(draft, 0)).as_deref(), Some(""));
        assert_eq!(
            string(nw_draft_field_label(draft, 5)).as_deref(),
            Some("PIN")
        );
        assert_eq!(
            string(nw_draft_field_value(draft, 5)).as_deref(),
            Some("4321")
        );
        assert!(nw_draft_field_concealed(draft, 5));
    });

    // Scope changes and item mutations are ignored while the editor is open.
    unsafe {
        nw_app_set_scope(app, NwScope::Trash as u32);
        nw_app_trash_selected(app);
    }
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::All);
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::NewItem);
        assert_eq!(nw_snapshot_item_count(snapshot), 1);
    });

    unsafe { nw_app_save(app) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_activity(snapshot), NwActivity::Saving);
    });
    assert_eq!(shell.settled("login saved"), NwProblem::None);
    let example = shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::None);
        assert!(!nw_snapshot_draft_changed(snapshot));
        // The newly created login is selected automatically.
        assert_eq!(
            string(nw_snapshot_detail_name(snapshot)).as_deref(),
            Some("Example")
        );
        assert_eq!(
            string(nw_snapshot_detail_folder(snapshot)).as_deref(),
            Some("Work")
        );
        assert!(nw_snapshot_detail_favorite(snapshot));
        assert!(!nw_snapshot_detail_trashed(snapshot));
        // Username, password, one URI, custom field, and notes.
        assert_eq!(nw_snapshot_detail_field_count(snapshot), 5);
        assert!(nw_snapshot_detail_field_concealed(snapshot, 3));
        string(nw_snapshot_detail_id(snapshot)).unwrap()
    });
    assert_eq!(shell.names(), ["Example", "GitHub"]);
    assert!(unsafe { nw_app_draft(app) }.is_null());
    unsafe {
        let id = c(&example);
        let revealed = nw_app_reveal(app, id.as_ptr(), 1);
        assert_eq!(string(revealed), Some(generated));
        nw_string_free(revealed);
    }

    // MARK: editing an existing item

    shell.select("GitHub");
    unsafe { nw_app_edit_selected(app) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::Item);
        assert!(!nw_snapshot_draft_changed(snapshot));
        assert!(!nw_snapshot_draft_can_save(snapshot), "nothing has changed");
    });
    let github = shell.read(|snapshot| unsafe { string(nw_snapshot_detail_id(snapshot)).unwrap() });
    assert_eq!(
        shell.draft_roles(),
        [
            NwFieldRole::Username,
            NwFieldRole::Password,
            NwFieldRole::Totp,
            NwFieldRole::Uri,
            NwFieldRole::Uri,
            NwFieldRole::Custom,
            NwFieldRole::Custom,
            NwFieldRole::Notes,
        ]
    );
    shell.draft(|draft| unsafe {
        let value = |index| string(nw_draft_field_value(draft, index)).unwrap();
        assert_eq!(string(nw_draft_name(draft)).as_deref(), Some("GitHub"));
        assert_eq!(value(0), "octocat");
        // Drafts include secrets for editing...
        assert_eq!(value(1), "hunter2");
        // ...and expose the raw TOTP key rather than a generated code.
        assert_eq!(value(2), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(value(4), "https://gist.github.com");
        assert_eq!(
            string(nw_draft_field_label(draft, 6)).as_deref(),
            Some("PIN")
        );
        assert_eq!(value(6), "1234");
        assert!(nw_draft_field_concealed(draft, 6));
        assert!(!nw_draft_field_concealed(draft, 5));
    });

    // Changing selection or deselecting is blocked while the editor is open.
    let other = c(&example);
    unsafe { nw_app_select(app, other.as_ptr()) };
    shell.read(|snapshot| unsafe {
        assert_eq!(
            string(nw_snapshot_detail_id(snapshot)),
            Some(github.clone())
        );
        assert!(!nw_snapshot_can(snapshot, NwCommand::Deselect as u32));
    });
    unsafe { nw_app_select(app, ptr::null()) };
    shell.read(|snapshot| unsafe {
        assert_eq!(
            string(nw_snapshot_detail_id(snapshot)),
            Some(github.clone())
        );
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::Item);
    });

    // Canceling an edit with unsaved changes prompts for confirmation.
    let renamed = c("GitHub (renamed)");
    unsafe { nw_app_draft_set_name(app, renamed.as_ptr()) };
    shell.read(|snapshot| unsafe {
        assert!(nw_snapshot_draft_changed(snapshot));
        assert!(nw_snapshot_draft_can_save(snapshot));
    });
    // Declining confirmation keeps the editor open.
    unsafe { nw_app_cancel_edit(app) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_confirm(snapshot), NwConfirm::DiscardEdits);
        assert_eq!(
            string(nw_snapshot_confirm_subject(snapshot)).as_deref(),
            Some("")
        );
        assert_ne!(nw_snapshot_editing(snapshot), NwEditing::None);
    });
    unsafe { nw_app_answer_confirm(app, false) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_confirm(snapshot), NwConfirm::None);
        assert_ne!(nw_snapshot_editing(snapshot), NwEditing::None);
        assert!(nw_snapshot_draft_changed(snapshot));
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::None);
    });
    // Answering false with no pending prompt is a no-op; answering true is rejected.
    unsafe { nw_app_answer_confirm(app, false) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::None);
    });
    unsafe { nw_app_answer_confirm(app, true) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::InvalidInput);
        assert_ne!(nw_snapshot_editing(snapshot), NwEditing::None);
    });
    unsafe {
        nw_app_cancel_edit(app);
        nw_app_answer_confirm(app, true);
    }
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_confirm(snapshot), NwConfirm::None);
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::None);
        assert_eq!(
            string(nw_snapshot_detail_name(snapshot)).as_deref(),
            Some("GitHub")
        );
    });

    // Full edit: rename, rotate password, remove a URI, reveal a hidden field, add a custom
    // field, and move into a folder.
    unsafe { nw_app_edit_selected(app) };
    let (name, password, tier, gold) =
        (c("GitHub (work)"), c("correct horse"), c("Tier"), c("gold"));
    unsafe {
        nw_app_draft_set_name(app, name.as_ptr());
        nw_app_draft_set_value(app, 1, password.as_ptr());
        nw_app_draft_remove_field(app, 3);
        // Built-in fields like username cannot be removed, only cleared.
        nw_app_draft_remove_field(app, 0);
    }
    assert_eq!(shell.draft_roles().len(), 7);
    let pin = shell.last_field(NwFieldRole::Custom);
    unsafe {
        nw_app_draft_set_concealed(app, pin, false);
        nw_app_draft_add_field(app, NwFieldRole::Custom as u32);
    }
    let added = shell.last_field(NwFieldRole::Custom);
    assert_eq!(added, pin + 1);
    unsafe {
        nw_app_draft_set_label(app, added, tier.as_ptr());
        nw_app_draft_set_value(app, added, gold.as_ptr());
        nw_app_draft_set_folder(app, folder.as_ptr());
        nw_app_save(app);
    }
    assert_eq!(shell.settled("item saved"), NwProblem::None);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::None);
        assert_eq!(
            string(nw_snapshot_detail_id(snapshot)),
            Some(github.clone())
        );
        assert_eq!(
            string(nw_snapshot_detail_name(snapshot)).as_deref(),
            Some("GitHub (work)")
        );
        assert_eq!(
            string(nw_snapshot_detail_folder(snapshot)).as_deref(),
            Some("Work")
        );
        let fields: Vec<(NwFieldRole, Option<String>)> =
            (0..nw_snapshot_detail_field_count(snapshot))
                .map(|index| {
                    (
                        nw_snapshot_detail_field_role(snapshot, index),
                        string(nw_snapshot_detail_field_value(snapshot, index)),
                    )
                })
                .collect();
        assert_eq!(
            fields,
            [
                (NwFieldRole::Username, Some("octocat".into())),
                (NwFieldRole::Password, None),
                (NwFieldRole::Totp, None),
                (NwFieldRole::Uri, Some("https://gist.github.com".into())),
                (NwFieldRole::Custom, Some("free".into())),
                // No longer concealed.
                (NwFieldRole::Custom, Some("1234".into())),
                (NwFieldRole::Custom, Some("gold".into())),
                (NwFieldRole::Notes, Some("A sample login.".into())),
            ]
        );
    });
    assert_eq!(shell.names(), ["Example", "GitHub (work)"]);
    // Server has the updated item and recorded the previous password in password history.
    let stored = check.block_on(account.item(&github));
    assert_eq!(stored["passwordHistory"].as_array().map(Vec::len), Some(1));
    assert_eq!(stored["login"]["uris"].as_array().map(Vec::len), Some(1));
    assert_eq!(stored["fields"].as_array().map(Vec::len), Some(3));

    // MARK: favorites, trash, and permanent deletion

    unsafe { nw_app_set_scope(app, NwScope::Favorites as u32) };
    assert_eq!(shell.names(), ["Example"]);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::Favorites);
        // Non-trashed selection survives switching between All and Favorites.
        assert!(nw_snapshot_has_detail(snapshot));
    });
    unsafe { nw_app_set_favorite(app, true) };
    assert_eq!(shell.settled("item favorited"), NwProblem::None);
    assert_eq!(shell.names(), ["Example", "GitHub (work)"]);
    unsafe { nw_app_set_favorite(app, false) };
    assert_eq!(shell.settled("item unfavorited"), NwProblem::None);
    assert_eq!(shell.names(), ["Example"]);
    unsafe { nw_app_set_scope(app, NwScope::All as u32) };

    // Trashing removes the item from All and clears the selection.
    shell.select("GitHub (work)");
    unsafe { nw_app_trash_selected(app) };
    assert_eq!(shell.settled("item trashed"), NwProblem::None);
    assert_eq!(shell.names(), ["Example"]);
    shell.read(|snapshot| unsafe { assert!(!nw_snapshot_has_detail(snapshot)) });
    // Trashing with nothing selected fails with InvalidInput.
    unsafe { nw_app_trash_selected(app) };
    assert_eq!(shell.settled("empty trash call"), NwProblem::InvalidInput);

    unsafe { nw_app_set_scope(app, NwScope::Trash as u32) };
    assert_eq!(shell.names(), ["GitHub (work)"]);
    shell.select("GitHub (work)");
    shell.read(|snapshot| unsafe { assert!(nw_snapshot_detail_trashed(snapshot)) });
    // Trashed items cannot be edited or trashed again.
    for refused in [
        nw_app_edit_selected as unsafe extern "C" fn(*const NwApp),
        nw_app_trash_selected,
    ] {
        unsafe { refused(app) };
        assert_eq!(shell.settled("refused action"), NwProblem::InvalidInput);
        shell.read(|snapshot| unsafe {
            assert_eq!(nw_snapshot_editing(snapshot), NwEditing::None);
        });
    }

    // Restoring from trash.
    unsafe { nw_app_restore_selected(app) };
    assert_eq!(shell.settled("item restored"), NwProblem::None);
    assert!(shell.names().is_empty());
    shell.read(|snapshot| unsafe { assert!(!nw_snapshot_has_detail(snapshot)) });
    unsafe { nw_app_set_scope(app, NwScope::All as u32) };
    assert_eq!(shell.names(), ["Example", "GitHub (work)"]);

    // Non-trashed items cannot be permanently deleted or restored.
    shell.select("Example");
    unsafe { nw_app_delete_selected(app) };
    assert_eq!(shell.settled("refused delete"), NwProblem::InvalidInput);
    unsafe { nw_app_restore_selected(app) };
    assert_eq!(shell.settled("refused restore"), NwProblem::InvalidInput);
    assert_eq!(shell.names(), ["Example", "GitHub (work)"]);

    // Trash, then permanently delete with confirmation.
    unsafe { nw_app_trash_selected(app) };
    assert_eq!(shell.settled("item trashed"), NwProblem::None);
    unsafe { nw_app_set_scope(app, NwScope::Trash as u32) };
    shell.select("Example");
    // Permanent deletion requires confirmation and shows the item's name.
    let asked = || {
        shell.read(|snapshot| unsafe {
            (
                nw_snapshot_confirm(snapshot),
                string(nw_snapshot_confirm_subject(snapshot)),
            )
        })
    };
    assert_eq!(asked(), (NwConfirm::None, None));
    unsafe { nw_app_delete_selected(app) };
    assert_eq!(asked(), (NwConfirm::DeleteItem, Some("Example".to_owned())));
    assert_eq!(shell.names(), ["Example"]);
    unsafe { nw_app_answer_confirm(app, false) };
    assert_eq!(asked(), (NwConfirm::None, None));
    assert_eq!(shell.names(), ["Example"]);
    // Clearing selection cancels the pending delete confirmation.
    unsafe {
        nw_app_delete_selected(app);
        nw_app_select(app, ptr::null());
    }
    assert_eq!(asked(), (NwConfirm::None, None));
    unsafe { nw_app_answer_confirm(app, true) };
    assert_eq!(
        shell.settled("unsolicited confirm"),
        NwProblem::InvalidInput
    );
    assert_eq!(shell.names(), ["Example"]);
    shell.select("Example");
    assert_eq!(asked(), (NwConfirm::None, None));
    unsafe {
        nw_app_delete_selected(app);
        nw_app_answer_confirm(app, true);
    }
    assert_eq!(shell.settled("item deleted"), NwProblem::None);
    assert_eq!(asked(), (NwConfirm::None, None));
    assert!(shell.names().is_empty());
    unsafe { nw_app_set_scope(app, NwScope::All as u32) };
    assert_eq!(shell.names(), ["GitHub (work)"]);

    // MARK: locking closes any open editor

    shell.select("GitHub (work)");
    unsafe {
        nw_app_edit_selected(app);
        nw_app_draft_set_name(app, renamed.as_ptr());
        nw_app_set_scope(app, NwScope::Favorites as u32);
        nw_app_lock(app);
    }
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::Locked);
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::None);
        assert!(!nw_snapshot_draft_changed(snapshot));
        assert!(!nw_snapshot_can_change(snapshot));
    });
    assert!(unsafe { nw_app_draft(app) }.is_null());
    let password = c(&account.password);
    unsafe { nw_app_unlock(app, password.as_ptr()) };
    shell.until("vault unlocked again", |snapshot| unsafe {
        nw_snapshot_screen(snapshot) == NwScreen::Unlocked
            && nw_snapshot_activity(snapshot) == NwActivity::Idle
    });
    // Abandoned draft edits were not persisted.
    assert_eq!(shell.names(), ["GitHub (work)"]);
}

/// Collects all sidebar places from the snapshot as `(scope, kind, folder_name, item_count)`.
fn places(shell: &Shell) -> Vec<(NwScope, NwItemKind, Option<String>, usize)> {
    shell.read(|snapshot| unsafe {
        (0..nw_snapshot_place_count(snapshot))
            .map(|index| {
                (
                    nw_snapshot_place_scope(snapshot, index),
                    nw_snapshot_place_kind(snapshot, index),
                    string(nw_snapshot_place_folder(snapshot, index)),
                    nw_snapshot_place_items(snapshot, index),
                )
            })
            .collect()
    })
}

#[test]
#[ignore = "needs NW_TEST_SERVER"]
fn every_kind_of_item_and_the_places_they_are_in_through_the_c_abi() {
    let (shell, account) = logged_in_shell();
    let app = shell.app;
    let other = NwItemKind::Other;
    // Warm the test server's icon cache so the fetch below returns an icon.
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(account.warm_icon("github.com"));

    // MARK: sidebar places

    let at_first = places(&shell);
    assert_eq!(
        at_first,
        [
            (NwScope::All, other, None, 1),
            (NwScope::Favorites, other, None, 0),
            (NwScope::Kind, NwItemKind::Login, None, 1),
            (NwScope::Kind, NwItemKind::Card, None, 0),
            (NwScope::Kind, NwItemKind::Identity, None, 0),
            (NwScope::Kind, NwItemKind::SecureNote, None, 0),
            (NwScope::Kind, NwItemKind::SshKey, None, 0),
            (NwScope::Folder, other, Some("Personal".to_owned()), 0),
            (NwScope::Folder, other, Some("Work".to_owned()), 0),
            (NwScope::NoFolder, other, None, 1),
            (NwScope::Sends, other, None, 0),
            (NwScope::Trash, other, None, 0),
        ]
    );
    // Section grouping for each sidebar entry; shells insert headings where the section changes.
    let sections: Vec<NwPlaceSection> = shell.read(|snapshot| unsafe {
        (0..nw_snapshot_place_count(snapshot))
            .map(|index| nw_snapshot_place_section(snapshot, index))
            .collect()
    });
    {
        use NwPlaceSection::{Apart, Everything, Folders, Kinds};
        assert_eq!(
            sections,
            [
                Everything, Everything, Kinds, Kinds, Kinds, Kinds, Kinds, Folders, Folders,
                Folders, Apart, Apart
            ]
        );
    }
    // Active place index and selection by index without comparing scopes in the shell.
    let (count, current) = shell.read(|snapshot| unsafe {
        (
            nw_snapshot_place_count(snapshot),
            nw_snapshot_place_current(snapshot),
        )
    });
    assert_eq!((count, current), (12, 0), "All is selected initially");
    let trash = shell.read(|snapshot| unsafe {
        (0..count)
            .find(|&index| nw_snapshot_place_scope(snapshot, index) == NwScope::Trash)
            .unwrap()
    });
    unsafe { nw_app_choose_place(shell.app, trash) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_place_current(snapshot), trash);
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::Trash);
    });
    // Out-of-range place index sets InvalidInput and leaves the scope unchanged.
    unsafe { nw_app_choose_place(shell.app, count) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::InvalidInput);
        assert_eq!(nw_snapshot_place_current(snapshot), trash);
    });
    unsafe {
        nw_app_choose_place(shell.app, 0);
        nw_app_choose_place(ptr::null(), 0);
        assert_eq!(nw_snapshot_place_current(ptr::null()), 0);
    }
    shell.read(|snapshot| unsafe { assert_eq!(nw_snapshot_place_current(snapshot), 0) });
    // Verification code grouping inserts a space between halves.
    unsafe {
        let shown = nw_code_grouped(c("123456").as_ptr());
        assert_eq!(string(shown).as_deref(), Some("123 456"));
        nw_string_free(shown);
        assert!(nw_code_grouped(ptr::null()).is_null());
    }
    let places_at = shell.read(|snapshot| unsafe {
        // Out-of-range place indices.
        assert_eq!(nw_snapshot_place_scope(snapshot, 99), NwScope::All);
        assert_eq!(
            nw_snapshot_place_section(snapshot, 99),
            NwPlaceSection::Everything
        );
        assert!(nw_snapshot_place_folder(snapshot, 99).is_null());
        assert_eq!(nw_snapshot_place_items(snapshot, 99), 0);
        nw_snapshot_places_revision(snapshot)
    });

    // MARK: selected login, icons, and URI matching

    shell.select("GitHub");
    shell.read(|snapshot| unsafe {
        // Icon hostname derived from the login's first URI.
        assert_eq!(
            string(nw_snapshot_detail_icon(snapshot)).as_deref(),
            Some("github.com")
        );
        assert_eq!(
            string(nw_snapshot_item_icon(snapshot, 0)).as_deref(),
            Some("github.com")
        );
        assert!(nw_snapshot_item_icon(snapshot, 99).is_null());
        let made = nw_snapshot_detail_created(snapshot);
        assert!(made > 1_700_000_000, "{made}");
        assert!(nw_snapshot_detail_revised(snapshot) >= made);
        assert_eq!(nw_snapshot_detail_attachment_count(snapshot), 0);
        assert!(nw_snapshot_detail_attachment_name(snapshot, 0).is_null());
        assert!(nw_snapshot_detail_attachment_save_name(snapshot, 0).is_null());
        assert_eq!(nw_snapshot_detail_attachment_size(snapshot, 0), -1);
        assert_eq!(
            nw_snapshot_detail_field_matching(snapshot, 3),
            NwUriMatch::Default
        );
    });
    // Icon lookups are non-blocking: first call returns null and triggers a background fetch;
    // private/local hosts are never fetched.
    let mut length = 0_usize;
    let (host, local) = (c("github.com"), c("192.168.1.1"));
    unsafe {
        assert!(nw_app_icon(app, host.as_ptr(), &mut length).is_null());
        assert!(nw_app_icon(app, local.as_ptr(), &mut length).is_null());
        assert!(nw_app_icon(app, host.as_ptr(), ptr::null_mut()).is_null());
        nw_bytes_free(ptr::null_mut(), 0);
    }
    // Once fetched, `icons_revision` increments and `nw_app_icon` returns the image bytes.
    shell.until("icon fetched", |snapshot| unsafe {
        nw_snapshot_icons_revision(snapshot) > 0
    });
    let icon = unsafe {
        let bytes = nw_app_icon(app, host.as_ptr(), &mut length);
        assert!(!bytes.is_null());
        let icon = std::slice::from_raw_parts(bytes, length).to_vec();
        nw_bytes_free(bytes, length);
        icon
    };
    assert!(
        icon.len() > 16,
        "{length} bytes is too small to be an image"
    );
    // Cached icon is stored encrypted under an opaque hashed filename.
    let cache = shell.dir.path().join("icons");
    let kept: Vec<std::path::PathBuf> = std::fs::read_dir(&cache)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(kept.len(), 1);
    let name = kept[0].file_name().unwrap().to_str().unwrap();
    assert!(
        name.len() == 32 && name.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "{name}"
    );
    let contents = std::fs::read(&kept[0]).unwrap();
    assert!(contents.len() > icon.len());
    assert!(!contents.windows(16).any(|window| window == &icon[..16]));
    assert!(!contents.windows(6).any(|window| window == b"github"));

    unsafe { nw_app_edit_selected(app) };
    let first_address = shell
        .draft_roles()
        .iter()
        .position(|&role| role == NwFieldRole::Uri)
        .unwrap();
    unsafe {
        nw_app_draft_set_matching(app, first_address, NwUriMatch::Host as u32);
        // Invalid match modes and non-URI fields are ignored.
        nw_app_draft_set_matching(app, first_address + 1, 99);
        nw_app_draft_set_matching(app, 0, NwUriMatch::Never as u32);
    }
    shell.draft(|draft| unsafe {
        assert_eq!(
            nw_draft_field_matching(draft, first_address),
            NwUriMatch::Host
        );
        assert_eq!(
            nw_draft_field_matching(draft, first_address + 1),
            NwUriMatch::Default
        );
        assert_eq!(nw_draft_field_matching(draft, 0), NwUriMatch::Default);
        assert_eq!(nw_draft_field_choice_count(draft, 0), 0);
        assert!(!nw_draft_field_fixed(draft, 0));
        // Control types, groups, and formatting hints come from the core.
        assert_eq!(nw_draft_field_control(draft, 0), NwControl::Text);
        assert_eq!(nw_draft_field_control(draft, 1), NwControl::Secret);
        assert_eq!(nw_draft_field_group(draft, 0), NwFieldGroup::Main);
        assert_eq!(
            nw_draft_field_group(draft, first_address),
            NwFieldGroup::Websites
        );
        assert!(!nw_draft_field_fixed_width(draft, 0) && nw_draft_field_fixed_width(draft, 1));
        assert!(!nw_draft_field_named(draft, 0) && !nw_draft_field_conceals(draft, 1));
        let last = nw_draft_field_count(draft) - 1;
        assert_eq!(nw_draft_field_control(draft, last), NwControl::Lines);
        assert_eq!(nw_draft_field_group(draft, last), NwFieldGroup::Notes);
        // Vault items support Folder, Favorite, and Reprompt metadata.
        for part in [
            NwDraftPart::Folder,
            NwDraftPart::Favorite,
            NwDraftPart::Reprompt,
        ] {
            assert!(nw_draft_has(draft, part as u32));
        }
        assert!(!nw_draft_has(draft, 99));
        // Editor field groups and their field indices.
        let groups: Vec<(NwFieldGroup, Vec<usize>, bool)> = (0..nw_draft_group_count(draft))
            .map(|group| {
                let fields = (0..nw_draft_group_field_count(draft, group))
                    .map(|index| nw_draft_group_field(draft, group, index))
                    .collect();
                (
                    nw_draft_group(draft, group),
                    fields,
                    nw_draft_group_adds(draft, group),
                )
            })
            .collect();
        // Primary fields, two websites, two custom fields, and notes.
        assert_eq!(
            groups,
            [
                (NwFieldGroup::Main, (0..first_address).collect(), false),
                (
                    NwFieldGroup::Websites,
                    vec![first_address, first_address + 1],
                    true
                ),
                (
                    NwFieldGroup::Custom,
                    (first_address + 2..last).collect(),
                    true
                ),
                (NwFieldGroup::Notes, vec![last], false),
            ]
        );
        assert_eq!(nw_draft_group_field(draft, 0, 99), usize::MAX);
        assert_eq!(nw_draft_group_field(draft, 99, 0), usize::MAX);
        assert_eq!(nw_draft_group(draft, 99), NwFieldGroup::Main);
        assert!(!nw_draft_group_adds(draft, 99));
        // Addable field roles per group and field value generators.
        let adds: Vec<Vec<NwFieldRole>> = (0..nw_draft_group_count(draft))
            .map(|group| {
                (0..nw_draft_group_add_count(draft, group))
                    .map(|index| nw_draft_group_add(draft, group, index))
                    .collect()
            })
            .collect();
        assert!(adds.contains(&vec![NwFieldRole::Uri]));
        assert!(adds.contains(&vec![
            NwFieldRole::Custom,
            NwFieldRole::CustomBoolean,
            NwFieldRole::CustomLinked
        ]));
        assert_eq!(nw_draft_group_add_count(draft, 99), 0);
        assert_eq!(nw_draft_group_add(draft, 0, 99), NwFieldRole::Custom);
        let fields = nw_draft_field_count(draft);
        let made: Vec<NwMakes> = (0..fields)
            .map(|index| nw_draft_field_makes(draft, index))
            .filter(|made| *made != NwMakes::Nothing)
            .collect();
        assert_eq!(made, [NwMakes::Password]);
        for index in 0..fields {
            assert_eq!(
                nw_draft_field_chooses_matching(draft, index),
                nw_draft_field_role(draft, index) == NwFieldRole::Uri
            );
        }
        // Only the authenticator key is offered a scan of the screen for its QR code.
        for index in 0..fields {
            assert_eq!(
                nw_draft_field_scans(draft, index),
                nw_draft_field_role(draft, index) == NwFieldRole::Totp
            );
        }
        assert_eq!(nw_draft_field_makes(draft, 99), NwMakes::Nothing);
        assert!(!nw_draft_field_chooses_matching(draft, 99));
        assert!(!nw_draft_field_scans(draft, 99));
    });
    shell.read(|snapshot| unsafe { assert!(nw_snapshot_draft_can_save(snapshot)) });
    unsafe { nw_app_save(app) };
    assert_eq!(shell.settled("URI matching saved"), NwProblem::None);
    shell.read(|snapshot| unsafe {
        assert_eq!(
            nw_snapshot_detail_field_matching(snapshot, 3),
            NwUriMatch::Host
        );
        assert_eq!(
            nw_snapshot_detail_field_matching(snapshot, 4),
            NwUriMatch::Default
        );
        assert_eq!(
            nw_snapshot_detail_field_matching(snapshot, 0),
            NwUriMatch::Default
        );
    });

    // MARK: card created while viewing a folder

    let work = c("Work");
    unsafe { nw_app_set_scope_folder(app, work.as_ptr()) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::Folder);
        assert_eq!(
            string(nw_snapshot_scope_folder(snapshot)).as_deref(),
            Some("Work")
        );
        assert_eq!(nw_snapshot_item_count(snapshot), 0);
    });
    unsafe {
        // Invalid or non-creatable item kinds do not open the editor.
        nw_app_new_item(app, NwItemKind::Other as u32);
        nw_app_new_item(app, 99);
    }
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::None);
    });
    unsafe { nw_app_new_item(app, NwItemKind::Card as u32) };
    assert_eq!(
        shell.draft_roles(),
        [
            NwFieldRole::CardholderName,
            NwFieldRole::CardBrand,
            NwFieldRole::CardNumber,
            NwFieldRole::CardExpiryMonth,
            NwFieldRole::CardExpiryYear,
            NwFieldRole::CardSecurityCode,
            NwFieldRole::Notes,
        ]
    );
    shell.draft(|draft| unsafe {
        assert_eq!(nw_draft_kind(draft), NwItemKind::Card);
        // Inherits the currently viewed folder.
        assert_eq!(string(nw_draft_folder(draft)).as_deref(), Some("Work"));
        assert!(!nw_draft_can_add(draft, NwFieldRole::Uri as u32));
        assert_eq!(nw_draft_field_choice_count(draft, 1), 10);
        assert_eq!(
            string(nw_draft_field_choice(draft, 1, 0)).as_deref(),
            Some("Visa")
        );
        assert!(nw_draft_field_choice(draft, 1, 10).is_null());
        assert_eq!(nw_draft_field_choice_count(draft, 3), 12);
        assert_eq!(
            string(nw_draft_field_choice(draft, 3, 11)).as_deref(),
            Some("12")
        );
        assert_eq!(nw_draft_field_choice_count(draft, 2), 0);
        assert!(nw_draft_field_choice(draft, 99, 0).is_null());
        assert!(nw_draft_field_concealed(draft, 2) && nw_draft_field_concealed(draft, 5));
        // Card brand is an optional choice; card number is a monospace secret input.
        assert_eq!(nw_draft_field_control(draft, 1), NwControl::Choice);
        assert!(!nw_draft_field_required(draft, 1));
        assert_eq!(nw_draft_field_control(draft, 2), NwControl::Secret);
        assert!(nw_draft_field_fixed_width(draft, 2));
    });
    let (name, brand, no_brand, number, month) = (
        c("Visa"),
        c("Visa"),
        c("Monopoly"),
        c("4111111111111111"),
        c("7"),
    );
    unsafe {
        nw_app_draft_set_name(app, name.as_ptr());
        nw_app_draft_set_value(app, 1, brand.as_ptr());
        // Values outside the allowed choices are ignored.
        nw_app_draft_set_value(app, 1, no_brand.as_ptr());
        nw_app_draft_set_value(app, 2, number.as_ptr());
        nw_app_draft_set_value(app, 3, month.as_ptr());
    }
    shell.draft(|draft| unsafe {
        assert_eq!(
            string(nw_draft_field_value(draft, 1)).as_deref(),
            Some("Visa")
        );
    });
    unsafe { nw_app_save(app) };
    assert_eq!(shell.settled("card saved"), NwProblem::None);
    shell.read(|snapshot| unsafe {
        // Remains in the active folder scope with the new card selected.
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::Folder);
        assert_eq!(nw_snapshot_item_count(snapshot), 1);
        assert_eq!(nw_snapshot_detail_kind(snapshot), NwItemKind::Card);
        assert_eq!(
            string(nw_snapshot_detail_folder(snapshot)).as_deref(),
            Some("Work")
        );
        assert!(nw_snapshot_detail_icon(snapshot).is_null());
        assert!(nw_snapshot_item_icon(snapshot, 0).is_null());
        let roles: Vec<NwFieldRole> = (0..nw_snapshot_detail_field_count(snapshot))
            .map(|index| nw_snapshot_detail_field_role(snapshot, index))
            .collect();
        assert_eq!(
            roles,
            [
                NwFieldRole::CardBrand,
                NwFieldRole::CardNumber,
                NwFieldRole::CardExpiryMonth
            ]
        );
        assert!(nw_snapshot_places_revision(snapshot) > places_at);
    });

    // MARK: SSH key created while viewing Cards

    unsafe { nw_app_set_scope_kind(app, NwItemKind::Card as u32) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::Kind);
        assert_eq!(nw_snapshot_scope_kind(snapshot), NwItemKind::Card);
        assert!(nw_snapshot_scope_folder(snapshot).is_null());
        assert_eq!(nw_snapshot_item_count(snapshot), 1);
    });
    unsafe {
        // Invalid kind or parameterized scope values passed to `nw_app_set_scope` are ignored.
        nw_app_set_scope_kind(app, NwItemKind::Other as u32);
        nw_app_set_scope(app, NwScope::Kind as u32);
        nw_app_set_scope(app, NwScope::Folder as u32);
    }
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_scope_kind(snapshot), NwItemKind::Card);
    });
    unsafe { nw_app_new_item(app, NwItemKind::SshKey as u32) };
    shell.read(|snapshot| unsafe {
        // Creating a different item kind resets the scope to All.
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::All);
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::NewItem);
    });
    assert_eq!(
        shell.draft_roles(),
        [
            NwFieldRole::SshPrivateKey,
            NwFieldRole::SshPublicKey,
            NwFieldRole::SshFingerprint,
            NwFieldRole::Notes,
        ]
    );
    let key = |shell: &Shell| {
        shell.draft(|draft| unsafe {
            assert!(!nw_draft_field_fixed(draft, 0));
            assert!(nw_draft_field_fixed(draft, 1) && nw_draft_field_fixed(draft, 2));
            assert!(nw_draft_field_concealed(draft, 0));
            assert_eq!(nw_draft_field_control(draft, 0), NwControl::SecretLines);
            assert_eq!(nw_draft_field_control(draft, 1), NwControl::Shown);
            assert_eq!(nw_draft_field_control(draft, 2), NwControl::Shown);
            [0, 1, 2].map(|index| string(nw_draft_field_value(draft, index)).unwrap())
        })
    };
    let [private, public, fingerprint] = key(&shell);
    assert!(private.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
    assert!(public.starts_with("ssh-ed25519 "));
    assert!(fingerprint.starts_with("SHA256:"));
    let revision = shell.read(|snapshot| unsafe { nw_snapshot_draft_revision(snapshot) });

    // Regenerating the key increments `draft_revision`.
    unsafe { nw_app_draft_generate_ssh_key(app) };
    let [_, second_public, _] = key(&shell);
    assert_ne!(second_public, public);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_draft_revision(snapshot), revision + 1);
    });
    // Pasting a private key re-derives the public key and fingerprint and increments
    // `draft_revision`; direct writes to derived fields are ignored.
    let (pasted, nonsense, name) = (c(&private), c("ssh-ed25519 mine"), c("Server"));
    unsafe {
        nw_app_draft_set_value(app, 0, pasted.as_ptr());
        nw_app_draft_set_value(app, 1, nonsense.as_ptr());
        nw_app_draft_set_name(app, name.as_ptr());
    }
    assert_eq!(
        key(&shell),
        [private.clone(), public.clone(), fingerprint.clone()]
    );
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_draft_revision(snapshot), revision + 2);
        assert!(nw_snapshot_draft_can_save(snapshot));
    });
    // Invalid private keys fail validation without clobbering the main status line.
    let no_key = c("hunter2");
    unsafe {
        nw_app_draft_set_value(app, 0, no_key.as_ptr());
        nw_app_save(app);
    }
    shell.read(|snapshot| unsafe {
        assert!(!nw_snapshot_draft_can_save(snapshot));
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::InvalidInput);
        let why = string(nw_snapshot_problem_message(snapshot)).unwrap();
        assert!(why.contains("not a private key"), "{why}");
        // Editor validation errors do not replace the vault's synced status indicator.
        assert_eq!(nw_snapshot_status(snapshot), NwStatusLine::Synced);
    });
    unsafe {
        nw_app_draft_set_value(app, 0, pasted.as_ptr());
        nw_app_save(app);
    }
    assert_eq!(shell.settled("SSH key saved"), NwProblem::None);
    let item = shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_detail_kind(snapshot), NwItemKind::SshKey);
        assert_eq!(
            nw_snapshot_detail_field_role(snapshot, 0),
            NwFieldRole::SshPublicKey
        );
        assert_eq!(
            string(nw_snapshot_detail_field_value(snapshot, 0)),
            Some(public.clone())
        );
        assert_eq!(
            string(nw_snapshot_detail_field_value(snapshot, 1)),
            Some(fingerprint.clone())
        );
        // Private key is concealed in snapshots.
        assert!(nw_snapshot_detail_field_concealed(snapshot, 2));
        assert!(nw_snapshot_detail_field_value(snapshot, 2).is_null());
        c(&string(nw_snapshot_detail_id(snapshot)).unwrap())
    });
    let revealed = unsafe { nw_app_reveal(app, item.as_ptr(), 2) };
    assert_eq!(string(revealed), Some(private));
    unsafe { nw_string_free(revealed) };

    // MARK: secure note and identity

    for (kind, fields) in [(NwItemKind::SecureNote, 1), (NwItemKind::Identity, 19)] {
        unsafe { nw_app_new_item(app, kind as u32) };
        assert_eq!(shell.draft_roles().len(), fields);
        let name = c(if kind == NwItemKind::Identity {
            "Me"
        } else {
            "A note"
        });
        let (text, title) = (c("some text"), c("Dr"));
        unsafe {
            nw_app_draft_set_name(app, name.as_ptr());
            nw_app_draft_set_value(app, fields - 1, text.as_ptr());
            if kind == NwItemKind::Identity {
                nw_app_draft_set_value(app, 0, title.as_ptr());
                nw_app_draft_set_value(app, 1, text.as_ptr());
            }
            nw_app_save(app);
        }
        assert_eq!(shell.settled("item saved"), NwProblem::None);
        shell.read(|snapshot| unsafe {
            assert_eq!(nw_snapshot_detail_kind(snapshot), kind);
        });
    }
    assert_eq!(shell.names(), ["A note", "GitHub", "Me", "Server", "Visa"]);
    let now: Vec<usize> = places(&shell).iter().map(|place| place.3).collect();
    assert_eq!(now, [5, 0, 1, 1, 1, 1, 1, 0, 1, 4, 0, 0]);

    // MARK: folders

    let (new, renamed, taken, missing) = (c("Travel"), c("Trips"), c("Work"), c("No such"));
    unsafe { nw_app_create_folder(app, new.as_ptr()) };
    assert_eq!(shell.settled("folder created"), NwProblem::None);
    let folders = |shell: &Shell| -> Vec<String> {
        places(shell)
            .into_iter()
            .filter_map(|place| place.2)
            .collect()
    };
    assert_eq!(folders(&shell), ["Personal", "Travel", "Work"]);
    // Duplicate folder names and nonexistent folders return appropriate errors.
    unsafe { nw_app_create_folder(app, taken.as_ptr()) };
    assert_eq!(shell.settled("duplicate folder"), NwProblem::InvalidInput);
    unsafe { nw_app_rename_folder(app, new.as_ptr(), taken.as_ptr()) };
    assert_eq!(shell.settled("duplicate rename"), NwProblem::InvalidInput);
    unsafe { nw_app_rename_folder(app, missing.as_ptr(), renamed.as_ptr()) };
    assert_eq!(shell.settled("missing folder rename"), NwProblem::NotFound);
    unsafe { nw_app_delete_folder(app, missing.as_ptr()) };
    assert_eq!(shell.settled("missing folder delete"), NwProblem::NotFound);

    // Renaming the active folder scope updates the scope to the new name.
    unsafe {
        nw_app_set_scope_folder(app, new.as_ptr());
        nw_app_rename_folder(app, new.as_ptr(), renamed.as_ptr());
    }
    assert_eq!(shell.settled("folder renamed"), NwProblem::None);
    assert_eq!(folders(&shell), ["Personal", "Trips", "Work"]);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::Folder);
        assert_eq!(
            string(nw_snapshot_scope_folder(snapshot)).as_deref(),
            Some("Trips")
        );
    });
    // Deleting the active folder scope falls back to All while keeping its items in the vault.
    unsafe {
        nw_app_set_scope_folder(app, taken.as_ptr());
        nw_app_delete_folder(app, taken.as_ptr());
    }
    // Prompts for confirmation with the folder name.
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_confirm(snapshot), NwConfirm::DeleteFolder);
        assert_eq!(
            string(nw_snapshot_confirm_subject(snapshot)).as_deref(),
            Some("Work")
        );
    });
    assert_eq!(folders(&shell), ["Personal", "Trips", "Work"]);
    unsafe { nw_app_answer_confirm(app, true) };
    assert_eq!(shell.settled("folder deleted"), NwProblem::None);
    assert_eq!(folders(&shell), ["Personal", "Trips"]);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::All);
    });
    assert_eq!(shell.names(), ["A note", "GitHub", "Me", "Server", "Visa"]);
    // Selecting a nonexistent folder falls back to All.
    unsafe { nw_app_set_scope_folder(app, missing.as_ptr()) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::All);
    });
    unsafe { nw_app_set_scope(app, NwScope::NoFolder as u32) };
    assert_eq!(shell.names(), ["A note", "GitHub", "Me", "Server", "Visa"]);

    // MARK: logging out clears cached icons

    // Logout prompts for confirmation with the account email, replacing any prior prompt.
    unsafe {
        nw_app_delete_folder(app, renamed.as_ptr());
        nw_app_logout(app);
    }
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_confirm(snapshot), NwConfirm::LogOut);
        assert_eq!(
            string(nw_snapshot_confirm_subject(snapshot)),
            string(nw_snapshot_email(snapshot))
        );
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::Unlocked);
    });
    assert!(cache.exists());
    // Pending logout confirmation survives locking the vault.
    unsafe { nw_app_lock(app) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::Locked);
        assert_eq!(nw_snapshot_confirm(snapshot), NwConfirm::LogOut);
    });
    unsafe { nw_app_answer_confirm(app, true) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_confirm(snapshot), NwConfirm::None);
        assert!(nw_snapshot_confirm_subject(snapshot).is_null());
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::LoggedOut);
        assert_eq!(nw_snapshot_place_count(snapshot), 0);
    });
    assert!(!cache.exists());
    // Logout while already logged out does not prompt.
    unsafe { nw_app_logout(app) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_confirm(snapshot), NwConfirm::None);
    });
    // Icon lookup returns null once logged out.
    unsafe { assert!(nw_app_icon(app, host.as_ptr(), &mut length).is_null()) };

    // MARK: null safety checks

    let nothing: *const NwApp = ptr::null();
    unsafe {
        nw_app_set_scope_kind(nothing, 0);
        nw_app_set_scope_folder(nothing, taken.as_ptr());
        nw_app_set_scope_folder(app, ptr::null());
        nw_app_create_folder(nothing, taken.as_ptr());
        nw_app_create_folder(app, ptr::null());
        nw_app_rename_folder(app, ptr::null(), ptr::null());
        nw_app_delete_folder(app, ptr::null());
        nw_app_save_attachment(nothing, 0, taken.as_ptr());
        nw_app_save_attachment(app, 0, ptr::null());
        nw_app_draft_set_matching(nothing, 0, 0);
        nw_app_draft_generate_ssh_key(nothing);
        assert!(nw_app_icon(nothing, host.as_ptr(), &mut length).is_null());
        assert!(nw_app_icon(app, ptr::null(), &mut length).is_null());
        let none: *const NwSnapshot = ptr::null();
        assert_eq!(nw_snapshot_place_count(none), 0);
        assert_eq!(nw_snapshot_places_revision(none), 0);
        assert_eq!(nw_snapshot_icons_revision(none), 0);
        assert_eq!(nw_snapshot_scope_kind(none), NwItemKind::Other);
        assert!(nw_snapshot_scope_folder(none).is_null());
        assert!(nw_snapshot_detail_icon(none).is_null());
        assert_eq!(nw_snapshot_detail_created(none), -1);
        assert_eq!(nw_snapshot_detail_revised(none), -1);
        assert_eq!(nw_snapshot_detail_attachment_count(none), 0);
        assert_eq!(
            nw_snapshot_detail_field_matching(none, 0),
            NwUriMatch::Default
        );
        let no_draft: *const NwDraft = ptr::null();
        assert_eq!(nw_draft_field_matching(no_draft, 0), NwUriMatch::Default);
        assert_eq!(nw_draft_field_choice_count(no_draft, 0), 0);
        assert!(nw_draft_field_choice(no_draft, 0, 0).is_null());
        assert!(!nw_draft_field_fixed(no_draft, 0));
        assert_eq!(nw_draft_field_control(no_draft, 0), NwControl::Text);
        assert_eq!(nw_draft_field_group(no_draft, 0), NwFieldGroup::Main);
        assert!(!nw_draft_field_required(no_draft, 0));
        assert!(!nw_draft_field_named(no_draft, 0));
        assert!(!nw_draft_field_conceals(no_draft, 0));
        assert!(!nw_draft_field_fixed_width(no_draft, 0));
        assert!(!nw_draft_has(no_draft, NwDraftPart::Folder as u32));
        assert_eq!(nw_draft_group_count(no_draft), 0);
        assert_eq!(nw_draft_group_field_count(no_draft, 0), 0);
        assert_eq!(nw_snapshot_detail_field_group(none, 0), NwFieldGroup::Main);
        assert!(!nw_snapshot_detail_field_fixed_width(none, 0));
    }
}

#[test]
#[ignore = "needs NW_TEST_SERVER"]
fn a_send_is_made_shown_changed_and_deleted_through_the_c_abi() {
    let (shell, account) = logged_in_shell();
    let app = shell.app;
    let roles = |shell: &Shell| -> Vec<NwFieldRole> {
        shell.read(|snapshot| unsafe {
            (0..nw_snapshot_detail_field_count(snapshot))
                .map(|index| nw_snapshot_detail_field_role(snapshot, index))
                .collect()
        })
    };
    let position = |shell: &Shell, role: NwFieldRole| {
        shell
            .draft_roles()
            .iter()
            .position(|&found| found == role)
            .expect("draft should contain a field with that role")
    };

    // Sends appear in the sidebar right before Trash.
    let listed = places(&shell);
    assert_eq!(listed[listed.len() - 2].0, NwScope::Sends);
    assert_eq!(listed[listed.len() - 2].3, 0);
    unsafe { nw_app_set_scope(app, NwScope::Sends as u32) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::Sends);
        assert_eq!(nw_snapshot_item_count(snapshot), 0);
    });

    // MARK: creating a text Send

    unsafe {
        // Non-Send item kinds are ignored by `nw_app_new_send`.
        nw_app_new_send(app, NwItemKind::Login as u32);
        nw_app_new_send(app, NwItemKind::OtherSend as u32);
    }
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::None);
    });
    unsafe { nw_app_new_send(app, NwItemKind::TextSend as u32) };
    assert_eq!(
        shell.draft_roles(),
        [
            NwFieldRole::SendText,
            NwFieldRole::SendDeletion,
            NwFieldRole::SendExpiration,
            NwFieldRole::SendMaxAccessCount,
            NwFieldRole::SendPassword,
            NwFieldRole::SendHideEmail,
            NwFieldRole::SendDisabled,
            NwFieldRole::Notes,
        ]
    );
    shell.draft(|draft| unsafe {
        assert_eq!(nw_draft_kind(draft), NwItemKind::TextSend);
        // Sends do not support custom fields or URIs.
        assert!(!nw_draft_can_add(draft, NwFieldRole::Custom as u32));
        assert!(!nw_draft_can_add(draft, NwFieldRole::Uri as u32));
        // Defaults: delete after 7 days (604800s), never expire.
        assert_eq!(
            string(nw_draft_field_value(draft, 1)).as_deref(),
            Some("604800")
        );
        assert_eq!(nw_draft_field_choice_count(draft, 1), 7);
        assert_eq!(
            string(nw_draft_field_value(draft, 2)).as_deref(),
            Some("never")
        );
        assert_eq!(
            string(nw_draft_field_choice(draft, 2, 0)).as_deref(),
            Some("never")
        );
        assert_eq!(nw_draft_field_choice_count(draft, 5), 2);
        // Send text is multi-line and optionally concealed; deletion and expiration are required
        // choices on creation; boolean options use YesOrNo controls.
        assert_eq!(nw_draft_field_control(draft, 0), NwControl::Lines);
        assert!(nw_draft_field_conceals(draft, 0));
        assert_eq!(nw_draft_field_group(draft, 0), NwFieldGroup::Main);
        assert_eq!(nw_draft_field_control(draft, 1), NwControl::Choice);
        assert!(nw_draft_field_required(draft, 1) && nw_draft_field_required(draft, 2));
        assert_eq!(nw_draft_field_group(draft, 1), NwFieldGroup::Sharing);
        assert_eq!(nw_draft_field_control(draft, 5), NwControl::YesOrNo);
        assert!(!nw_draft_field_named(draft, 5));
        // Sends have no folder, favorite, or reprompt metadata.
        for part in [
            NwDraftPart::Folder,
            NwDraftPart::Favorite,
            NwDraftPart::Reprompt,
        ] {
            assert!(!nw_draft_has(draft, part as u32));
        }
    });
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::NewItem);
        assert!(
            !nw_snapshot_draft_can_save(snapshot),
            "missing both name and text"
        );
    });
    let (name, text_, password, most, day) = (
        c("Wifi"),
        c("the password is swordfish"),
        c("open sesame"),
        c("3"),
        c("86400"),
    );
    unsafe {
        nw_app_draft_set_name(app, name.as_ptr());
        nw_app_draft_set_value(app, 0, text_.as_ptr());
        // Hide text by default when opened.
        nw_app_draft_set_concealed(app, 0, true);
        nw_app_draft_set_value(app, 1, day.as_ptr());
        nw_app_draft_set_value(app, 3, most.as_ptr());
        nw_app_draft_set_value(app, 4, password.as_ptr());
        nw_app_save(app);
    }
    assert_eq!(shell.settled("Send saved"), NwProblem::None);
    assert_eq!(shell.names(), ["Wifi"]);
    let id = shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::None);
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::Sends);
        assert_eq!(nw_snapshot_item_kind(snapshot, 0), NwItemKind::TextSend);
        assert_eq!(nw_snapshot_detail_kind(snapshot), NwItemKind::TextSend);
        assert!(!nw_snapshot_detail_trashed(snapshot));
        c(&string(nw_snapshot_detail_id(snapshot)).unwrap())
    });
    assert_eq!(
        roles(&shell),
        [
            NwFieldRole::SendText,
            NwFieldRole::SendLink,
            NwFieldRole::SendDeletion,
            NwFieldRole::SendAccessCount,
            NwFieldRole::SendMaxAccessCount,
            NwFieldRole::SendPassword,
        ]
    );
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    shell.read(|snapshot| unsafe {
        // Hidden Send text and the Send link are both concealed in snapshots.
        assert!(nw_snapshot_detail_field_concealed(snapshot, 0));
        assert!(nw_snapshot_detail_field_value(snapshot, 0).is_null());
        assert!(nw_snapshot_detail_field_concealed(snapshot, 1));
        assert!(nw_snapshot_detail_field_value(snapshot, 1).is_null());
        let deleted_at: i64 = string(nw_snapshot_detail_field_value(snapshot, 2))
            .unwrap()
            .parse()
            .unwrap();
        assert!(
            (now + 86_000..now + 86_800).contains(&deleted_at),
            "{deleted_at}"
        );
        assert_eq!(
            string(nw_snapshot_detail_field_value(snapshot, 3)).as_deref(),
            Some("0")
        );
        assert_eq!(
            string(nw_snapshot_detail_field_value(snapshot, 4)).as_deref(),
            Some("3")
        );
        assert_eq!(
            string(nw_snapshot_detail_field_value(snapshot, 5)).as_deref(),
            Some("true")
        );
    });
    let reveal = |field: usize| {
        let value = unsafe { nw_app_reveal(app, id.as_ptr(), field) };
        let text = string(value);
        unsafe { nw_string_free(value) };
        text
    };
    assert_eq!(reveal(0).as_deref(), Some("the password is swordfish"));
    let link = reveal(1).expect("expected Send link");
    assert!(
        link.starts_with(&format!("{}/#/send/", account.server)),
        "{link}"
    );
    assert!(reveal(99).is_none());

    // Anonymous recipients can access the Send using the link and password.
    let received = tokio::runtime::Runtime::new().unwrap().block_on(async {
        assert!(
            nw_testkit::receive_send(&account.server, &link, None)
                .await
                .is_err(),
            "Send opened without password"
        );
        nw_testkit::receive_send(&account.server, &link, Some("open sesame"))
            .await
            .unwrap()
    });
    assert_eq!(received.name, "Wifi");
    assert_eq!(received.text.as_deref(), Some("the password is swordfish"));
    assert!(received.text_hidden);

    // MARK: editing a Send

    // Sends cannot be trashed.
    unsafe { nw_app_trash_selected(app) };
    assert_ne!(shell.settled("trash refused for Send"), NwProblem::None);
    unsafe { nw_app_remove_send_password(app) };
    assert_eq!(shell.settled("Send password removed"), NwProblem::None);
    assert!(!roles(&shell).contains(&NwFieldRole::SendPassword));

    unsafe { nw_app_edit_selected(app) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::Item);
        assert!(!nw_snapshot_draft_changed(snapshot));
    });
    shell.draft(|draft| unsafe {
        assert_eq!(string(nw_draft_name(draft)).as_deref(), Some("Wifi"));
        assert_eq!(
            string(nw_draft_field_value(draft, 0)).as_deref(),
            Some("the password is swordfish")
        );
        assert!(nw_draft_field_concealed(draft, 0));
        // Empty deletion/expiration fields leave existing dates unchanged.
        assert_eq!(string(nw_draft_field_value(draft, 1)).as_deref(), Some(""));
        assert_eq!(string(nw_draft_field_value(draft, 2)).as_deref(), Some(""));
    });
    let (renamed, new_text, yes) = (c("Guest wifi"), c("the password is marlin"), c("true"));
    let disabled = position(&shell, NwFieldRole::SendDisabled);
    unsafe {
        nw_app_draft_set_name(app, renamed.as_ptr());
        nw_app_draft_set_value(app, 0, new_text.as_ptr());
        nw_app_draft_set_concealed(app, 0, false);
        nw_app_draft_set_value(app, disabled, yes.as_ptr());
        nw_app_save(app);
    }
    assert_eq!(shell.settled("Send updated"), NwProblem::None);
    assert_eq!(shell.names(), ["Guest wifi"]);
    shell.read(|snapshot| unsafe {
        // Text is no longer hidden, so it appears directly in the snapshot.
        assert_eq!(
            string(nw_snapshot_detail_field_value(snapshot, 0)).as_deref(),
            Some("the password is marlin")
        );
    });
    assert!(roles(&shell).contains(&NwFieldRole::SendDisabled));
    // Updating a Send preserves its encryption key and shareable link.
    assert_eq!(reveal(1).as_deref(), Some(link.as_str()));

    // MARK: deleting a Send

    unsafe { nw_app_delete_selected(app) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_confirm(snapshot), NwConfirm::DeleteSend);
    });
    unsafe { nw_app_answer_confirm(app, true) };
    assert_eq!(shell.settled("Send deleted"), NwProblem::None);
    assert!(shell.names().is_empty());
    shell.read(|snapshot| unsafe {
        assert!(!nw_snapshot_has_detail(snapshot));
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::Sends);
    });

    // MARK: file Send and null safety

    unsafe { nw_app_new_send(app, NwItemKind::FileSend as u32) };
    assert_eq!(shell.draft_roles()[0], NwFieldRole::SendFile);
    let file = shell.dir.path().join("report.txt");
    std::fs::write(&file, b"the report").unwrap();
    let (name, path) = (c("Report"), c(file.to_str().unwrap()));
    unsafe {
        nw_app_draft_set_name(app, name.as_ptr());
        nw_app_draft_set_value(app, 0, path.as_ptr());
        nw_app_save(app);
    }
    assert_eq!(shell.settled("file Send saved"), NwProblem::None);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_detail_kind(snapshot), NwItemKind::FileSend);
        assert_eq!(
            nw_snapshot_detail_field_role(snapshot, 0),
            NwFieldRole::SendFile
        );
        assert_eq!(
            string(nw_snapshot_detail_field_value(snapshot, 0)).as_deref(),
            Some("report.txt")
        );
        assert_eq!(
            string(nw_snapshot_item_subtitle(snapshot, 0)).as_deref(),
            Some("report.txt")
        );
    });
    let nothing: *const NwApp = ptr::null();
    unsafe {
        nw_app_new_send(nothing, NwItemKind::TextSend as u32);
        nw_app_remove_send_password(nothing);
    }
}

#[test]
fn the_settings_are_read_offered_and_changed_through_the_c_abi() {
    // Setting kinds, canonical item kinds, and generator symbols are stateless queries.
    let kind = |setting: NwSetting| nw_setting_kind(setting as u32);
    assert_eq!(kind(NwSetting::LockTimeout), NwSettingKind::Duration);
    assert_eq!(kind(NwSetting::SyncInterval), NwSettingKind::Duration);
    assert_eq!(kind(NwSetting::ClearClipboard), NwSettingKind::Duration);
    assert_eq!(kind(NwSetting::LockWhenAway), NwSettingKind::YesOrNo);
    assert_eq!(kind(NwSetting::SshAgent), NwSettingKind::YesOrNo);
    assert_eq!(kind(NwSetting::SshAgentAsk), NwSettingKind::SshAsk);
    assert_eq!(kind(NwSetting::GeneratorLength), NwSettingKind::Count);
    assert_eq!(kind(NwSetting::GeneratorSymbols), NwSettingKind::YesOrNo);
    assert_eq!(nw_setting_kind(999), NwSettingKind::YesOrNo);

    let kinds: Vec<NwItemKind> = (0..nw_item_kind_count())
        .map(|index| nw_item_kind(index))
        .collect();
    assert_eq!(
        kinds,
        [
            NwItemKind::Login,
            NwItemKind::Card,
            NwItemKind::Identity,
            NwItemKind::SecureNote,
            NwItemKind::SshKey
        ]
    );
    assert_eq!(nw_item_kind(kinds.len()), NwItemKind::Other);
    assert_eq!(string(nw_generator_symbols()).as_deref(), Some("!@#$%^&*"));
    // Modifying settings requires an unlocked vault.
    let shell = Shell::open(false);
    let app = shell.app;
    let value = |setting: NwSetting| unsafe { nw_app_setting(app, setting as u32) };
    let choices = |setting: NwSetting| -> Vec<u64> {
        unsafe {
            (0..nw_app_setting_choice_count(app, setting as u32))
                .map(|index| nw_app_setting_choice(app, setting as u32, index))
                .collect()
        }
    };
    // Default values and preset choices.
    assert_eq!(value(NwSetting::LockTimeout), 3_600);
    assert_eq!(value(NwSetting::SyncInterval), 3_600);
    assert_eq!(value(NwSetting::ClearClipboard), 90);
    assert_eq!(value(NwSetting::WebsiteIcons), 1);
    assert_eq!(
        choices(NwSetting::LockTimeout),
        [60, 300, 900, 1_800, 3_600, 14_400, 0]
    );
    assert_eq!(choices(NwSetting::WebsiteIcons), [0, 1]);
    let before = shell.read(|snapshot| unsafe { nw_snapshot_settings_revision(snapshot) });

    // Setting updates take effect immediately, bump `settings_revision`, and persist to disk.
    unsafe { nw_app_set_setting(app, NwSetting::ClearClipboard as u32, 30) };
    assert_eq!(value(NwSetting::ClearClipboard), 30);
    assert_eq!(unsafe { nw_app_clear_clipboard_seconds(app) }, 30);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_settings_revision(snapshot), before + 1);
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::None);
    });
    let file = shell.dir.path().join("settings.json");
    let written: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(written["clear_clipboard_secs"], 30);
    assert_eq!(written["lock_timeout_secs"], 3_600);

    // Persisted settings carry an integrity signature.
    assert!(written["signature"].as_str().unwrap().starts_with("v1."));

    // Non-standard values are appended to the offered choices while active; rewriting settings
    // discards any unauthenticated external edits to `settings.json`.
    std::fs::write(
        &file,
        r#"{"lock_timeout_secs": 60, "something_else": {"slipped": "in"}}"#,
    )
    .unwrap();
    unsafe {
        nw_app_set_setting(app, NwSetting::LockTimeout as u32, 42);
        nw_app_set_setting(app, NwSetting::WebsiteIcons as u32, 0);
        nw_app_set_setting(app, NwSetting::SyncInterval as u32, 0);
    }
    assert_eq!(
        choices(NwSetting::LockTimeout),
        [60, 300, 900, 1_800, 3_600, 14_400, 0, 42]
    );
    assert_eq!(value(NwSetting::WebsiteIcons), 0);
    assert_eq!(value(NwSetting::SyncInterval), 0);
    let written: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(written["lock_timeout_secs"], 42);
    assert_eq!(written["website_icons"], false);
    assert_eq!(written["clear_clipboard_secs"], 30);
    assert!(written.get("something_else").is_none());
    assert!(written["signature"].as_str().unwrap().starts_with("v1."));
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_notice(snapshot), NwNotice::None);
    });

    // Invalid setting numbers and null app handles.
    unsafe {
        nw_app_set_setting(app, 99, 1);
        assert_eq!(nw_app_setting(app, 99), 0);
        assert_eq!(nw_app_setting_choice_count(app, 99), 0);
        assert_eq!(
            nw_app_setting_choice(app, NwSetting::LockTimeout as u32, 99),
            0
        );
        let nothing: *const NwApp = ptr::null();
        nw_app_set_setting(nothing, 0, 1);
        assert_eq!(nw_app_setting(nothing, 0), 0);
        assert_eq!(nw_snapshot_settings_revision(ptr::null()), 0);
    }
    // Linked field ID mapping works without an app handle.
    assert_eq!(nw_linked_field_role(100), NwFieldRole::Username);
    assert_eq!(nw_linked_field_role(101), NwFieldRole::Password);
    assert_eq!(nw_linked_field_role(305), NwFieldRole::CardNumber);
    assert_eq!(nw_linked_field_role(7), NwFieldRole::Custom);
}

#[test]
#[ignore = "needs NW_TEST_SERVER"]
fn collections_past_passwords_field_kinds_and_asking_again_through_the_c_abi() {
    use nw_testkit::LoginSpec;

    let (shell, account) = logged_in_shell();
    let app = shell.app;
    let password = c(&account.password);
    let detail_roles = |shell: &Shell| -> Vec<NwFieldRole> {
        shell.read(|snapshot| unsafe {
            (0..nw_snapshot_detail_field_count(snapshot))
                .map(|index| nw_snapshot_detail_field_role(snapshot, index))
                .collect()
        })
    };

    // MARK: organization collection

    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let organization = account.create_organization("Acme").await;
        account
            .create_organization_login(
                &organization,
                &LoginSpec {
                    name: "Shared login",
                    username: Some("team"),
                    password: Some("shared-password"),
                    ..LoginSpec::default()
                },
            )
            .await;
    });
    unsafe { nw_app_sync(app) };
    shell.until("organization item synced", |snapshot| unsafe {
        nw_snapshot_activity(snapshot) == NwActivity::Idle && nw_snapshot_item_count(snapshot) == 2
    });
    let collection = places(&shell)
        .iter()
        .position(|place| place.0 == NwScope::Collection)
        .expect("expected a collection entry in sidebar places");
    let collection_id = shell.read(|snapshot| unsafe {
        assert_eq!(
            string(nw_snapshot_place_name(snapshot, collection)).as_deref(),
            Some("Default collection")
        );
        assert_eq!(nw_snapshot_place_items(snapshot, collection), 1);
        // Only collections carry a display name here; other places are labeled by the shell.
        assert!(nw_snapshot_place_name(snapshot, 0).is_null());
        assert!(nw_snapshot_place_collection(snapshot, 0).is_null());
        assert!(nw_snapshot_scope_collection(snapshot).is_null());
        c(&string(nw_snapshot_place_collection(snapshot, collection)).unwrap())
    });
    unsafe { nw_app_set_scope_collection(app, collection_id.as_ptr()) };
    assert_eq!(shell.names(), ["Shared login"]);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::Collection);
        assert_eq!(
            string(nw_snapshot_scope_collection(snapshot)),
            Some(collection_id.to_str().unwrap().to_owned())
        );
    });
    shell.select("Shared login");
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_detail_collection_count(snapshot), 1);
        assert_eq!(
            string(nw_snapshot_detail_collection_name(snapshot, 0)).as_deref(),
            Some("Default collection")
        );
        assert!(nw_snapshot_detail_collection_name(snapshot, 1).is_null());
        assert_eq!(
            string(nw_snapshot_detail_organization(snapshot)).as_deref(),
            Some("Acme")
        );
    });
    // Creating a new personal item from a collection scope resets the scope to All.
    unsafe { nw_app_new_item(app, NwItemKind::Login as u32) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::All);
    });
    unsafe { nw_app_cancel_edit(app) };
    // Nonexistent collection IDs fall back to All.
    let missing = c("00000000-0000-0000-0000-000000000000");
    unsafe { nw_app_set_scope_collection(app, missing.as_ptr()) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::All);
    });

    // MARK: password history

    shell.select("GitHub");
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_detail_collection_count(snapshot), 0);
        assert_eq!(nw_snapshot_detail_past_password_count(snapshot), 0);
        assert!(!nw_snapshot_detail_needs_password(snapshot));
    });
    let id = shell.read(|snapshot| unsafe { c(&string(nw_snapshot_detail_id(snapshot)).unwrap()) });
    for new in ["hunter3", "hunter4"] {
        let new = c(new);
        unsafe {
            nw_app_edit_selected(app);
            nw_app_draft_set_value(app, 1, new.as_ptr());
            nw_app_save(app);
        }
        assert_eq!(shell.settled("password updated"), NwProblem::None);
    }
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_detail_past_password_count(snapshot), 2);
        assert!(nw_snapshot_detail_past_password_date(snapshot, 0) > 1_700_000_000);
        assert_eq!(nw_snapshot_detail_past_password_date(snapshot, 2), -1);
    });
    let past = |index: usize| {
        let value = unsafe { nw_app_past_password(app, id.as_ptr(), index) };
        let text = string(value);
        unsafe { nw_string_free(value) };
        text
    };
    // Newest first.
    assert_eq!(past(0).as_deref(), Some("hunter3"));
    assert_eq!(past(1).as_deref(), Some("hunter2"));
    assert_eq!(past(2), None);

    // MARK: custom field types

    unsafe {
        nw_app_edit_selected(app);
        nw_app_draft_add_field(app, NwFieldRole::CustomBoolean as u32);
        nw_app_draft_add_field(app, NwFieldRole::CustomLinked as u32);
    }
    let checkbox = shell.last_field(NwFieldRole::CustomBoolean);
    let link = shell.last_field(NwFieldRole::CustomLinked);
    assert_eq!(link, checkbox + 1, "new custom fields append in order");
    shell.draft(|draft| unsafe {
        assert!(nw_draft_can_add(draft, NwFieldRole::CustomBoolean as u32));
        assert!(nw_draft_can_add(draft, NwFieldRole::CustomLinked as u32));
        assert_eq!(
            string(nw_draft_field_value(draft, checkbox)).as_deref(),
            Some("false")
        );
        assert_eq!(nw_draft_field_choice_count(draft, checkbox), 2);
        // All custom field types have editable labels regardless of control type.
        assert_eq!(nw_draft_field_control(draft, checkbox), NwControl::YesOrNo);
        assert_eq!(nw_draft_field_control(draft, link), NwControl::Choice);
        assert!(nw_draft_field_named(draft, checkbox) && nw_draft_field_named(draft, link));
        assert_eq!(nw_draft_field_group(draft, checkbox), NwFieldGroup::Custom);
        assert!(!nw_draft_field_conceals(draft, checkbox));
        assert!(
            nw_draft_field_conceals(draft, checkbox - 1),
            "custom text field can toggle concealment"
        );
        // Login linked fields can link to username (100) or password (101).
        assert_eq!(nw_draft_field_choice_count(draft, link), 2);
        assert_eq!(
            string(nw_draft_field_choice(draft, link, 1)).as_deref(),
            Some("101")
        );
        assert!(nw_draft_field_can_remove(draft, checkbox));
        assert!(nw_draft_field_can_remove(draft, link));
    });
    let (agreed, yes, user, stands_for) = (c("Agreed"), c("true"), c("User"), c("100"));
    unsafe {
        nw_app_draft_set_label(app, checkbox, agreed.as_ptr());
        nw_app_draft_set_value(app, checkbox, yes.as_ptr());
        nw_app_draft_set_label(app, link, user.as_ptr());
    }
    // An unassigned linked field prevents saving.
    shell.read(|snapshot| unsafe { assert!(!nw_snapshot_draft_can_save(snapshot)) });
    unsafe {
        nw_app_draft_set_value(app, link, stands_for.as_ptr());
        nw_app_save(app);
    }
    assert_eq!(shell.settled("custom fields saved"), NwProblem::None);
    let roles = detail_roles(&shell);
    let checkbox = roles
        .iter()
        .position(|&role| role == NwFieldRole::CustomBoolean)
        .expect("expected custom boolean field");
    shell.read(|snapshot| unsafe {
        assert_eq!(
            string(nw_snapshot_detail_field_label(snapshot, checkbox)).as_deref(),
            Some("Agreed")
        );
        assert_eq!(
            string(nw_snapshot_detail_field_value(snapshot, checkbox)).as_deref(),
            Some("true")
        );
        assert_eq!(
            nw_snapshot_detail_field_role(snapshot, checkbox + 1),
            NwFieldRole::CustomLinked
        );
        assert_eq!(
            string(nw_snapshot_detail_field_value(snapshot, checkbox + 1)).as_deref(),
            Some("100")
        );
        // Existing custom fields remain intact.
        assert_eq!(
            string(nw_snapshot_detail_field_label(snapshot, checkbox - 2)).as_deref(),
            Some("Plan")
        );
    });

    // MARK: master password reprompt

    unsafe {
        nw_app_edit_selected(app);
        nw_app_draft_set_reprompt(app, true);
    }
    shell.draft(|draft| unsafe { assert!(nw_draft_reprompt(draft)) });
    unsafe { nw_app_save(app) };
    assert_eq!(shell.settled("reprompt enabled"), NwProblem::None);
    let reveal = |field: usize| {
        let value = unsafe { nw_app_reveal(app, id.as_ptr(), field) };
        let text = string(value);
        unsafe { nw_string_free(value) };
        text
    };
    shell.read(|snapshot| unsafe {
        assert!(nw_snapshot_detail_needs_password(snapshot));
        // Non-secret fields remain visible in the snapshot.
        assert_eq!(
            string(nw_snapshot_detail_field_value(snapshot, 0)).as_deref(),
            Some("octocat")
        );
    });
    // Concealed values and editing are blocked until reprompt succeeds.
    assert_eq!(reveal(1), None);
    assert_eq!(past(0), None);
    unsafe {
        assert!(nw_app_totp(app, id.as_ptr(), ptr::null_mut(), ptr::null_mut()).is_null());
        nw_app_edit_selected(app);
    }
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::None);
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::InvalidInput);
        // Direct refusal does not trigger a prompt; shells must call `nw_app_ready_for`.
        assert_eq!(nw_snapshot_password_ask(snapshot), NwPasswordAsk::None);
        assert!(nw_snapshot_password_ask_item(snapshot).is_null());
    });
    let ask = || shell.read(|snapshot| unsafe { nw_snapshot_password_ask(snapshot) });
    let ready =
        |wanted: NwWanted, field: usize| unsafe { nw_app_ready_for(app, wanted as u32, field) };
    // Consumes the granted deferred action after master password verification succeeds.
    let granted = || unsafe {
        let (mut wanted, mut index) = (NwWanted::Delete, usize::MAX);
        nw_app_take_granted(app, &raw mut wanted, &raw mut index).then_some((wanted, index))
    };
    assert_eq!(granted(), None, "no action deferred yet");

    // Non-concealed fields do not trigger a reprompt.
    assert!(ready(NwWanted::ShowField, 0), "username");
    assert!(ready(NwWanted::CopyField, 3), "URI");
    assert!(
        ready(NwWanted::ShowField, 99),
        "out-of-range field does not require reprompt"
    );
    assert_eq!(ask(), NwPasswordAsk::None);
    assert_eq!(
        granted(),
        None,
        "immediately ready actions are not queued in `take_granted`"
    );
    // Secrets, TOTP, password history, attachments, and editing trigger a reprompt.
    assert!(!ready(NwWanted::ShowField, 1), "password");
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_password_ask(snapshot), NwPasswordAsk::Wanted);
        assert_eq!(
            string(nw_snapshot_password_ask_item(snapshot)).as_deref(),
            Some("GitHub")
        );
    });
    assert!(!ready(NwWanted::CopyField, 2), "TOTP code");
    assert!(!ready(NwWanted::ShowPastPassword, 0));
    assert!(!ready(NwWanted::SaveAttachment, 0));
    assert!(!ready(NwWanted::RemoveAttachment, 0));
    assert!(!ready(NwWanted::Editor, 0));
    assert!(!ready(NwWanted::CopyPastPassword, 3));
    assert!(
        !unsafe { nw_app_ready_for(app, 99, 0) },
        "unknown NwWanted discriminant"
    );
    assert_eq!(ask(), NwPasswordAsk::Wanted);
    assert_eq!(granted(), None, "nothing granted before verification");

    // Wrong password sets `NW_PASSWORD_ASK_WRONG` without setting a top-level problem.
    let wrong = c("not the password");
    unsafe { nw_app_confirm_password(app, wrong.as_ptr()) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_activity(snapshot), NwActivity::Verifying);
        assert_eq!(nw_snapshot_password_ask(snapshot), NwPasswordAsk::Checking);
    });
    assert_eq!(shell.settled("wrong password rejected"), NwProblem::None);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_password_ask(snapshot), NwPasswordAsk::Wrong);
        assert!(nw_snapshot_detail_needs_password(snapshot));
    });
    assert_eq!(reveal(1), None);
    assert_eq!(granted(), None, "wrong password grants nothing");

    unsafe { nw_app_confirm_password(app, password.as_ptr()) };
    assert_eq!(shell.settled("password accepted"), NwProblem::None);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_password_ask(snapshot), NwPasswordAsk::None);
        assert!(!nw_snapshot_detail_needs_password(snapshot));
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::Unlocked);
    });
    // Returns the most recently requested action once.
    assert_eq!(granted(), Some((NwWanted::CopyPastPassword, 3)));
    assert_eq!(granted(), None);
    assert!(ready(NwWanted::ShowField, 1));
    assert!(ready(NwWanted::Editor, 0));
    assert_eq!(granted(), None);
    assert_eq!(reveal(1).as_deref(), Some("hunter4"));
    assert_eq!(past(0).as_deref(), Some("hunter3"));
    unsafe {
        let code = nw_app_totp(app, id.as_ptr(), ptr::null_mut(), ptr::null_mut());
        assert!(!code.is_null());
        nw_string_free(code);
    }
    // Reprompt clearance resets when switching away to another item.
    shell.select("Shared login");
    shell.select("GitHub");
    shell.read(|snapshot| unsafe { assert!(nw_snapshot_detail_needs_password(snapshot)) });
    assert_eq!(reveal(1), None);

    // Declining cancels the prompt and discards the pending action.
    assert!(!ready(NwWanted::ShowPastPassword, 0));
    assert_eq!(ask(), NwPasswordAsk::Wanted);
    unsafe { nw_app_decline_password(app) };
    assert_eq!(ask(), NwPasswordAsk::None);
    assert_eq!(granted(), None, "declining clears pending action");
    shell.read(|snapshot| unsafe { assert!(nw_snapshot_detail_needs_password(snapshot)) });
    // Unsolicited password confirmation is rejected.
    unsafe { nw_app_confirm_password(app, password.as_ptr()) };
    assert_eq!(
        shell.settled("unsolicited confirm rejected"),
        NwProblem::InvalidInput
    );
    shell.read(|snapshot| unsafe { assert!(nw_snapshot_detail_needs_password(snapshot)) });
    // Selecting another item cancels an active reprompt.
    assert!(!ready(NwWanted::Editor, 0));
    assert_eq!(ask(), NwPasswordAsk::Wanted);
    shell.select("Shared login");
    assert_eq!(ask(), NwPasswordAsk::None);
    assert!(ready(NwWanted::ShowField, 1), "unprotected item");
    shell.select("GitHub");
    assert_eq!(ask(), NwPasswordAsk::None);
    assert_eq!(granted(), None);
    // Unconsumed granted actions expire if selection changes before `nw_app_take_granted`.
    assert!(!ready(NwWanted::CopyField, 1));
    unsafe { nw_app_confirm_password(app, password.as_ptr()) };
    assert_eq!(shell.settled("password accepted"), NwProblem::None);
    shell.select("Shared login");
    assert_eq!(granted(), None);
    shell.select("GitHub");
    assert_eq!(granted(), None);
    shell.read(|snapshot| unsafe { assert!(nw_snapshot_detail_needs_password(snapshot)) });

    // Trashing and removing attachments also enforce reprompt in the core.
    let listed = |name: &str| shell.names().iter().any(|listed| listed == name);
    // Attachment removal checks reprompt before checking attachment bounds.
    unsafe { nw_app_remove_attachment(app, 0) };
    assert_eq!(
        shell.settled("attachment removal rejected"),
        NwProblem::InvalidInput
    );
    unsafe { nw_app_trash_selected(app) };
    assert_eq!(shell.settled("trash rejected"), NwProblem::InvalidInput);
    assert_eq!(ask(), NwPasswordAsk::None);
    assert!(listed("GitHub"));
    // Non-trashed items cannot be deleted anyway, so `Delete` doesn't prompt; `Trash` does.
    assert!(ready(NwWanted::Delete, 0));
    assert_eq!(ask(), NwPasswordAsk::None);
    assert!(!ready(NwWanted::Trash, 0));
    assert_eq!(ask(), NwPasswordAsk::Wanted);
    unsafe { nw_app_confirm_password(app, password.as_ptr()) };
    assert_eq!(shell.settled("password accepted"), NwProblem::None);
    assert_eq!(granted(), Some((NwWanted::Trash, 0)));
    assert!(ready(NwWanted::Trash, 0));
    unsafe { nw_app_trash_selected(app) };
    assert_eq!(shell.settled("item trashed"), NwProblem::None);
    assert!(!listed("GitHub"));

    // Permanent deletion from Trash also enforces reprompt.
    unsafe { nw_app_set_scope(app, NwScope::Trash as u32) };
    shell.select("GitHub");
    shell.read(|snapshot| unsafe {
        assert!(nw_snapshot_detail_trashed(snapshot));
        assert!(nw_snapshot_detail_needs_password(snapshot));
    });
    unsafe { nw_app_delete_selected(app) };
    assert_eq!(shell.settled("deletion rejected"), NwProblem::InvalidInput);
    assert!(listed("GitHub"));
    assert!(ready(NwWanted::Trash, 0), "already trashed");
    assert!(!ready(NwWanted::Delete, 0));
    assert_eq!(ask(), NwPasswordAsk::Wanted);
    unsafe { nw_app_decline_password(app) };
    assert_eq!(ask(), NwPasswordAsk::None);
    // Restoring from Trash is non-destructive and requires no reprompt.
    unsafe { nw_app_restore_selected(app) };
    assert_eq!(shell.settled("item restored"), NwProblem::None);
    unsafe { nw_app_set_scope(app, NwScope::All as u32) };
    shell.select("GitHub");
    shell.read(|snapshot| unsafe { assert!(nw_snapshot_detail_needs_password(snapshot)) });

    // Confirming allows opening the editor and turning reprompt off.
    assert!(!ready(NwWanted::Editor, 0));
    unsafe { nw_app_confirm_password(app, password.as_ptr()) };
    assert_eq!(shell.settled("password accepted"), NwProblem::None);
    assert_eq!(granted(), Some((NwWanted::Editor, 0)));
    unsafe {
        nw_app_edit_selected(app);
        nw_app_draft_set_reprompt(app, false);
        nw_app_save(app);
    }
    assert_eq!(shell.settled("reprompt disabled"), NwProblem::None);
    shell.select("Shared login");
    shell.select("GitHub");
    shell.read(|snapshot| unsafe { assert!(!nw_snapshot_detail_needs_password(snapshot)) });
    assert!(ready(NwWanted::ShowField, 1));
    assert_eq!(reveal(1).as_deref(), Some("hunter4"));

    let nothing: *const NwApp = ptr::null();
    unsafe {
        assert!(!nw_app_take_granted(
            nothing,
            ptr::null_mut(),
            ptr::null_mut()
        ));
        assert!(!nw_app_take_granted(app, ptr::null_mut(), ptr::null_mut()));
    }
    unsafe {
        nw_app_confirm_password(nothing, password.as_ptr());
        nw_app_confirm_password(app, ptr::null());
        nw_app_decline_password(nothing);
        assert!(!nw_app_ready_for(nothing, NwWanted::ShowField as u32, 0));
        nw_app_set_scope_collection(nothing, missing.as_ptr());
        nw_app_draft_set_reprompt(nothing, true);
        assert!(nw_app_past_password(nothing, id.as_ptr(), 0).is_null());
        let none: *const NwSnapshot = ptr::null();
        assert!(!nw_snapshot_detail_needs_password(none));
        assert_eq!(nw_snapshot_password_ask(none), NwPasswordAsk::None);
        assert!(nw_snapshot_password_ask_item(none).is_null());
        assert_eq!(nw_snapshot_detail_collection_count(none), 0);
        assert_eq!(nw_snapshot_detail_past_password_count(none), 0);
        assert!(nw_snapshot_place_name(none, 0).is_null());
        assert!(!nw_draft_reprompt(ptr::null()));
    }
}

#[test]
#[ignore = "needs NW_TEST_SERVER"]
fn a_vault_is_unlocked_with_the_devices_secret_through_the_c_abi() {
    let (shell, account) = logged_in_shell();
    let app = shell.app;
    let (secret, wrong) = ([7_u8; 32], [8_u8; 32]);
    let given = b"opaque platform handle for recreating the device secret";
    let handle = |app: *const NwApp| -> Option<Vec<u8>> {
        let mut length = 0_usize;
        unsafe {
            let bytes = nw_app_device_unlock_handle(app, &mut length);
            if bytes.is_null() {
                return None;
            }
            let copy = std::slice::from_raw_parts(bytes, length).to_vec();
            nw_bytes_free(bytes, length);
            Some(copy)
        }
    };
    let is_set_up =
        |shell: &Shell| shell.read(|snapshot| unsafe { nw_snapshot_device_unlock(snapshot) });

    assert!(!is_set_up(&shell));
    assert_eq!(handle(app), None);
    let password = c(&account.password);
    let enable = |length: usize, password: &CStr| unsafe {
        nw_app_enable_device_unlock(
            app,
            secret.as_ptr(),
            length,
            given.as_ptr(),
            given.len(),
            password.as_ptr(),
        )
    };
    // Enabling device unlock requires the master password even while unlocked.
    enable(secret.len(), &c("not the master password"));
    assert_eq!(
        shell.settled("wrong password rejected"),
        NwProblem::WrongPassword
    );
    assert!(!is_set_up(&shell));
    // Secrets shorter than 32 bytes are rejected.
    enable(16, &password);
    assert_eq!(
        shell.settled("short secret rejected"),
        NwProblem::InvalidInput
    );
    assert!(!is_set_up(&shell));

    enable(secret.len(), &password);
    assert_eq!(shell.settled("device unlock enabled"), NwProblem::None);
    assert!(is_set_up(&shell));
    assert_eq!(handle(app).as_deref(), Some(given.as_slice()));

    // Device unlock remains advertised on the lock screen.
    unsafe { nw_app_lock(app) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::Locked);
        assert!(nw_snapshot_device_unlock(snapshot));
    });
    // Wrong secret fails; the registered secret unlocks synchronously.
    unsafe { nw_app_unlock_with_device(app, wrong.as_ptr(), wrong.len()) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::Locked);
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::InvalidInput);
    });
    unsafe { nw_app_unlock_with_device(app, secret.as_ptr(), secret.len()) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::Unlocked);
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::None);
        assert_eq!(nw_snapshot_activity(snapshot), NwActivity::Idle);
    });
    assert_eq!(shell.names(), ["GitHub"]);
    // Master password unlock still works.
    let password = c(&account.password);
    unsafe {
        nw_app_lock(app);
        nw_app_unlock(app, password.as_ptr());
    }
    shell.until("unlocked with password", |snapshot| unsafe {
        nw_snapshot_screen(snapshot) == NwScreen::Unlocked
    });

    // MARK: settings cannot be modified while locked

    let can_change = |shell: &Shell| {
        shell
            .read(|snapshot| unsafe { nw_snapshot_can(snapshot, NwCommand::ChangeSettings as u32) })
    };
    let timeout = || unsafe { nw_app_setting(app, NwSetting::LockTimeout as u32) };
    let problem = |shell: &Shell| shell.read(|snapshot| unsafe { nw_snapshot_problem(snapshot) });
    assert!(can_change(&shell));
    let (usual, other) = (timeout(), 900);
    assert_ne!(usual, other);
    unsafe { nw_app_lock(app) };
    assert!(!can_change(&shell));
    // Direct setting writes while locked fail with Locked and bump `settings_revision` so the
    // shell reverts its UI control.
    let revision = shell.read(|snapshot| unsafe { nw_snapshot_settings_revision(snapshot) });
    unsafe { nw_app_set_setting(app, NwSetting::LockTimeout as u32, other) };
    assert_eq!(problem(&shell), NwProblem::Locked);
    assert_eq!(timeout(), usual);
    shell.read(|snapshot| unsafe {
        assert!(nw_snapshot_settings_revision(snapshot) > revision);
    });
    // Disabling device unlock is also blocked while locked.
    unsafe { nw_app_disable_device_unlock(app) };
    assert_eq!(problem(&shell), NwProblem::Locked);
    assert!(is_set_up(&shell));
    assert_eq!(handle(app).as_deref(), Some(given.as_slice()));
    // Once unlocked, settings can be updated again.
    unsafe { nw_app_unlock_with_device(app, secret.as_ptr(), secret.len()) };
    assert!(can_change(&shell));
    unsafe { nw_app_set_setting(app, NwSetting::LockTimeout as u32, other) };
    assert_eq!(problem(&shell), NwProblem::None);
    assert_eq!(timeout(), other);
    unsafe { nw_app_set_setting(app, NwSetting::LockTimeout as u32, usual) };

    // MARK: automatic biometric unlock prompt on window activation

    let asks = |shell: &Shell| shell.read(|snapshot| unsafe { nw_snapshot_asks_device(snapshot) });
    let screen = |shell: &Shell| shell.read(|snapshot| unsafe { nw_snapshot_screen(snapshot) });
    let answered = |answer: NwDeviceAnswer, secret: *const u8, length: usize| unsafe {
        nw_app_device_answered(app, 0, answer as u32, secret, length);
    };
    // Activating an unlocked window does not prompt.
    unsafe { nw_app_note_present(app) };
    assert!(!asks(&shell));
    // Locking manually does not immediately re-prompt.
    unsafe { nw_app_lock(app) };
    assert!(!asks(&shell));
    // Returning to the locked window triggers an automatic prompt.
    unsafe { nw_app_note_present(app) };
    assert!(asks(&shell));
    // Temporary unavailability clears the prompt and allows retrying on next activation.
    answered(NwDeviceAnswer::Unavailable, ptr::null(), 0);
    assert!(!asks(&shell));
    unsafe { nw_app_note_present(app) };
    assert!(asks(&shell));
    // Declining suppresses auto-prompt until the vault unlocks and locks again (preventing
    // prompt loops when dismissing the OS biometric sheet refocuses the window).
    answered(NwDeviceAnswer::Declined, ptr::null(), 0);
    assert!(!asks(&shell));
    unsafe { nw_app_note_present(app) };
    assert!(!asks(&shell));
    assert_eq!(screen(&shell), NwScreen::Locked);
    // Manual biometric unlock still works after declining auto-prompt.
    answered(NwDeviceAnswer::Proved, secret.as_ptr(), secret.len());
    assert_eq!(screen(&shell), NwScreen::Unlocked);
    // Locking again re-arms auto-prompt. A `Proved` answer without a secret does not unlock.
    unsafe {
        nw_app_lock(app);
        nw_app_note_present(app);
    }
    assert!(asks(&shell));
    answered(NwDeviceAnswer::Proved, ptr::null(), 0);
    assert!(!asks(&shell));
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::Locked);
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::None);
    });
    unsafe {
        nw_app_note_present(ptr::null());
        assert!(!nw_snapshot_asks_device(ptr::null()));
        nw_app_unlock(app, password.as_ptr());
    }
    shell.until("unlocked with password", |snapshot| unsafe {
        nw_snapshot_screen(snapshot) == NwScreen::Unlocked
            && nw_snapshot_activity(snapshot) == NwActivity::Idle
    });

    // After disabling device unlock, the secret is rejected and no auto-prompt fires.
    unsafe { nw_app_disable_device_unlock(app) };
    assert!(!is_set_up(&shell));
    assert_eq!(handle(app), None);
    unsafe {
        nw_app_lock(app);
        nw_app_note_present(app);
    }
    assert!(!asks(&shell));
    unsafe {
        nw_app_unlock_with_device(app, secret.as_ptr(), secret.len());
    }
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::Locked);
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::InvalidInput);
    });

    // Null pointer edge cases.
    let nothing: *const NwApp = ptr::null();
    let mut length = 0_usize;
    unsafe {
        let word = password.as_ptr();
        nw_app_enable_device_unlock(
            nothing,
            secret.as_ptr(),
            32,
            given.as_ptr(),
            given.len(),
            word,
        );
        nw_app_enable_device_unlock(app, ptr::null(), 32, given.as_ptr(), given.len(), word);
        nw_app_enable_device_unlock(app, secret.as_ptr(), 32, ptr::null(), 0, word);
        // Null password is ignored.
        nw_app_enable_device_unlock(
            app,
            secret.as_ptr(),
            32,
            given.as_ptr(),
            given.len(),
            ptr::null(),
        );
        nw_app_unlock_with_device(nothing, secret.as_ptr(), 32);
        nw_app_unlock_with_device(app, ptr::null(), 32);
        nw_app_disable_device_unlock(nothing);
        assert!(nw_app_device_unlock_handle(nothing, &mut length).is_null());
        assert!(nw_app_device_unlock_handle(app, ptr::null_mut()).is_null());
        assert!(!nw_snapshot_device_unlock(ptr::null()));
    }
    shell.read(|snapshot| unsafe { assert!(!nw_snapshot_device_unlock(snapshot)) });
}

#[test]
fn whether_updates_are_checked_is_a_setting_read_even_while_the_vault_is_closed() {
    // On by default, and readable while logged out, when a shell schedules its first check.
    let nobodys = Shell::new(false);
    unsafe {
        assert_eq!(
            nw_app_setting(nobodys.app, NwSetting::UpdateChecks as u32),
            1
        )
    };

    // Changed with the vault open, and still believed once it is locked again.
    let shell = Shell::open(false);
    let value = || unsafe { nw_app_setting(shell.app, NwSetting::UpdateChecks as u32) };
    assert_eq!(value(), 1);
    unsafe { nw_app_set_setting(shell.app, NwSetting::UpdateChecks as u32, 0) };
    assert_eq!(value(), 0);
    let written: serde_json::Value =
        serde_json::from_slice(&std::fs::read(shell.dir.path().join("settings.json")).unwrap())
            .unwrap();
    assert_eq!(written["update_checks"], false);
    unsafe { nw_app_lock(shell.app) };
    shell.until("lock screen", |snapshot| unsafe {
        nw_snapshot_screen(snapshot) == NwScreen::Locked
    });
    assert_eq!(value(), 0);
}

#[test]
fn a_build_that_may_not_type_has_auto_type_off_and_cannot_turn_it_on() {
    let shell = Shell::open(false);
    let value = || unsafe { nw_app_setting(shell.app, NwSetting::Autotype as u32) };
    unsafe { nw_app_set_setting(shell.app, NwSetting::Autotype as u32, 1) };
    assert_eq!(value(), 1);

    // Declared by a Mac App Store build right after it starts.
    unsafe { nw_app_set_types_into_apps(shell.app, false) };
    assert_eq!(value(), 0);
    unsafe { nw_app_set_setting(shell.app, NwSetting::Autotype as u32, 1) };
    assert_eq!(value(), 0);

    // Ignored for a null app.
    unsafe { nw_app_set_types_into_apps(std::ptr::null(), false) };
}

#[test]
fn an_update_list_is_read_only_when_it_is_authentic() {
    // The list `.github/scripts/update-list.mjs` wrote with a test key; see `nw_core::update`.
    const LIST: &[u8] = include_bytes!("../../nw-core/tests/vectors/update/update.json");
    let key = c("GX9rI+FshTLGq8g4+s1ep4m+DHaykgM0A5v6iz02jWE=");
    let mut problem = NwProblem::Internal;
    unsafe {
        let list = nw_update_list_read(
            LIST.as_ptr(),
            LIST.len(),
            key.as_ptr(),
            NwArchitecture::X64 as u32,
            &mut problem,
        );
        assert!(!list.is_null());
        assert_eq!(problem, NwProblem::None);
        assert!(nw_update_list_newer(list));
        assert_eq!(
            string(nw_update_list_version(list)).as_deref(),
            Some("9.8.7")
        );
        assert_eq!(
            string(nw_update_list_page(list)).as_deref(),
            Some("https://github.com/hronro/nativewarden/releases/tag/v9.8.7")
        );
        assert!(
            string(nw_update_list_notes(list))
                .unwrap()
                .contains("Something better.")
        );
        assert!(
            string(nw_update_list_installer_url(list))
                .unwrap()
                .ends_with("NativeWarden-9.8.7-windows-x64-setup.exe")
        );
        assert_eq!(nw_update_list_installer_size(list), 18);
        assert_eq!(
            string(nw_update_list_installer_sha256(list)).as_deref(),
            Some("9343defecdcf916dfbc094bafd8c560ba81a8c686ea0f9792c894f82ca831453")
        );
        nw_update_list_free(list);

        // Another key, a changed byte, an unknown architecture, and null inputs give nothing.
        let other = c("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        let refused =
            nw_update_list_read(LIST.as_ptr(), LIST.len(), other.as_ptr(), 0, &mut problem);
        assert!(refused.is_null());
        assert_ne!(problem, NwProblem::None);
        let mut changed = LIST.to_vec();
        let at = changed.iter().position(|byte| *byte == b'"').unwrap() + 20;
        changed[at] = if changed[at] == b'A' { b'B' } else { b'A' };
        assert!(
            nw_update_list_read(
                changed.as_ptr(),
                changed.len(),
                key.as_ptr(),
                0,
                &mut problem
            )
            .is_null()
        );
        assert!(
            nw_update_list_read(LIST.as_ptr(), LIST.len(), key.as_ptr(), 7, &mut problem).is_null()
        );
        assert_eq!(problem, NwProblem::InvalidInput);
        assert!(nw_update_list_read(ptr::null(), 0, key.as_ptr(), 0, ptr::null_mut()).is_null());
        assert!(
            nw_update_list_read(LIST.as_ptr(), LIST.len(), ptr::null(), 0, ptr::null_mut())
                .is_null()
        );
        assert!(!nw_update_list_newer(ptr::null()));
        assert!(nw_update_list_version(ptr::null()).is_null());
        assert_eq!(nw_update_list_installer_size(ptr::null()), 0);
        nw_update_list_free(ptr::null_mut());
    }
}

#[test]
fn whether_the_app_keeps_an_icon_in_the_menu_bar_is_a_setting_through_the_c_abi() {
    // Settings are read-only while logged out and return defaults.
    let nobodys = Shell::new(false);
    nobodys.read(|snapshot| unsafe {
        assert!(!nw_snapshot_can(snapshot, NwCommand::ChangeSettings as u32));
    });
    unsafe {
        assert_eq!(nw_app_setting(nobodys.app, NwSetting::StatusIcon as u32), 1);
        nw_app_set_setting(nobodys.app, NwSetting::StatusIcon as u32, 0);
        assert_eq!(nw_app_setting(nobodys.app, NwSetting::StatusIcon as u32), 1);
    }
    nobodys.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::NotLoggedIn);
    });
    assert!(!nobodys.dir.path().join("settings.json").exists());

    // Settings can be changed only while the vault is unlocked.
    let shell = Shell::open(false);
    let value = |setting: NwSetting| unsafe { nw_app_setting(shell.app, setting as u32) };
    shell.read(|snapshot| unsafe {
        assert!(nw_snapshot_can(snapshot, NwCommand::ChangeSettings as u32));
    });
    // Status icon defaults to enabled.
    assert_eq!(value(NwSetting::StatusIcon), 1);
    // With status icon enabled, background launches start hidden; user launches show the window.
    unsafe {
        assert!(nw_app_starts_quietly(shell.app, false));
        assert!(!nw_app_starts_quietly(shell.app, true));
        assert!(!nw_app_starts_quietly(ptr::null(), false));
    }
    unsafe { nw_app_set_setting(shell.app, NwSetting::StatusIcon as u32, 0) };
    assert_eq!(value(NwSetting::StatusIcon), 0);
    // Without a status icon, the app always opens its window at startup.
    unsafe {
        assert!(!nw_app_starts_quietly(shell.app, false));
        assert!(!nw_app_starts_quietly(shell.app, true));
    }
    // Lock-when-away defaults to enabled and can be toggled.
    assert_eq!(value(NwSetting::LockWhenAway), 1);
    unsafe {
        nw_app_set_setting(shell.app, NwSetting::LockWhenAway as u32, 0);
        // `nw_app_note_away` is safe with LockWhenAway disabled or null app.
        nw_app_note_away(shell.app);
        nw_app_note_away(ptr::null());
    }
    assert_eq!(value(NwSetting::LockWhenAway), 0);
    // Out-of-range setting numbers return 0.
    assert_eq!(unsafe { nw_app_setting(shell.app, u32::MAX) }, 0);
}

/// Verifies that tampering with `settings.json` while locked is detected on unlock, resets all
/// settings to defaults, and raises `NW_NOTICE_SETTINGS_RESET` until dismissed.
#[test]
fn settings_that_something_else_changed_are_reset_and_said_through_the_c_abi() {
    let (shell, password) = Shell::opened(false);
    let app = shell.app;
    let timeout = || unsafe { nw_app_setting(app, NwSetting::LockTimeout as u32) };
    let notice = |shell: &Shell| shell.read(|snapshot| unsafe { nw_snapshot_notice(snapshot) });
    let revision =
        |shell: &Shell| shell.read(|snapshot| unsafe { nw_snapshot_settings_revision(snapshot) });
    let file = shell.dir.path().join("settings.json");

    unsafe { nw_app_set_setting(app, NwSetting::LockTimeout as u32, 300) };
    assert_eq!(timeout(), 300);
    // Unmodified signed settings load cleanly without a notice.
    unsafe { nw_app_lock(app) };
    shell.unlock(&password);
    assert_eq!(notice(&shell), NwNotice::None);
    assert_eq!(timeout(), 300);

    // Tamper with `settings.json` while locked to disable auto-lock.
    unsafe { nw_app_lock(app) };
    let mut altered: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    altered["lock_timeout_secs"] = 0.into();
    std::fs::write(&file, serde_json::to_vec(&altered).unwrap()).unwrap();
    let before = revision(&shell);
    shell.unlock(&password);
    assert_eq!(notice(&shell), NwNotice::SettingsReset);
    assert_eq!(timeout(), 3_600);
    assert!(
        revision(&shell) > before,
        "settings_revision should bump on reset"
    );
    assert!(!file.exists());
    // Notice persists across lock/unlock until explicitly dismissed.
    unsafe { nw_app_lock(app) };
    assert_eq!(notice(&shell), NwNotice::SettingsReset);
    shell.unlock(&password);
    assert_eq!(notice(&shell), NwNotice::SettingsReset);
    unsafe { nw_app_dismiss_notice(app) };
    assert_eq!(notice(&shell), NwNotice::None);
    // Subsequent settings changes work normally.
    unsafe { nw_app_set_setting(app, NwSetting::LockTimeout as u32, 900) };
    unsafe { nw_app_lock(app) };
    shell.unlock(&password);
    assert_eq!(timeout(), 900);
    assert_eq!(notice(&shell), NwNotice::None);

    // Null pointer edge cases.
    unsafe {
        nw_app_dismiss_notice(ptr::null());
        assert_eq!(nw_snapshot_notice(ptr::null()), NwNotice::None);
    }
}

#[test]
fn what_a_generated_password_is_made_of_is_set_through_the_c_abi() {
    let shell = Shell::open(false);
    let app = shell.app;
    let value = |setting: NwSetting| unsafe { nw_app_setting(app, setting as u32) };
    let set = |setting: NwSetting, to: u64| unsafe { nw_app_set_setting(app, setting as u32, to) };
    let generate = || owned(unsafe { nw_app_generate_password(app) }).unwrap();
    let problem = |shell: &Shell| shell.read(|snapshot| unsafe { nw_snapshot_problem(snapshot) });
    const KINDS: [NwSetting; 4] = [
        NwSetting::GeneratorLowercase,
        NwSetting::GeneratorUppercase,
        NwSetting::GeneratorDigits,
        NwSetting::GeneratorSymbols,
    ];

    // Defaults: 20 characters with all four character classes enabled.
    assert_eq!(value(NwSetting::GeneratorLength), 20);
    assert!(KINDS.iter().all(|kind| value(*kind) == 1));
    assert_eq!(value(NwSetting::GeneratorAvoidAmbiguous), 0);
    let choices: Vec<u64> = unsafe {
        (0..nw_app_setting_choice_count(app, NwSetting::GeneratorLength as u32))
            .map(|index| nw_app_setting_choice(app, NwSetting::GeneratorLength as u32, index))
            .collect()
    };
    assert_eq!(choices.first(), Some(&8));
    assert_eq!(choices.last(), Some(&128));
    assert!(choices.contains(&20));
    let password = generate();
    assert_eq!(password.len(), 20);
    assert_ne!(generate(), password, "each call generates a fresh password");

    // 32 digits only, then excluding ambiguous digits.
    set(NwSetting::GeneratorLength, 32);
    for kind in [
        NwSetting::GeneratorLowercase,
        NwSetting::GeneratorUppercase,
        NwSetting::GeneratorSymbols,
    ] {
        set(kind, 0);
    }
    assert_eq!(problem(&shell), NwProblem::None);
    let digits = generate();
    assert_eq!(digits.len(), 32);
    assert!(digits.bytes().all(|byte| byte.is_ascii_digit()), "{digits}");
    set(NwSetting::GeneratorAvoidAmbiguous, 1);
    for _ in 0..20 {
        let digits = generate();
        assert!(!digits.contains(['0', '1']), "{digits}");
    }

    // Cannot disable the last remaining character class.
    set(NwSetting::GeneratorDigits, 0);
    assert_eq!(problem(&shell), NwProblem::InvalidInput);
    assert_eq!(value(NwSetting::GeneratorDigits), 1);
    assert_eq!(generate().len(), 32);
    // Out-of-bounds password lengths are rejected.
    for length in [0, 500] {
        set(NwSetting::GeneratorLength, length);
        assert_eq!(problem(&shell), NwProblem::InvalidInput, "{length}");
        assert_eq!(value(NwSetting::GeneratorLength), 32);
    }
    // A valid setting change clears the previous problem.
    set(NwSetting::GeneratorLength, 12);
    assert_eq!(problem(&shell), NwProblem::None);

    // Generator preferences persist in `settings.json`.
    let written = std::fs::read_to_string(shell.dir.path().join("settings.json")).unwrap();
    let written: serde_json::Value = serde_json::from_str(&written).unwrap();
    assert_eq!(written["generator"]["length"], 12);
    assert_eq!(written["generator"]["digits"], true);
    assert_eq!(written["generator"]["lowercase"], false);
    assert_eq!(written["generator"]["avoid_ambiguous"], true);

    unsafe { assert!(nw_app_generate_password(ptr::null()).is_null()) };
}

// ---------------------------------------------------------------------------------------------
// SSH agent
// ---------------------------------------------------------------------------------------------

/// Copies an owned C string returned by the library and frees it with `nw_string_free`.
fn owned(pointer: *mut c_char) -> Option<String> {
    let text = string(pointer);
    // SAFETY: `pointer` is null or owned by the library and unused afterward.
    unsafe { nw_string_free(pointer) };
    text
}

/// An area of the screen as a shell captures it: white, `height` rows of pixels `stride` bytes
/// apart, showing a QR code that says `text` if there is one. Each square of the code is three
/// pixels wide.
fn area(height: usize, stride: usize, text: Option<&str>) -> Vec<u8> {
    let mut pixels = vec![0xFF; stride * height];
    if let Some(text) = text {
        let code = qrcode::QrCode::new(text).unwrap();
        for y in 0..code.width() * 3 {
            for x in 0..code.width() * 3 {
                if code[(x / 3, y / 3)] == qrcode::Color::Dark {
                    let at = (20 + y) * stride + (40 + x) * 4;
                    pixels[at..at + 3].fill(0);
                }
            }
        }
    }
    pixels
}

#[test]
fn an_authenticator_key_is_scanned_from_a_picture_of_an_area_of_the_screen() {
    const KEY: &str = "otpauth://totp/Example:octocat?secret=JBSWY3DPEHPK3PXP&issuer=Example";
    let shell = Shell::open(false);
    let app = shell.app;
    let revision = || shell.read(|snapshot| unsafe { nw_snapshot_draft_revision(snapshot) });
    let key = || {
        let field = shell.last_field(NwFieldRole::Totp);
        shell.draft(|draft| unsafe { string(nw_draft_field_value(draft, field)).unwrap() })
    };
    // Waits for a scan to say what was wrong, and returns it.
    let complaint = |what: &str| {
        shell.until(what, |snapshot| unsafe {
            nw_snapshot_problem(snapshot) == NwProblem::InvalidInput
        });
        shell.read(|snapshot| unsafe { string(nw_snapshot_problem_detail(snapshot)).unwrap() })
    };

    // An area that shows the code, in rows that are padded, and one that shows nothing.
    let (blank, shown) = (area(48, 256, None), area(160, 972, Some(KEY)));
    let nothing = NwPicture {
        pixels: blank.as_ptr(),
        width: 64,
        height: 48,
        stride: 256,
    };
    let code = NwPicture {
        pixels: shown.as_ptr(),
        width: 240,
        height: 160,
        stride: 972,
    };

    unsafe { nw_app_new_item(app, NwItemKind::Login as u32) };
    let opened_at = revision();
    assert_eq!(key(), "");
    unsafe { nw_app_draft_scan_totp(app, &code) };
    shell.until("the scanned key", |snapshot| unsafe {
        nw_snapshot_draft_revision(snapshot) == opened_at + 1
    });
    assert_eq!(key(), KEY);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::None);
        assert!(nw_snapshot_draft_changed(snapshot));
    });

    // An area with no code leaves the key alone and says so, as does an area that could not be
    // captured, and a picture that is not one: without pixels, without a size, or with rows
    // that overlap. Each scan first takes back what the one before it said.
    let clear = c("");
    let key_field = shell.last_field(NwFieldRole::Totp);
    unsafe { nw_app_draft_set_value(app, key_field, clear.as_ptr()) };
    unsafe { nw_app_draft_scan_totp(app, &nothing) };
    assert!(
        complaint("an area with no code").contains("no QR code was found in the selected area")
    );
    unsafe { nw_app_draft_scan_totp(app, ptr::null()) };
    assert!(complaint("no picture").contains("no QR code was found"));
    let broken = [
        NwPicture {
            pixels: ptr::null(),
            ..code
        },
        NwPicture { width: 0, ..code },
        NwPicture { height: 0, ..code },
        NwPicture {
            stride: 240 * 4 - 1,
            ..code
        },
        NwPicture {
            width: usize::MAX,
            stride: usize::MAX,
            ..code
        },
    ];
    for picture in &broken {
        unsafe { nw_app_draft_scan_totp(app, picture) };
        assert!(complaint("a picture that is not one").contains("no QR code was found"));
    }
    assert_eq!(key(), "");
    assert_eq!(revision(), opened_at + 1);

    // With the editor closed there is nothing to scan into, and nothing is said. The draft is
    // as it was opened again, so closing it asks nothing.
    unsafe { nw_app_cancel_edit(app) };
    shell.until("the editor to close", |snapshot| unsafe {
        nw_snapshot_editing(snapshot) == NwEditing::None
    });
    unsafe { nw_app_draft_scan_totp(app, &code) };
    thread::sleep(Duration::from_millis(100));
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::None);
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::None);
    });
}

/// Connects to the app's SSH agent Unix socket once it begins listening.
#[cfg(unix)]
fn ssh_connection(shell: &Shell) -> std::os::unix::net::UnixStream {
    let socket = Paths::in_dir(shell.dir.path()).ssh_socket_file();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match std::os::unix::net::UnixStream::connect(&socket) {
            Ok(stream) => {
                stream
                    .set_read_timeout(Some(Duration::from_secs(30)))
                    .unwrap();
                return stream;
            }
            Err(error) => {
                assert!(
                    Instant::now() < deadline,
                    "SSH agent never started listening: {error}"
                );
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

/// Sends a single framed SSH agent request and returns the unframed response payload.
#[cfg(unix)]
fn ask_ssh_agent(stream: &mut std::os::unix::net::UnixStream, message: &[u8]) -> Vec<u8> {
    use std::io::{Read, Write};

    stream
        .write_all(&(message.len() as u32).to_be_bytes())
        .unwrap();
    stream.write_all(message).unwrap();
    let mut length = [0_u8; 4];
    stream.read_exact(&mut length).unwrap();
    let mut answer = vec![0_u8; u32::from_be_bytes(length) as usize];
    stream.read_exact(&mut answer).unwrap();
    answer
}

/// Encodes a byte slice as an SSH wire-format length-prefixed string.
#[cfg(unix)]
fn ssh_string(bytes: &[u8]) -> Vec<u8> {
    let mut string = (bytes.len() as u32).to_be_bytes().to_vec();
    string.extend_from_slice(bytes);
    string
}

#[test]
fn the_ssh_agent_is_set_up_through_the_c_abi() {
    let shell = Shell::open(true);
    let app = shell.app;
    let value = |setting: NwSetting| unsafe { nw_app_setting(app, setting as u32) };
    let choices = |setting: NwSetting| -> Vec<u64> {
        unsafe {
            (0..nw_app_setting_choice_count(app, setting as u32))
                .map(|index| nw_app_setting_choice(app, setting as u32, index))
                .collect()
        }
    };

    // Disabled by default; confirmation policy defaults to Always (0).
    assert_eq!(value(NwSetting::SshAgent), 0);
    assert_eq!(value(NwSetting::SshAgentAsk), 0);
    assert_eq!(choices(NwSetting::SshAgent), [0, 1]);
    assert_eq!(choices(NwSetting::SshAgentAsk), [0, 1, 2]);
    for (asked, kept) in [(1, 1), (2, 2), (0, 0), (7, 0)] {
        unsafe { nw_app_set_setting(app, NwSetting::SshAgentAsk as u32, asked) };
        assert_eq!(value(NwSetting::SshAgentAsk), kept, "{asked}");
    }

    // Platform-formatted SSH agent configuration snippets.
    let part = |part: NwSshSetup| owned(unsafe { nw_app_ssh_setup(app, part as u32) }).unwrap();
    let address = part(NwSshSetup::Address);
    if cfg!(windows) {
        assert!(
            address.starts_with(r"\\.\pipe\nativewarden-ssh-"),
            "{address}"
        );
        assert!(part(NwSshSetup::Shell).contains(&address));
    } else {
        let socket = shell.dir.path().join("ssh-agent.sock");
        assert_eq!(address, socket.to_str().unwrap());
        assert!(part(NwSshSetup::Shell).starts_with("export SSH_AUTH_SOCK="));
        assert!(part(NwSshSetup::Shell).contains(&address));
        assert_eq!(
            part(NwSshSetup::Config),
            format!("Host *\n    IdentityAgent \"{address}\"\n")
        );
    }
    assert!(part(NwSshSetup::Config).starts_with("Host *\n    IdentityAgent \""));
    unsafe {
        assert!(nw_app_ssh_setup(app, 3).is_null());
        assert!(nw_app_ssh_setup(ptr::null(), 0).is_null());
        // Missing items return null safely.
        let nothing = c("no such item");
        for part in 0..4 {
            assert!(nw_app_ssh_host_setup(app, nothing.as_ptr(), part).is_null());
        }
        assert!(nw_app_ssh_host_setup(app, ptr::null(), 0).is_null());
        assert!(nw_app_ssh_host_setup(ptr::null(), nothing.as_ptr(), 0).is_null());
    }

    // No pending SSH request initially; stale answers are no-ops.
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_ssh_request(snapshot), 0);
        assert!(!nw_snapshot_ssh_request_needs_approval(snapshot));
        assert!(!nw_snapshot_ssh_request_forwarded(snapshot));
        assert_eq!(nw_snapshot_ssh_request_use(snapshot), NwSshUse::Unknown);
        for text in [
            nw_snapshot_ssh_request_item_id(snapshot),
            nw_snapshot_ssh_request_key_name(snapshot),
            nw_snapshot_ssh_request_fingerprint(snapshot),
            nw_snapshot_ssh_request_use_detail(snapshot),
            nw_snapshot_ssh_request_process(snapshot),
            nw_snapshot_ssh_request_parent(snapshot),
        ] {
            assert!(text.is_null());
        }
        assert_eq!(nw_snapshot_ssh_request(ptr::null()), 0);
        assert!(nw_snapshot_ssh_request_key_name(ptr::null()).is_null());
        assert_eq!(nw_snapshot_ssh_request_use(ptr::null()), NwSshUse::Unknown);
    });
    unsafe {
        nw_app_answer_ssh_request(app, 1, true);
        nw_app_answer_ssh_request(app, 0, false);
        nw_app_answer_ssh_request(ptr::null(), 1, true);
    }

    // Toggling `NW_SETTING_SSH_AGENT` starts and stops the SSH agent listener.
    #[cfg(unix)]
    {
        let socket = Paths::in_dir(shell.dir.path()).ssh_socket_file();
        // Wait for the main agent to finish starting before checking the SSH socket.
        let _ = command_line(&shell);
        assert!(!socket.exists());
        unsafe { nw_app_set_setting(app, NwSetting::SshAgent as u32, 1) };
        assert_eq!(value(NwSetting::SshAgent), 1);
        let mut stream = ssh_connection(&shell);
        // Request identities (message 11): empty list (message 12, count 0).
        assert_eq!(ask_ssh_agent(&mut stream, &[11]), [12, 0, 0, 0, 0]);
        unsafe { nw_app_set_setting(app, NwSetting::SshAgent as u32, 0) };
        let deadline = Instant::now() + Duration::from_secs(20);
        while socket.exists() {
            assert!(Instant::now() < deadline, "SSH agent never stopped");
            thread::sleep(Duration::from_millis(20));
        }
    }
}

/// Exercises the SSH agent signing approval flow over the agent socket and C ABI.
#[cfg(unix)]
#[test]
#[ignore = "needs NW_TEST_SERVER"]
fn a_request_to_use_an_ssh_key_is_shown_and_answered_through_the_c_abi() {
    let (shell, account) = logged_in(Shell::new(true));
    let app = shell.app;

    // Create a new SSH key item using its auto-generated key pair.
    let name = c("Deploy key");
    unsafe {
        nw_app_new_item(app, NwItemKind::SshKey as u32);
        nw_app_draft_set_name(app, name.as_ptr());
    }
    let [public, fingerprint] = shell.draft(|draft| unsafe {
        [1, 2].map(|index| string(nw_draft_field_value(draft, index)).unwrap())
    });
    unsafe { nw_app_save(app) };
    assert_eq!(shell.settled("SSH key saved"), NwProblem::None);
    shell.select("Deploy key");
    let item_id =
        shell.read(|snapshot| unsafe { string(nw_snapshot_detail_id(snapshot)).unwrap() });

    // Per-host SSH setup snippets for this key.
    let id = c(&item_id);
    let host = |part: NwSshHostSetup| {
        owned(unsafe { nw_app_ssh_host_setup(app, id.as_ptr(), part as u32) }).unwrap()
    };
    assert_eq!(host(NwSshHostSetup::FileName), "deploy-key.pub");
    assert_eq!(
        host(NwSshHostSetup::PublicKey),
        format!("{public} Deploy key\n")
    );
    let config = host(NwSshHostSetup::Config);
    assert!(
        config.starts_with("Host example.com\n    IdentityAgent \""),
        "{config}"
    );
    assert!(
        config.ends_with("    IdentityFile ~/.ssh/deploy-key.pub\n    IdentitiesOnly yes\n"),
        "{config}"
    );
    // Suggested save directory is `~/.ssh`.
    let folder = host(NwSshHostSetup::Folder);
    assert!(std::path::Path::new(&folder).ends_with(".ssh"), "{folder}");
    unsafe { assert!(nw_app_ssh_host_setup(app, id.as_ptr(), 4).is_null()) };
    // Non-SSH items return null.
    shell.select("GitHub");
    let login =
        c(&shell.read(|snapshot| unsafe { string(nw_snapshot_detail_id(snapshot)).unwrap() }));
    unsafe { assert!(nw_app_ssh_host_setup(app, login.as_ptr(), 0).is_null()) };

    // When enabled, the agent lists the key with the item's name as its comment.
    unsafe { nw_app_set_setting(app, NwSetting::SshAgent as u32, 1) };
    let mut stream = ssh_connection(&shell);
    let blob = data_encoding_blob(&public);
    let mut listed = vec![12];
    listed.extend(1_u32.to_be_bytes());
    listed.extend(ssh_string(&blob));
    listed.extend(ssh_string(b"Deploy key"));
    assert_eq!(ask_ssh_agent(&mut stream, &[11]), listed);

    // Construct an SSH userauth signing request for remote user `git`.
    let mut to_sign = ssh_string(b"session-id");
    to_sign.push(50);
    for part in [&b"git"[..], b"ssh-connection", b"publickey"] {
        to_sign.extend(ssh_string(part));
    }
    to_sign.push(1);
    to_sign.extend(ssh_string(b"ssh-ed25519"));
    to_sign.extend(ssh_string(&blob));
    let mut request = vec![13];
    request.extend(ssh_string(&blob));
    request.extend(ssh_string(&to_sign));
    request.extend(0_u32.to_be_bytes());
    // Send on a background thread since the agent blocks until the user responds.
    let ask = |mut stream: std::os::unix::net::UnixStream| {
        let request = request.clone();
        thread::spawn(move || ask_ssh_agent(&mut stream, &request))
    };
    let waiting = |shell: &Shell| -> u64 {
        shell.until("pending SSH signing request", |snapshot| unsafe {
            nw_snapshot_ssh_request(snapshot) != 0
        });
        shell.read(|snapshot| unsafe { nw_snapshot_ssh_request(snapshot) })
    };
    let gone = |shell: &Shell| {
        shell.until("SSH signing request cleared", |snapshot| unsafe {
            nw_snapshot_ssh_request(snapshot) == 0
        });
    };
    let is_signature = |answer: &[u8]| {
        // SSH_AGENT_SIGN_RESPONSE (14) carrying an Ed25519 signature (64 bytes).
        let mut expected = vec![14];
        expected.extend((4 + 11 + 4 + 64_u32).to_be_bytes());
        expected.extend(ssh_string(b"ssh-ed25519"));
        expected.extend(64_u32.to_be_bytes());
        answer.len() == expected.len() + 64 && answer.starts_with(&expected)
    };

    // Default policy (`Always`): request waits and exposes full context in the snapshot.
    let asked = ask(ssh_connection(&shell));
    let first = waiting(&shell);
    shell.read(|snapshot| unsafe {
        assert!(nw_snapshot_ssh_request_needs_approval(snapshot));
        assert!(!nw_snapshot_ssh_request_forwarded(snapshot));
        assert_eq!(
            string(nw_snapshot_ssh_request_item_id(snapshot)).as_deref(),
            Some(item_id.as_str())
        );
        assert_eq!(
            string(nw_snapshot_ssh_request_key_name(snapshot)).as_deref(),
            Some("Deploy key")
        );
        assert_eq!(
            string(nw_snapshot_ssh_request_fingerprint(snapshot)).as_deref(),
            Some(fingerprint.as_str())
        );
        assert_eq!(nw_snapshot_ssh_request_use(snapshot), NwSshUse::Login);
        assert_eq!(
            string(nw_snapshot_ssh_request_use_detail(snapshot)).as_deref(),
            Some("git")
        );
        // Peer process name matches this test binary.
        let own = std::env::current_exe().unwrap();
        assert_eq!(
            string(nw_snapshot_ssh_request_process(snapshot)),
            own.file_name()
                .map(|name| name.to_string_lossy().into_owned())
        );
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::Unlocked);
        // Without device unlock configured, prompts use a text dialog.
        assert_eq!(nw_snapshot_ssh_question(snapshot), NwSshQuestion::Words);
    });
    unsafe { nw_app_answer_ssh_request(app, first, true) };
    assert!(is_signature(&asked.join().unwrap()));
    gone(&shell);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_ssh_question(snapshot), NwSshQuestion::None);
    });

    // Denying returns SSH_AGENT_FAILURE (5).
    let asked = ask(ssh_connection(&shell));
    let second = waiting(&shell);
    assert_ne!(second, first);
    unsafe { nw_app_answer_ssh_request(app, second, false) };
    assert_eq!(asked.join().unwrap(), [5]);
    gone(&shell);

    // Client disconnect cancels the pending request.
    let abandoned = ssh_connection(&shell);
    {
        use std::io::Write;
        let mut abandoned = &abandoned;
        abandoned
            .write_all(&(request.len() as u32).to_be_bytes())
            .unwrap();
        abandoned.write_all(&request).unwrap();
    }
    waiting(&shell);
    drop(abandoned);
    gone(&shell);

    // While locked, public keys remain listed and signing requests wait for unlock; approval
    // calls before unlock are ignored.
    unsafe { nw_app_lock(app) };
    assert_eq!(ask_ssh_agent(&mut stream, &[11]), listed);
    let asked = ask(ssh_connection(&shell));
    let third = waiting(&shell);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::Locked);
        assert!(nw_snapshot_ssh_request_needs_approval(snapshot));
        // Lock screen indicates the waiting request; no approval dialog yet.
        assert_eq!(nw_snapshot_ssh_question(snapshot), NwSshQuestion::None);
    });
    unsafe { nw_app_answer_ssh_request(app, third, true) };
    shell.read(|snapshot| unsafe { assert_eq!(nw_snapshot_ssh_request(snapshot), third) });
    let password = c(&account.password);
    unsafe { nw_app_unlock(app, password.as_ptr()) };
    shell.until("unlocked with password", |snapshot| unsafe {
        nw_snapshot_screen(snapshot) == NwScreen::Unlocked
            && nw_snapshot_activity(snapshot) == NwActivity::Idle
    });
    // Password unlock alone does not approve the request.
    shell.read(|snapshot| unsafe { assert_eq!(nw_snapshot_ssh_request(snapshot), third) });
    unsafe { nw_app_answer_ssh_request(app, third, true) };
    assert!(is_signature(&asked.join().unwrap()));
    gone(&shell);

    // MARK: device biometric approval

    let (secret, device_handle) = ([7_u8; 32], *b"opaque device handle");
    unsafe {
        nw_app_enable_device_unlock(
            app,
            secret.as_ptr(),
            secret.len(),
            device_handle.as_ptr(),
            device_handle.len(),
            password.as_ptr(),
        );
    }
    assert_eq!(shell.settled("device unlock enabled"), NwProblem::None);
    let question =
        |shell: &Shell| shell.read(|snapshot| unsafe { nw_snapshot_ssh_question(snapshot) });
    let answered = |request: u64, answer: NwDeviceAnswer, secret: &[u8]| unsafe {
        nw_app_device_answered(app, request, answer as u32, secret.as_ptr(), secret.len());
    };

    // With device unlock enabled, requests prompt via device biometrics first and fall back to
    // text confirmation if unavailable.
    let asked = ask(ssh_connection(&shell));
    let fourth = waiting(&shell);
    assert_eq!(question(&shell), NwSshQuestion::Device);
    answered(fourth, NwDeviceAnswer::Unavailable, &[]);
    assert_eq!(question(&shell), NwSshQuestion::Words);
    shell.read(|snapshot| unsafe { assert_eq!(nw_snapshot_ssh_request(snapshot), fourth) });
    // A biometric proof approves the request.
    answered(fourth, NwDeviceAnswer::Proved, &secret);
    assert!(is_signature(&asked.join().unwrap()));
    gone(&shell);

    // Failed biometrics fall back to text; declining denies the open-vault request.
    let asked = ask(ssh_connection(&shell));
    let fifth = waiting(&shell);
    assert_eq!(question(&shell), NwSshQuestion::Device);
    answered(fifth, NwDeviceAnswer::Failed, &[]);
    assert_eq!(question(&shell), NwSshQuestion::Words);
    answered(fifth, NwDeviceAnswer::Declined, &[]);
    assert_eq!(asked.join().unwrap(), [5]);
    gone(&shell);
    // Stale, unknown, or null `device_answered` calls are ignored.
    answered(fifth, NwDeviceAnswer::Proved, &secret);
    answered(0, NwDeviceAnswer::Declined, &[]);
    unsafe { nw_app_device_answered(app, 0, 99, ptr::null(), 0) };
    unsafe { nw_app_device_answered(ptr::null(), 0, 0, ptr::null(), 0) };
    assert_eq!(question(&shell), NwSshQuestion::None);

    // While locked, an incoming SSH request prompts via device biometrics; declining cancels
    // only the biometric prompt while leaving the SSH request waiting.
    unsafe { nw_app_lock(app) };
    let asked = ask(ssh_connection(&shell));
    let sixth = waiting(&shell);
    assert_eq!(question(&shell), NwSshQuestion::Device);
    answered(sixth, NwDeviceAnswer::Unavailable, &[]);
    assert_eq!(question(&shell), NwSshQuestion::Device);
    answered(sixth, NwDeviceAnswer::Declined, &[]);
    assert_eq!(question(&shell), NwSshQuestion::None);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_ssh_request(snapshot), sixth);
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::Locked);
    });
    // Wrong device secret neither unlocks nor approves.
    answered(sixth, NwDeviceAnswer::Proved, &[8_u8; 32]);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::Locked);
        assert_ne!(nw_snapshot_problem(snapshot), NwProblem::None);
        assert_eq!(nw_snapshot_ssh_request(snapshot), sixth);
    });
    // Valid device proof unlocks the vault and approves the pending request in one step.
    answered(sixth, NwDeviceAnswer::Proved, &secret);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::Unlocked);
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::None);
    });
    assert!(is_signature(&asked.join().unwrap()));
    gone(&shell);

    // After a failed biometric attempt while locked, unlocking with the master password falls
    // back to a text confirmation dialog.
    unsafe { nw_app_lock(app) };
    let asked = ask(ssh_connection(&shell));
    let seventh = waiting(&shell);
    answered(seventh, NwDeviceAnswer::Failed, &[]);
    assert_eq!(question(&shell), NwSshQuestion::None);
    unsafe { nw_app_unlock(app, password.as_ptr()) };
    shell.until("unlocked with password", |snapshot| unsafe {
        nw_snapshot_screen(snapshot) == NwScreen::Unlocked
            && nw_snapshot_activity(snapshot) == NwActivity::Idle
    });
    assert_eq!(question(&shell), NwSshQuestion::Words);
    unsafe { nw_app_answer_ssh_request(app, seventh, true) };
    assert!(is_signature(&asked.join().unwrap()));
    gone(&shell);

    // With `SshAgentAsk = Never`, unlocking automatically fulfills the waiting request.
    unsafe {
        nw_app_set_setting(app, NwSetting::SshAgentAsk as u32, 2);
        nw_app_lock(app);
    }
    let asked = ask(ssh_connection(&shell));
    waiting(&shell);
    shell.read(|snapshot| unsafe {
        assert!(!nw_snapshot_ssh_request_needs_approval(snapshot));
    });
    unsafe { nw_app_unlock(app, password.as_ptr()) };
    assert!(is_signature(&asked.join().unwrap()));
    gone(&shell);
    // While unlocked with `Never`, signing completes immediately without prompting.
    assert!(is_signature(&ask_ssh_agent(&mut stream, &request)));
    shell.read(|snapshot| unsafe { assert_eq!(nw_snapshot_ssh_request(snapshot), 0) });
}

/// Decodes the base64 key blob from an OpenSSH public key line.
#[cfg(unix)]
fn data_encoding_blob(public_key: &str) -> Vec<u8> {
    // Minimal base64 decoder to avoid adding a dev-dependency solely for this test.
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let encoded = public_key.split_whitespace().nth(1).unwrap();
    let mut bytes = Vec::new();
    let (mut bits, mut count) = (0_u32, 0);
    for character in encoded.bytes().filter(|byte| *byte != b'=') {
        let value = ALPHABET
            .iter()
            .position(|known| *known == character)
            .unwrap() as u32;
        bits = (bits << 6) | value;
        count += 6;
        if count >= 8 {
            count -= 8;
            bytes.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    bytes
}

#[test]
#[cfg(unix)]
#[ignore = "needs NW_TEST_SERVER"]
fn what_fills_logins_in_is_a_client_of_the_app_through_the_c_abi() {
    const GITHUB_KEY: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    let (shell, account) = logged_in_shell();
    let app = shell.app;

    // Non-secret identities exported to OS AutoFill stores.
    let told = unsafe { nw_app_fill_identities(app) };
    let places: Vec<(String, bool, String, bool)> = (0..unsafe { nw_fill_identities_count(told) })
        .map(|index| unsafe {
            assert!(string(nw_fill_identities_id(told, index)).is_some());
            (
                string(nw_fill_identities_service(told, index)).unwrap(),
                nw_fill_identities_service_is_url(told, index),
                string(nw_fill_identities_username(told, index)).unwrap(),
                nw_fill_identities_has_code(told, index),
            )
        })
        .collect();
    assert_eq!(
        places,
        [
            ("github.com".to_owned(), false, "octocat".to_owned(), true),
            (
                "gist.github.com".to_owned(),
                false,
                "octocat".to_owned(),
                true
            ),
        ]
    );
    unsafe {
        assert!(nw_fill_identities_id(told, places.len()).is_null());
        nw_fill_identities_free(told);
    }

    // Connecting to a nonexistent socket reports `Unreachable` and `Network`.
    let socket = shell.dir.path().join("fills.sock");
    let nowhere = c(shell.dir.path().join("nowhere.sock").to_str().unwrap());
    let lost = unsafe { nw_filler_new(nowhere.as_ptr(), None, ptr::null_mut()) };
    unsafe {
        assert_eq!(nw_filler_state(lost), NwFillerState::Unreachable);
        assert_eq!(nw_filler_unlock(lost, c("x").as_ptr()), NwProblem::Network);
        assert!(nw_filler_candidates(lost, ptr::null(), false).is_null());
        assert!(nw_filler_message(lost).is_null());
        nw_filler_free(lost);
    }
    let path = c(socket.to_str().unwrap());
    assert!(unsafe { nw_app_serve_fills(app, path.as_ptr(), None, ptr::null_mut()) });
    let filler = unsafe { nw_filler_new(path.as_ptr(), None, ptr::null_mut()) };
    let deadline = Instant::now() + Duration::from_secs(10);
    while unsafe { nw_filler_state(filler) } == NwFillerState::Unreachable {
        assert!(Instant::now() < deadline, "autofill server never listened");
        thread::sleep(Duration::from_millis(20));
    }
    unsafe {
        assert_eq!(nw_filler_state(filler), NwFillerState::Unlocked);
        let said = nw_filler_account(filler);
        assert_eq!(string(said), Some(account.email.clone()));
        nw_string_free(said);
    }

    // Target matching returns logins for matching sites and empty for unrelated sites.
    let names = |candidates: *const NwFillCandidates| -> Vec<String> {
        (0..unsafe { nw_fill_candidates_count(candidates) })
            .map(|index| unsafe { string(nw_fill_candidates_name(candidates, index)).unwrap() })
            .collect()
    };
    unsafe { nw_filler_add_target(filler, c("https://github.com/session").as_ptr(), true) };
    let offered = unsafe { nw_filler_candidates(filler, ptr::null(), false) };
    assert_eq!(names(offered), ["GitHub"]);
    let id = unsafe {
        assert_eq!(
            string(nw_fill_candidates_username(offered, 0)).unwrap(),
            "octocat"
        );
        assert!(nw_fill_candidates_has_password(offered, 0));
        assert!(nw_fill_candidates_has_code(offered, 0));
        assert!(!nw_fill_candidates_reprompt(offered, 0));
        assert!(nw_fill_candidates_name(offered, 1).is_null());
        let id = c(&string(nw_fill_candidates_id(offered, 0)).unwrap());
        nw_fill_candidates_free(offered);
        id
    };
    let elsewhere = unsafe { nw_filler_new(path.as_ptr(), None, ptr::null_mut()) };
    unsafe {
        nw_filler_add_target(elsewhere, c("example.org").as_ptr(), false);
        let offered = nw_filler_candidates(elsewhere, ptr::null(), false);
        assert!(!offered.is_null());
        assert_eq!(nw_fill_candidates_count(offered), 0);
        nw_fill_candidates_free(offered);
        // Explicit search finds matching logins across the entire vault.
        let found = nw_filler_candidates(elsewhere, c("octo").as_ptr(), false);
        assert_eq!(names(found), ["GitHub"]);
        nw_fill_candidates_free(found);
        // `wait_for_app` returns immediately when the app is already reachable.
        assert_eq!(nw_filler_wait_for_app(elsewhere), NwFillerState::Unlocked);
    }
    // `with_code = true` filters candidates to logins that have a TOTP key.
    let (plain, its_password) = (c("Plain login"), c("no code goes with this"));
    unsafe {
        nw_app_new_item(app, NwItemKind::Login as u32);
        nw_app_draft_set_name(app, plain.as_ptr());
        nw_app_draft_set_value(app, 1, its_password.as_ptr());
        nw_app_save(app);
    }
    assert_eq!(shell.settled("login without TOTP saved"), NwProblem::None);
    unsafe {
        let everything = nw_filler_candidates(elsewhere, c("i").as_ptr(), false);
        let with_code = nw_filler_candidates(elsewhere, c("i").as_ptr(), true);
        assert_eq!(names(everything), ["GitHub", "Plain login"]);
        assert_eq!(names(with_code), ["GitHub"]);
        nw_fill_candidates_free(everything);
        nw_fill_candidates_free(with_code);
    }

    // Retrieving a credential with `NwFillWanted::Code` returns all fields without creating a
    // floating code offer.
    let mut problem = NwProblem::Internal;
    let give = |wanted: NwFillWanted, problem: &mut NwProblem| unsafe {
        nw_filler_credential(filler, id.as_ptr(), ptr::null(), wanted, problem)
    };
    let given = give(NwFillWanted::Code, &mut problem);
    assert_eq!(problem, NwProblem::None);
    unsafe {
        assert_eq!(
            string(nw_fill_credential_username(given)).unwrap(),
            "octocat"
        );
        assert_eq!(
            string(nw_fill_credential_password(given)).unwrap(),
            "hunter2"
        );
        let code = string(nw_fill_credential_code(given)).unwrap();
        assert!(
            code == nw_testkit::authenticator_code(GITHUB_KEY)
                || code == nw_testkit::next_authenticator_code(GITHUB_KEY),
            "{code}"
        );
        nw_fill_credential_free(given);
    }
    let offered = || shell.read(|snapshot| unsafe { nw_snapshot_code_offer(snapshot) });
    assert_eq!(offered(), 0);
    // Auto-Type is on by default on Windows.
    unsafe { nw_app_set_setting(app, NwSetting::Autotype as u32, 0) };
    // Retrieving with `NwFillWanted::Password` on a login that has TOTP triggers a floating
    // code offer in the main app.
    let is_a_code = |code: &str| {
        code == nw_testkit::authenticator_code(GITHUB_KEY)
            || code == nw_testkit::next_authenticator_code(GITHUB_KEY)
    };
    let given = give(NwFillWanted::Password, &mut problem);
    assert_eq!(problem, NwProblem::None);
    unsafe { nw_fill_credential_free(given) };
    shell.until("code offer created", |snapshot| unsafe {
        nw_snapshot_code_offer(snapshot) != 0
    });
    let offer = offered();
    shell.read(|snapshot| unsafe {
        assert_eq!(
            string(nw_snapshot_code_login(snapshot)).as_deref(),
            Some("GitHub")
        );
        // Auto-Type is off, so typing the offered code is not available.
        assert!(!nw_snapshot_code_types(snapshot));
        // System AutoFill provides no field coordinates, leaving output parameters untouched.
        let (mut x, mut y, mut width, mut height) = (7i32, 7i32, 7u32, 7u32);
        assert!(!nw_snapshot_code_near(
            snapshot,
            &mut x,
            &mut y,
            &mut width,
            &mut height
        ));
        assert_eq!((x, y, width, height), (7, 7, 7, 7));
        assert!(!nw_snapshot_code_near(
            ptr::null(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut()
        ));
    });
    unsafe {
        // `nw_app_offered_code` returns the current TOTP code only for the active offer ID.
        let (mut left, mut period) = (0u32, 0u32);
        let shown = nw_app_offered_code(app, offer, &mut left, &mut period);
        assert!(is_a_code(&string(shown).unwrap()));
        assert!(
            (1..=30).contains(&left) && period == 30,
            "{left} of {period}"
        );
        nw_string_free(shown);
        let shown = nw_app_offered_code(app, offer, ptr::null_mut(), ptr::null_mut());
        assert!(!shown.is_null());
        nw_string_free(shown);
        assert!(nw_app_offered_code(app, offer + 1, &mut left, &mut period).is_null());
        assert!(nw_app_offered_code(ptr::null(), offer, &mut left, &mut period).is_null());
        // Code offer shortcuts combine auto-type modifiers with V (type) and C (copy).
        let keys = nw_app_typing_shortcut(app) & !0xff;
        assert_eq!(
            nw_app_code_shortcut(app, NwCodeUse::Type),
            keys | u32::from(b'V')
        );
        assert_eq!(
            nw_app_code_shortcut(app, NwCodeUse::Copy),
            keys | u32::from(b'C')
        );
        assert_eq!(nw_app_code_shortcut(ptr::null(), NwCodeUse::Copy), 0);
        // `Type` is refused while auto-type is disabled; `Copy` succeeds and ends the offer.
        assert!(nw_app_take_code(app, offer, NwCodeUse::Type).is_null());
        assert!(nw_app_take_code(app, offer + 1, NwCodeUse::Copy).is_null());
        assert!(nw_app_take_code(ptr::null(), offer, NwCodeUse::Copy).is_null());
        assert_eq!(offered(), offer);
        let taken = nw_app_take_code(app, offer, NwCodeUse::Copy);
        assert!(is_a_code(&string(taken).unwrap()));
        nw_string_free(taken);
        assert!(nw_app_take_code(app, offer, NwCodeUse::Copy).is_null());
    }
    assert_eq!(offered(), 0);
    shell.read(|snapshot| unsafe {
        assert!(nw_snapshot_code_login(snapshot).is_null());
        assert!(!nw_snapshot_code_types(snapshot));
    });
    // Enabling auto-type allows taking the offered code with `NwCodeUse::Type`.
    unsafe {
        nw_app_set_setting(app, NwSetting::Autotype as u32, 1);
        nw_fill_credential_free(give(NwFillWanted::Password, &mut problem));
    }
    shell.until("second code offer", |snapshot| unsafe {
        nw_snapshot_code_offer(snapshot) > offer && nw_snapshot_code_types(snapshot)
    });
    let again = offered();
    unsafe {
        let taken = nw_app_take_code(app, again, NwCodeUse::Type);
        assert!(is_a_code(&string(taken).unwrap()));
        nw_string_free(taken);
    }
    assert_eq!(offered(), 0);
    // An offer is cleared when the code is filled via `NwFillWanted::Code` or dismissed.
    unsafe { nw_fill_credential_free(give(NwFillWanted::Password, &mut problem)) };
    shell.until("third code offer", |snapshot| unsafe {
        nw_snapshot_code_offer(snapshot) > again
    });
    unsafe { nw_fill_credential_free(give(NwFillWanted::Code, &mut problem)) };
    shell.until("code offer cleared by code fill", |snapshot| unsafe {
        nw_snapshot_code_offer(snapshot) == 0
    });
    unsafe { nw_fill_credential_free(give(NwFillWanted::Password, &mut problem)) };
    shell.until("fourth code offer", |snapshot| unsafe {
        nw_snapshot_code_offer(snapshot) != 0
    });
    unsafe {
        nw_app_dismiss_code(app);
        nw_app_dismiss_code(ptr::null());
        nw_app_set_setting(app, NwSetting::Autotype as u32, 0);
    }
    shell.until("code offer dismissed", |snapshot| unsafe {
        nw_snapshot_code_offer(snapshot) == 0
    });
    unsafe {
        assert_eq!(nw_snapshot_code_offer(ptr::null()), 0);
        assert!(nw_snapshot_code_login(ptr::null()).is_null());
        assert!(!nw_snapshot_code_types(ptr::null()));
    }
    let missing = unsafe {
        nw_filler_credential(
            filler,
            c("no such item").as_ptr(),
            ptr::null(),
            NwFillWanted::Password,
            &mut problem,
        )
    };
    assert!(missing.is_null());
    assert_eq!(problem, NwProblem::NotFound);
    unsafe {
        let said = nw_filler_message(filler);
        assert!(string(said).unwrap().contains("no such item"));
        nw_string_free(said);
    }

    // Locking the app locks the autofill client; unlocking via the client unlocks the app too.
    unsafe { nw_app_lock(app) };
    shell.until("lock screen", |snapshot| unsafe {
        nw_snapshot_screen(snapshot) == NwScreen::Locked
    });
    unsafe {
        assert_eq!(nw_filler_state(filler), NwFillerState::Locked);
        // Device unlock is not configured for this account.
        assert!(!nw_filler_device_unlock(filler));
        assert_eq!(nw_filler_ask_device_unlock(filler), NwProblem::Unsupported);
        assert!(nw_filler_candidates(filler, ptr::null(), false).is_null());
        assert!(
            nw_filler_credential(
                filler,
                id.as_ptr(),
                ptr::null(),
                NwFillWanted::Password,
                &mut problem
            )
            .is_null()
        );
        assert_eq!(problem, NwProblem::Locked);
        assert_eq!(
            nw_filler_unlock(filler, c("not the password").as_ptr()),
            NwProblem::WrongPassword
        );
        assert_eq!(nw_filler_state(filler), NwFillerState::Locked);
        assert_eq!(
            nw_filler_unlock(filler, c(&account.password).as_ptr()),
            NwProblem::None
        );
        assert_eq!(nw_filler_state(filler), NwFillerState::Unlocked);
    }
    shell.until("unlocked vault", |snapshot| unsafe {
        nw_snapshot_screen(snapshot) == NwScreen::Unlocked
    });
    let offered = unsafe { nw_filler_candidates(filler, ptr::null(), false) };
    assert_eq!(names(offered), ["GitHub"]);
    unsafe {
        nw_fill_candidates_free(offered);
        nw_filler_free(elsewhere);
        nw_filler_free(filler);
    }
}

#[test]
#[cfg(unix)]
fn each_side_of_filling_in_asks_the_shell_whether_the_other_is_its_own() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

    /// Peer verification test double recording call count and observed audit token length.
    struct Asked {
        welcome: AtomicBool,
        times: AtomicUsize,
        token_length: AtomicUsize,
    }
    impl Asked {
        fn new() -> Self {
            Self {
                welcome: AtomicBool::new(true),
                times: AtomicUsize::new(0),
                token_length: AtomicUsize::new(usize::MAX),
            }
        }
        fn context(&self) -> *mut c_void {
            ptr::from_ref(self).cast_mut().cast()
        }
    }
    extern "C" fn check(context: *mut c_void, audit_token: *const u8, length: usize) -> bool {
        // SAFETY: `context` points to an `Asked` that outlives the app and filler handles.
        let asked = unsafe { &*context.cast::<Asked>() };
        asked.times.fetch_add(1, SeqCst);
        let seen = if audit_token.is_null() { 0 } else { length };
        asked.token_length.store(seen, SeqCst);
        asked.welcome.load(SeqCst)
    }
    let state_of = |filler: *const NwFiller| {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let state = unsafe { nw_filler_state(filler) };
            if state != NwFillerState::Unreachable || Instant::now() > deadline {
                return state;
            }
            thread::sleep(Duration::from_millis(20));
        }
    };

    let (host, client) = (Asked::new(), Asked::new());
    let shell = Shell::new(false);
    let path = c(shell.dir.path().join("fills.sock").to_str().unwrap());
    assert!(unsafe { nw_app_serve_fills(shell.app, path.as_ptr(), Some(check), host.context()) });

    // Both sides trust each other; macOS supplies a 32-byte audit token to each check.
    let filler = unsafe { nw_filler_new(path.as_ptr(), Some(check), client.context()) };
    assert_eq!(state_of(filler), NwFillerState::LoggedOut);
    assert_eq!(client.times.load(SeqCst), 1);
    assert!(host.times.load(SeqCst) >= 1);
    let expected = if cfg!(target_os = "macos") { 32 } else { 0 };
    assert_eq!(client.token_length.load(SeqCst), expected);
    assert_eq!(host.token_length.load(SeqCst), expected);

    // Client rejects server: reports `Untrusted` and refuses to send credentials.
    client.welcome.store(false, SeqCst);
    let wary = unsafe { nw_filler_new(path.as_ptr(), Some(check), client.context()) };
    unsafe {
        assert_eq!(nw_filler_state(wary), NwFillerState::Untrusted);
        assert_eq!(
            nw_filler_unlock(wary, c("the master password").as_ptr()),
            NwProblem::Network
        );
        assert!(nw_filler_candidates(wary, ptr::null(), false).is_null());
        nw_filler_free(wary);
    }

    // Server rejects client: closes connection immediately (client sees `Unreachable`).
    host.welcome.store(false, SeqCst);
    let shut_out = unsafe { nw_filler_new(path.as_ptr(), None, ptr::null_mut()) };
    unsafe {
        assert_eq!(nw_filler_state(shut_out), NwFillerState::Unreachable);
        nw_filler_free(shut_out);
    }

    // Unbindable socket path returns false synchronously.
    let nowhere = c("/no/such/folder/fills.sock");
    assert!(!unsafe { nw_app_serve_fills(shell.app, nowhere.as_ptr(), None, ptr::null_mut()) });
    unsafe { nw_filler_free(filler) };
    // Drop `shell` before `host`/`client` so callbacks can't outlive their context.
    drop(shell);
}

#[test]
fn filling_in_is_answered_with_nulls_where_there_is_nothing_to_ask() {
    unsafe {
        assert!(!nw_app_serve_fills(
            ptr::null(),
            ptr::null(),
            None,
            ptr::null_mut()
        ));
        assert!(nw_app_fill_identities(ptr::null()).is_null());
        assert_eq!(nw_fill_identities_count(ptr::null()), 0);
        assert!(nw_fill_identities_id(ptr::null(), 0).is_null());
        assert!(!nw_fill_identities_service_is_url(ptr::null(), 0));
        nw_fill_identities_free(ptr::null_mut());

        assert!(nw_filler_new(ptr::null(), None, ptr::null_mut()).is_null());
        assert_eq!(nw_filler_state(ptr::null()), NwFillerState::Unreachable);
        assert!(nw_filler_account(ptr::null()).is_null());
        assert!(nw_filler_message(ptr::null()).is_null());
        assert_eq!(
            nw_filler_unlock(ptr::null(), ptr::null()),
            NwProblem::InvalidInput
        );
        assert!(!nw_filler_device_unlock(ptr::null()));
        assert_eq!(
            nw_filler_ask_device_unlock(ptr::null()),
            NwProblem::InvalidInput
        );
        assert_eq!(nw_snapshot_device_unlock_asked(ptr::null()), 0);
        nw_filler_add_target(ptr::null(), ptr::null(), true);
        assert!(nw_filler_candidates(ptr::null(), ptr::null(), false).is_null());
        assert_eq!(nw_fill_candidates_count(ptr::null()), 0);
        assert!(nw_fill_candidates_username(ptr::null(), 0).is_null());
        assert!(!nw_fill_candidates_reprompt(ptr::null(), 0));
        nw_fill_candidates_free(ptr::null_mut());
        let mut problem = NwProblem::None;
        assert!(
            nw_filler_credential(
                ptr::null(),
                ptr::null(),
                ptr::null(),
                NwFillWanted::Password,
                &mut problem
            )
            .is_null()
        );
        assert_eq!(problem, NwProblem::InvalidInput);
        assert!(nw_fill_credential_password(ptr::null()).is_null());
        assert!(nw_fill_credential_code(ptr::null()).is_null());
        nw_fill_credential_free(ptr::null_mut());
        nw_filler_free(ptr::null_mut());
    }
    // Logged-out app returns null for autofill identities.
    let shell = Shell::new(false);
    assert!(unsafe { nw_app_fill_identities(shell.app) }.is_null());
}

/// Exercises passkeys through the C ABI: what the system is told of them, signing in with one
/// and finding where a new one could go from an AutoFill extension's side of the socket, and
/// how a login's passkey is shown and removed.
#[test]
#[cfg(unix)]
fn a_passkey_signs_in_for_what_fills_logins_in_through_the_c_abi() {
    use nw_core::{
        ItemKind, NewItem,
        testing::{self, TestPasskey},
    };

    let dir = tempfile::tempdir().unwrap();
    let paths = nw_core::Paths::in_dir(dir.path());
    let password = testing::account_on_disk(testing::CLASSIC, &paths);
    let login = |name: &str, username: &str, address: &str| {
        let mut new = NewItem::named(ItemKind::Login, name);
        new.username = Some(username.to_owned());
        new.password = Some(format!("{name}-password"));
        new.uris = vec![address.into()];
        new
    };
    let passkey = |rp_id: &str, user_name: &str, byte: u8| {
        Some(TestPasskey {
            rp_id: rp_id.to_owned(),
            user_name: user_name.to_owned(),
            user_handle: vec![byte; 5],
            credential_id: [byte; 16],
        })
    };
    let mut guarded = login("Guarded", "root", "https://example.org");
    guarded.reprompt = true;
    let made = testing::logins_on_disk(
        testing::CLASSIC,
        &paths,
        &[
            (
                login("Site", "me", "https://example.com"),
                passkey("example.com", "me@example.com", 1),
            ),
            (guarded, passkey("example.org", "root@example.org", 2)),
            (login("Plain", "plain", "https://www.example.com"), None),
        ],
    );
    let public_key = |index: usize| made[index].1.clone().unwrap();
    let shell = Shell::in_dir(dir, false);
    let password = c(&password);
    shell.unlock(&password);
    let app = shell.app;

    /// Copies the bytes an accessor gives, with the length it writes.
    fn bytes(read: impl FnOnce(*mut usize) -> *const u8) -> Option<Vec<u8>> {
        let mut length = usize::MAX;
        let pointer = read(&mut length);
        if pointer.is_null() {
            assert_eq!(length, 0, "no bytes have no length");
            return None;
        }
        // SAFETY: the accessor returned `length` readable bytes.
        Some(unsafe { std::slice::from_raw_parts(pointer, length) }.to_vec())
    }

    // What the system is told: where each passkey signs in and for whom, and no secret.
    let told = unsafe { nw_app_passkey_identities(app) };
    assert_eq!(unsafe { nw_passkey_identities_count(told) }, 2);
    for (index, rp_id, user_name, byte) in [
        (0, "example.org", "root@example.org", 2_u8),
        (1, "example.com", "me@example.com", 1),
    ] {
        unsafe {
            let id = string(nw_passkey_identities_id(told, index)).unwrap();
            assert_eq!(id, made[if byte == 1 { 0 } else { 1 }].0);
            assert_eq!(
                string(nw_passkey_identities_rp_id(told, index)).unwrap(),
                rp_id
            );
            assert_eq!(
                string(nw_passkey_identities_user_name(told, index)).unwrap(),
                user_name
            );
            assert_eq!(
                bytes(|length| nw_passkey_identities_credential_id(told, index, length)),
                Some(vec![byte; 16])
            );
            assert_eq!(
                bytes(|length| nw_passkey_identities_user_handle(told, index, length)),
                Some(vec![byte; 5])
            );
        }
    }
    unsafe {
        assert!(nw_passkey_identities_id(told, 2).is_null());
        assert_eq!(
            bytes(|length| nw_passkey_identities_credential_id(told, 2, length)),
            None
        );
        // A length is not needed to get the bytes.
        assert!(!nw_passkey_identities_user_handle(told, 0, ptr::null_mut()).is_null());
        nw_passkey_identities_free(told);
    }

    // An extension's side: a client of the app over its socket for filling in.
    let path = c(shell.dir.path().join("fills.sock").to_str().unwrap());
    assert!(unsafe { nw_app_serve_fills(app, path.as_ptr(), None, ptr::null_mut()) });
    let filler = unsafe { nw_filler_new(path.as_ptr(), None, ptr::null_mut()) };
    let deadline = Instant::now() + Duration::from_secs(10);
    while unsafe { nw_filler_state(filler) } == NwFillerState::Unreachable {
        assert!(Instant::now() < deadline, "autofill server never listened");
        thread::sleep(Duration::from_millis(20));
    }
    let (com, org) = (c("example.com"), c("example.org"));

    // The passkeys for a website: any that need no naming, or those the website names.
    let offered = |rp_id: &CStr, allowed: *const NwPasskeyIds| -> Vec<(String, Vec<u8>, bool)> {
        let offered = unsafe { nw_filler_passkeys(filler, rp_id.as_ptr(), allowed) };
        assert!(!offered.is_null());
        let rows = (0..unsafe { nw_passkey_candidates_count(offered) })
            .map(|index| unsafe {
                assert!(string(nw_passkey_candidates_id(offered, index)).is_some());
                assert!(string(nw_passkey_candidates_user_name(offered, index)).is_some());
                (
                    string(nw_passkey_candidates_name(offered, index)).unwrap(),
                    bytes(|length| nw_passkey_candidates_credential_id(offered, index, length))
                        .unwrap(),
                    nw_passkey_candidates_reprompt(offered, index),
                )
            })
            .collect();
        unsafe {
            assert!(nw_passkey_candidates_name(offered, 9).is_null());
            nw_passkey_candidates_free(offered);
        }
        rows
    };
    assert_eq!(
        offered(&com, ptr::null()),
        [("Site".to_owned(), vec![1; 16], false)]
    );
    assert_eq!(
        offered(&org, ptr::null()),
        [("Guarded".to_owned(), vec![2; 16], true)]
    );
    assert!(offered(&c("example.net"), ptr::null()).is_empty());
    let named = nw_passkey_ids_new();
    unsafe {
        nw_passkey_ids_add(named, [2_u8; 16].as_ptr(), 16);
        nw_passkey_ids_add(named, ptr::null(), 0);
    }
    assert!(offered(&com, named).is_empty(), "another website's passkey");
    unsafe { nw_passkey_ids_add(named, [1_u8; 16].as_ptr(), 16) };
    assert_eq!(offered(&com, named).len(), 1);
    unsafe { nw_passkey_ids_free(named) };

    // Signing in: what comes back is what a website checks, signed by the passkey's key.
    let hash = [0x5a_u8; 32];
    let sign = |rp_id: &CStr, id: u8, password: Option<&CStr>| {
        let mut problem = NwProblem::Internal;
        let assertion = unsafe {
            nw_filler_passkey_assert(
                filler,
                rp_id.as_ptr(),
                [id; 16].as_ptr(),
                16,
                hash.as_ptr(),
                hash.len(),
                password.map_or(ptr::null(), |password| password.as_ptr()),
                &mut problem,
            )
        };
        (assertion, problem)
    };
    let (signed, problem) = sign(&com, 1, None);
    assert_eq!(problem, NwProblem::None);
    unsafe {
        assert_eq!(
            string(nw_passkey_assertion_item(signed)).unwrap(),
            made[0].0
        );
        assert_eq!(
            bytes(|length| nw_passkey_assertion_credential_id(signed, length)),
            Some(vec![1; 16])
        );
        assert_eq!(
            bytes(|length| nw_passkey_assertion_user_handle(signed, length)),
            Some(vec![1; 5])
        );
        let data = bytes(|length| nw_passkey_assertion_authenticator_data(signed, length)).unwrap();
        assert_eq!(data.len(), 37);
        // Present, verified, and backed up.
        assert_eq!(data[32], 0b0001_1101);
        let signature = bytes(|length| nw_passkey_assertion_signature(signed, length)).unwrap();
        let message = [&data[..], &hash[..]].concat();
        assert!(testing::passkey_signature_is_by(
            &public_key(0),
            &message,
            &signature
        ));
        assert!(!testing::passkey_signature_is_by(
            &public_key(1),
            &message,
            &signature
        ));
        nw_passkey_assertion_free(signed);
    }
    // Not for another website, and a login that asks for the password again only with it.
    let (refused, problem) = sign(&org, 1, None);
    assert!(refused.is_null());
    assert_eq!(problem, NwProblem::NotFound);
    let (refused, problem) = sign(&org, 2, None);
    assert!(refused.is_null());
    assert_eq!(problem, NwProblem::PasswordRequired);
    let (refused, problem) = sign(&org, 2, Some(&c("not the password")));
    assert!(refused.is_null());
    assert_eq!(problem, NwProblem::WrongPassword);
    let (signed, problem) = sign(&org, 2, Some(&password));
    assert_eq!(problem, NwProblem::None);
    unsafe {
        let data = bytes(|length| nw_passkey_assertion_authenticator_data(signed, length)).unwrap();
        let signature = bytes(|length| nw_passkey_assertion_signature(signed, length)).unwrap();
        assert!(testing::passkey_signature_is_by(
            &public_key(1),
            &[&data[..], &hash[..]].concat(),
            &signature
        ));
        nw_passkey_assertion_free(signed);
    }

    // A new passkey could go in the login for the website that has none.
    let homes = |rp_id: &CStr, search: &str| -> Vec<String> {
        let search = c(search);
        let homes = unsafe { nw_filler_passkey_homes(filler, rp_id.as_ptr(), search.as_ptr()) };
        assert!(!homes.is_null());
        let names = (0..unsafe { nw_fill_candidates_count(homes) })
            .map(|index| unsafe { string(nw_fill_candidates_name(homes, index)).unwrap() })
            .collect();
        unsafe { nw_fill_candidates_free(homes) };
        names
    };
    assert_eq!(homes(&com, ""), ["Plain"]);
    assert!(homes(&org, "").is_empty());
    assert_eq!(homes(&org, "plain"), ["Plain"]);
    assert!(homes(&com, "site").is_empty());

    // Creating one is refused as the core refuses it, and otherwise waits on the server, which
    // this vault has none of: nothing is reported as made.
    let user_handle = [9_u8; 8];
    let new = |rp_id: &CStr| unsafe {
        nw_new_passkey(
            rp_id.as_ptr(),
            c("new@example.com").as_ptr(),
            user_handle.as_ptr(),
            user_handle.len(),
            hash.as_ptr(),
            hash.len(),
        )
    };
    let create = |new: *const NwNewPasskey, home: Option<&str>| {
        let home = home.map(c);
        let mut problem = NwProblem::None;
        let created = unsafe {
            nw_filler_passkey_create(
                filler,
                new,
                home.as_ref().map_or(ptr::null(), |home| home.as_ptr()),
                ptr::null(),
                &mut problem,
            )
        };
        assert!(created.is_null());
        let said = unsafe {
            let message = nw_filler_message(filler);
            let said = string(message);
            nw_string_free(message);
            said
        };
        (problem, said.unwrap_or_default())
    };
    let other_kind = new(&com);
    unsafe {
        nw_new_passkey_name(other_kind, c("Example").as_ptr(), ptr::null());
        nw_new_passkey_accept(other_kind, -257);
    }
    let (problem, said) = create(other_kind, None);
    assert_eq!(problem, NwProblem::Unsupported, "{said}");
    let has_it = new(&com);
    unsafe {
        nw_new_passkey_accept(has_it, -7);
        nw_new_passkey_exclude(has_it, [1_u8; 16].as_ptr(), 16);
    }
    let (problem, said) = create(has_it, None);
    assert_eq!(problem, NwProblem::InvalidInput);
    assert!(said.contains("already has a passkey"), "{said}");
    let wanted = new(&com);
    let (problem, said) = create(wanted, Some(&made[0].0));
    assert_eq!(problem, NwProblem::InvalidInput);
    assert!(said.contains("already has a passkey"), "{said}");
    let (problem, _) = create(wanted, Some(&made[1].0));
    assert_eq!(problem, NwProblem::InvalidInput, "a login with a passkey");
    let (problem, said) = create(wanted, Some(&made[2].0));
    assert_eq!(problem, NwProblem::Network, "{said}");
    // A login of its own takes a vault that has been synced, which this one never was.
    let (problem, said) = create(wanted, None);
    assert_eq!(problem, NwProblem::InvalidInput);
    assert!(said.contains("synced first"), "{said}");
    unsafe {
        for new in [other_kind, has_it, wanted] {
            nw_new_passkey_free(new);
        }
    }

    // In the app, the login shows its passkey by when it was made, and the editor shows it by
    // its website, to be removed and nothing else.
    shell.select("Site");
    shell.until("the login is shown", |snapshot| unsafe {
        nw_snapshot_detail_field_count(snapshot) > 0
    });
    shell.read(|snapshot| unsafe {
        let at = (0..nw_snapshot_detail_field_count(snapshot))
            .find(|&index| nw_snapshot_detail_field_role(snapshot, index) == NwFieldRole::Passkey)
            .expect("the passkey is one of the login's fields");
        assert_eq!(
            string(nw_snapshot_detail_field_value(snapshot, at)).unwrap(),
            "1772600767"
        );
        assert_eq!(
            nw_snapshot_detail_field_kind(snapshot, at),
            NwValueKind::Moment
        );
        assert!(!nw_snapshot_detail_field_concealed(snapshot, at));
        assert!(!nw_snapshot_detail_field_copies(snapshot, at));
    });
    unsafe { nw_app_edit_selected(app) };
    let at = shell.last_field(NwFieldRole::Passkey);
    shell.draft(|draft| unsafe {
        assert_eq!(
            string(nw_draft_field_value(draft, at)).unwrap(),
            "example.com"
        );
        assert_eq!(nw_draft_field_control(draft, at), NwControl::Shown);
        assert!(nw_draft_field_fixed(draft, at));
        assert!(nw_draft_field_can_remove(draft, at));
    });
    assert!(!shell.read(|snapshot| unsafe { nw_snapshot_draft_changed(snapshot) }));
    unsafe {
        // What is shown cannot be typed over.
        nw_app_draft_set_value(app, at, c("evil.example").as_ptr());
        nw_app_draft_remove_field(app, at);
    }
    assert!(!shell.draft_roles().contains(&NwFieldRole::Passkey));
    assert!(shell.read(|snapshot| unsafe { nw_snapshot_draft_changed(snapshot) }));
    unsafe { nw_app_cancel_edit(app) };

    // Locked, nothing signs, and the system is told nothing new.
    unsafe { nw_app_lock(app) };
    let (refused, problem) = sign(&com, 1, None);
    assert!(refused.is_null());
    assert_eq!(problem, NwProblem::Locked);
    unsafe {
        assert!(nw_filler_passkeys(filler, com.as_ptr(), ptr::null()).is_null());
        assert!(nw_filler_passkey_homes(filler, com.as_ptr(), ptr::null()).is_null());
        assert!(nw_app_passkey_identities(app).is_null());
        nw_filler_free(filler);
    }
}

#[test]
fn passkeys_are_answered_with_nulls_where_there_is_nothing_to_ask() {
    unsafe {
        assert!(nw_app_passkey_identities(ptr::null()).is_null());
        assert_eq!(nw_passkey_identities_count(ptr::null()), 0);
        assert!(nw_passkey_identities_id(ptr::null(), 0).is_null());
        assert!(nw_passkey_identities_rp_id(ptr::null(), 0).is_null());
        assert!(nw_passkey_identities_user_name(ptr::null(), 0).is_null());
        let mut length = 7;
        assert!(nw_passkey_identities_credential_id(ptr::null(), 0, &mut length).is_null());
        assert_eq!(length, 0);
        assert!(nw_passkey_identities_user_handle(ptr::null(), 0, ptr::null_mut()).is_null());
        nw_passkey_identities_free(ptr::null_mut());

        nw_passkey_ids_add(ptr::null_mut(), ptr::null(), 0);
        nw_passkey_ids_free(ptr::null_mut());
        assert!(nw_filler_passkeys(ptr::null(), ptr::null(), ptr::null()).is_null());
        assert_eq!(nw_passkey_candidates_count(ptr::null()), 0);
        assert!(nw_passkey_candidates_id(ptr::null(), 0).is_null());
        assert!(nw_passkey_candidates_name(ptr::null(), 0).is_null());
        assert!(nw_passkey_candidates_user_name(ptr::null(), 0).is_null());
        assert!(nw_passkey_candidates_credential_id(ptr::null(), 0, &mut length).is_null());
        assert!(!nw_passkey_candidates_reprompt(ptr::null(), 0));
        nw_passkey_candidates_free(ptr::null_mut());

        let mut problem = NwProblem::None;
        let refused = nw_filler_passkey_assert(
            ptr::null(),
            ptr::null(),
            ptr::null(),
            0,
            ptr::null(),
            0,
            ptr::null(),
            &mut problem,
        );
        assert!(refused.is_null());
        assert_eq!(problem, NwProblem::InvalidInput);
        assert!(nw_passkey_assertion_item(ptr::null()).is_null());
        length = 7;
        assert!(nw_passkey_assertion_credential_id(ptr::null(), &mut length).is_null());
        assert_eq!(length, 0);
        assert!(nw_passkey_assertion_authenticator_data(ptr::null(), &mut length).is_null());
        assert!(nw_passkey_assertion_signature(ptr::null(), &mut length).is_null());
        assert!(nw_passkey_assertion_user_handle(ptr::null(), ptr::null_mut()).is_null());
        nw_passkey_assertion_free(ptr::null_mut());

        assert!(nw_filler_passkey_homes(ptr::null(), ptr::null(), ptr::null()).is_null());
        assert!(nw_new_passkey(ptr::null(), ptr::null(), ptr::null(), 0, ptr::null(), 0).is_null());
        nw_new_passkey_name(ptr::null_mut(), ptr::null(), ptr::null());
        nw_new_passkey_accept(ptr::null_mut(), -7);
        nw_new_passkey_exclude(ptr::null_mut(), ptr::null(), 0);
        nw_new_passkey_free(ptr::null_mut());
        problem = NwProblem::None;
        let refused = nw_filler_passkey_create(
            ptr::null(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            &mut problem,
        );
        assert!(refused.is_null());
        assert_eq!(problem, NwProblem::InvalidInput);
        assert!(nw_passkey_created_item(ptr::null()).is_null());
        assert!(nw_passkey_created_credential_id(ptr::null(), &mut length).is_null());
        assert!(nw_passkey_created_attestation_object(ptr::null(), &mut length).is_null());
        nw_passkey_created_free(ptr::null_mut());
    }
}

/// Exercises the auto-type workflow through the C ABI: triggering on a target window, choosing a
/// login, verifying reprompts, remembering a window title, and fetching fields to type.
#[test]
fn a_login_is_typed_into_another_programs_window_through_the_c_abi() {
    use nw_core::{FieldInput, ItemKind, NewItem, testing};

    let dir = tempfile::tempdir().unwrap();
    let paths = nw_core::Paths::in_dir(dir.path());
    let password = testing::account_on_disk(testing::CLASSIC, &paths);
    let login = |name: &str, username: &str, secret: &str, address: &str| {
        let mut new = NewItem::named(ItemKind::Login, name);
        new.username = Some(username.to_owned());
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
    remote.fields = vec![
        FieldInput {
            name: "Domain".into(),
            value: "CORP".into(),
            hidden: Some(false),
            kind: None,
            linked_id: None,
        },
        FieldInput {
            name: "PIN".into(),
            value: "4321".into(),
            hidden: Some(true),
            kind: None,
            linked_id: None,
        },
    ];
    let mut guarded = login(
        "Guarded",
        "root",
        "guarded-password",
        "apptitle://Guarded Tool",
    );
    guarded.reprompt = true;
    let ids = testing::items_on_disk(
        testing::CLASSIC,
        &paths,
        &[
            remote,
            login("VPN one", "one", "vpn-one", "apptitle://Example VPN"),
            login("VPN two", "two", "vpn-two", "apptitle://example vpn"),
            guarded,
        ],
    );
    let shell = Shell::in_dir(dir, false);
    let password = c(&password);
    shell.unlock(&password);
    let app = shell.app;

    let ask = |title: &str, program: Option<&str>, reachable: bool| {
        let title = c(title);
        let program = program.map(c);
        // SAFETY: `app` is valid and strings are null or NUL-terminated.
        unsafe {
            nw_app_type_into(
                app,
                title.as_ptr(),
                program.as_ref().map_or(ptr::null(), |it| it.as_ptr()),
                reachable,
            )
        }
    };
    let stage = || shell.read(|snapshot| unsafe { nw_snapshot_typing_stage(snapshot) });
    let offered = || {
        shell.read(|snapshot| unsafe {
            (0..nw_snapshot_typing_login_count(snapshot))
                .map(|index| {
                    (
                        str_from(nw_snapshot_typing_login_name(snapshot, index))
                            .unwrap()
                            .to_owned(),
                        str_from(nw_snapshot_typing_login_username(snapshot, index))
                            .unwrap()
                            .to_owned(),
                    )
                })
                .collect::<Vec<_>>()
        })
    };
    // Fetches a field's secret text to type, returning `None` if unavailable.
    let take = |request: u64, field: usize| unsafe {
        let text = nw_app_take_typing(app, request, field);
        let taken = string(text);
        nw_string_free(text);
        taken
    };
    let mstsc = Some(r"C:\Windows\System32\mstsc.exe");

    // Auto-Type is off by default except on Windows, and its shortcut is off everywhere.
    let setting = NwSetting::Autotype as u32;
    let by_shortcut = NwSetting::AutotypeByShortcut as u32;
    unsafe {
        assert_eq!(nw_setting_kind(setting), NwSettingKind::YesOrNo);
        assert_eq!(nw_setting_kind(by_shortcut), NwSettingKind::YesOrNo);
        assert_eq!(nw_app_setting(app, setting), u64::from(cfg!(windows)));
        assert_eq!(nw_app_setting(app, by_shortcut), 0);
        assert!(!nw_app_uses_typing_shortcut(app));
        assert!(!nw_app_uses_typing_shortcut(ptr::null()));
    }
    assert_eq!(ask("Remote Desktop Connection", mstsc, true), 0);
    assert_eq!(stage(), NwTypingStage::None);
    // Turning Auto-Type on turns its shortcut on too.
    unsafe {
        nw_app_set_setting(app, setting, 0);
        nw_app_set_setting(app, setting, 1);
        assert_eq!(nw_app_setting(app, by_shortcut), 1);
        assert!(nw_app_uses_typing_shortcut(app));
    }

    // Single matching login advances straight to `Fields` with secrets omitted from the snapshot.
    let request = ask("Remote Desktop Connection", mstsc, true);
    assert_eq!(request, 1);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_typing_stage(snapshot), NwTypingStage::Fields);
        assert_eq!(nw_snapshot_typing_request(snapshot), 1);
        assert_eq!(
            str_from(nw_snapshot_typing_window(snapshot)),
            Some("Remote Desktop Connection")
        );
        assert_eq!(
            str_from(nw_snapshot_typing_login(snapshot)),
            Some("Remote Desktop")
        );
        assert_eq!(nw_snapshot_typing_caution(snapshot), NwTypingCaution::None);
        assert_eq!(nw_snapshot_typing_login_count(snapshot), 0);
        let listed: Vec<_> = (0..nw_snapshot_typing_field_count(snapshot))
            .map(|index| {
                (
                    nw_snapshot_typing_field_kind(snapshot, index),
                    str_from(nw_snapshot_typing_field_label(snapshot, index)).unwrap(),
                    str_from(nw_snapshot_typing_field_shown(snapshot, index)),
                )
            })
            .collect();
        assert_eq!(
            listed,
            [
                (NwTypedField::Username, "", Some("admin")),
                (NwTypedField::Password, "", None),
                (NwTypedField::Code, "", None),
                (NwTypedField::Custom, "Domain", Some("CORP")),
                (NwTypedField::Custom, "PIN", None),
            ]
        );
        // Out-of-range field index.
        assert_eq!(
            nw_snapshot_typing_field_kind(snapshot, 5),
            NwTypedField::Custom
        );
        assert!(nw_snapshot_typing_field_label(snapshot, 5).is_null());
        assert!(nw_snapshot_typing_field_shown(snapshot, 5).is_null());
    });
    // Fields can be fetched repeatedly while the session stays active.
    assert_eq!(take(request, 1).as_deref(), Some("rdp-password"));
    assert_eq!(take(request, 0).as_deref(), Some("admin"));
    assert_eq!(take(request, 0).as_deref(), Some("admin"));
    let code = take(request, 2).unwrap();
    assert!(code.len() == 6 && code.chars().all(|digit| digit.is_ascii_digit()));
    assert_eq!(take(request, 3).as_deref(), Some("CORP"));
    assert_eq!(take(request, 4).as_deref(), Some("4321"));
    assert_eq!(take(request, 5), None, "out-of-range field index");
    assert_eq!(take(request + 1, 0), None, "mismatched request ID");
    assert_eq!(stage(), NwTypingStage::Fields);
    // Canceling ends the session.
    unsafe { nw_app_typing_cancel(app) };
    assert_eq!(stage(), NwTypingStage::None);
    assert_eq!(take(request, 0), None);

    // Multiple matches enter `Choose`, supporting search across all logins.
    let request = ask("Example VPN", None, true);
    assert_eq!(stage(), NwTypingStage::Choose);
    assert_eq!(
        offered(),
        [
            ("VPN one".to_owned(), "one".to_owned()),
            ("VPN two".to_owned(), "two".to_owned())
        ]
    );
    let looked_for = c("remote");
    unsafe { nw_app_typing_search(app, looked_for.as_ptr()) };
    assert_eq!(
        offered(),
        [("Remote Desktop".to_owned(), "admin".to_owned())]
    );
    shell.read(|snapshot| unsafe {
        assert_eq!(
            str_from(nw_snapshot_typing_search(snapshot)),
            Some("remote")
        );
        assert_eq!(
            str_from(nw_snapshot_typing_login_id(snapshot, 0)),
            Some(ids[0].as_str())
        );
        assert!(nw_snapshot_typing_login_id(snapshot, 1).is_null());
        assert!(nw_snapshot_typing_login_name(snapshot, 1).is_null());
        assert!(nw_snapshot_typing_login_username(snapshot, 1).is_null());
        assert!(nw_snapshot_typing_login(snapshot).is_null());
        assert_eq!(nw_snapshot_typing_field_count(snapshot), 0);
    });
    unsafe { nw_app_typing_search(app, ptr::null()) };
    assert_eq!(offered().len(), 2);
    // Selecting an item not in the current candidate list is rejected.
    let other = c(&ids[0]);
    unsafe { nw_app_typing_choose(app, other.as_ptr(), ptr::null()) };
    assert_eq!(stage(), NwTypingStage::Choose);
    let chosen = c(&ids[2]);
    unsafe { nw_app_typing_choose(app, chosen.as_ptr(), ptr::null()) };
    assert_eq!(stage(), NwTypingStage::Fields);
    assert_eq!(take(request, 0).as_deref(), Some("two"));
    assert_eq!(take(request, 1).as_deref(), Some("vpn-two"));

    // Browser windows always require manual selection and report `Browser` caution.
    ask(
        "Remote Desktop Connection",
        Some(r"C:\Program Files\Mozilla Firefox\firefox.exe"),
        true,
    );
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_typing_stage(snapshot), NwTypingStage::Choose);
        assert_eq!(
            nw_snapshot_typing_caution(snapshot),
            NwTypingCaution::Browser
        );
        assert_eq!(nw_snapshot_typing_login_count(snapshot), 1);
    });

    // Remembering a window title: invalid substrings fail validation before advancing; server
    // save failures are reported alongside `Fields` without blocking typing.
    let request = ask("Sign in - Example VPN", mstsc, true);
    shell.read(|snapshot| unsafe {
        assert_eq!(
            str_from(nw_snapshot_typing_remember(snapshot)),
            Some("Example VPN")
        );
        assert!(nw_snapshot_typing_remembered(snapshot).is_null());
        assert_eq!(
            nw_snapshot_typing_remember_problem(snapshot),
            NwProblem::None
        );
    });
    let chosen = c(&ids[1]);
    let not_there = c("Another program");
    unsafe { nw_app_typing_choose(app, chosen.as_ptr(), not_there.as_ptr()) };
    assert_eq!(stage(), NwTypingStage::Choose);
    // Substrings not present in the window title are rejected via `remember_problem`.
    shell.read(|snapshot| unsafe {
        assert_eq!(
            nw_snapshot_typing_remember_problem(snapshot),
            NwProblem::InvalidInput
        );
        assert!(!nw_snapshot_typing_remember_problem_message(snapshot).is_null());
        assert_eq!(
            str_from(nw_snapshot_typing_remember(snapshot)),
            Some("Example VPN")
        );
    });
    let words = c("Example VPN");
    unsafe { nw_app_typing_choose(app, chosen.as_ptr(), words.as_ptr()) };
    assert_eq!(stage(), NwTypingStage::Fields);
    // Previous validation error clears immediately; offline server error arrives asynchronously.
    shell.read(|snapshot| unsafe {
        assert_ne!(
            nw_snapshot_typing_remember_problem(snapshot),
            NwProblem::InvalidInput
        );
    });
    shell.until("remember save failure", |snapshot| unsafe {
        nw_snapshot_typing_remember_problem(snapshot) != NwProblem::None
    });
    shell.read(|snapshot| unsafe {
        assert!(nw_snapshot_typing_remember(snapshot).is_null());
        assert!(nw_snapshot_typing_remembered(snapshot).is_null());
        assert!(!nw_snapshot_typing_remember_problem_message(snapshot).is_null());
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::None);
    });
    assert_eq!(take(request, 0).as_deref(), Some("one"));
    // Pressing the shortcut again on the same window dismisses the active session.
    assert_eq!(ask("Sign in - Example VPN", mstsc, true), 0);
    assert_eq!(stage(), NwTypingStage::None);
    // Per-field shortcuts pair auto-type modifiers with digits 1..=9.
    unsafe {
        let usual = NW_SHORTCUT_CONTROL | NW_SHORTCUT_ALT;
        assert_eq!(
            nw_app_typing_field_shortcut(app, 0),
            usual | u32::from(b'1')
        );
        assert_eq!(
            nw_app_typing_field_shortcut(app, 8),
            usual | u32::from(b'9')
        );
        assert_eq!(nw_app_typing_field_shortcut(app, 9), 0);
        assert_eq!(nw_app_typing_field_shortcut(ptr::null(), 0), 0);
    }

    // Unreachable window enters `Unreachable`.
    let request = ask("Remote Desktop Connection", mstsc, false);
    assert_eq!(stage(), NwTypingStage::Unreachable);
    assert_eq!(take(request, 0), None);
    unsafe { nw_app_typing_cancel(app) };
    assert_eq!(stage(), NwTypingStage::None);

    // Master password reprompt-protected login enters `Password` before `Fields`.
    let request = ask("Guarded Tool", mstsc, true);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_typing_stage(snapshot), NwTypingStage::Password);
        assert_eq!(
            str_from(nw_snapshot_typing_login(snapshot)),
            Some("Guarded")
        );
        assert!(!nw_snapshot_typing_wrong(snapshot));
    });
    assert_eq!(take(request, 0), None);
    let wrong = c("not the master password");
    unsafe { nw_app_typing_password(app, wrong.as_ptr()) };
    shell.until("wrong password indicated", |snapshot| unsafe {
        nw_snapshot_typing_wrong(snapshot) && nw_snapshot_activity(snapshot) == NwActivity::Idle
    });
    assert_eq!(stage(), NwTypingStage::Password);
    unsafe { nw_app_typing_password(app, password.as_ptr()) };
    shell.until("typing fields ready", |snapshot| unsafe {
        nw_snapshot_typing_stage(snapshot) == NwTypingStage::Fields
    });
    assert_eq!(take(request, 1).as_deref(), Some("guarded-password"));

    // Triggering while locked enters `Unlock` and resumes once unlocked.
    unsafe { nw_app_lock(app) };
    shell.until("locked vault", |snapshot| unsafe {
        nw_snapshot_screen(snapshot) == NwScreen::Locked
    });
    let request = ask("Remote Desktop Connection", mstsc, true);
    assert_eq!(stage(), NwTypingStage::Unlock);
    assert_eq!(take(request, 0), None);
    shell.unlock(&password);
    assert_eq!(stage(), NwTypingStage::Fields);
    assert_eq!(take(request, 0).as_deref(), Some("admin"));
    unsafe { nw_app_typing_cancel(app) };

    // With the shortcut off, a login selected in the app is typed into the window gone to next,
    // after the master password if it asks for one.
    unsafe {
        nw_app_set_setting(app, by_shortcut, 0);
        assert!(!nw_app_uses_typing_shortcut(app));
        assert_eq!(nw_app_typing_field_shortcut(app, 0), 0);
    }
    assert_eq!(ask("Remote Desktop Connection", mstsc, true), 0);
    let guarded = c(&ids[3]);
    unsafe { nw_app_select(app, guarded.as_ptr()) };
    shell.until("guarded login selected", |snapshot| unsafe {
        nw_snapshot_offers(snapshot, NwCommand::TypeIntoApp as u32)
            && nw_snapshot_can(snapshot, NwCommand::TypeIntoApp as u32)
    });
    unsafe {
        assert!(!nw_app_ready_for(app, NwWanted::TypeIntoApp as u32, 0));
        nw_app_confirm_password(app, password.as_ptr());
    }
    shell.until("master password given", |snapshot| unsafe {
        nw_snapshot_password_ask(snapshot) == NwPasswordAsk::None
    });
    let (mut wanted, mut index) = (NwWanted::Delete, 7);
    unsafe {
        assert!(nw_app_take_granted(app, &mut wanted, &mut index));
    }
    assert_eq!((wanted, index), (NwWanted::TypeIntoApp, 0));
    let request = unsafe { nw_app_type_selected(app) };
    assert!(request != 0);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_typing_stage(snapshot), NwTypingStage::Target);
        assert_eq!(nw_snapshot_typing_request(snapshot), request);
        assert_eq!(
            str_from(nw_snapshot_typing_login(snapshot)),
            Some("Guarded")
        );
        assert_eq!(str_from(nw_snapshot_typing_window(snapshot)), Some(""));
    });
    assert_eq!(take(request, 0), None);
    let notes = c("notes.txt - Notepad");
    let notepad = c(r"C:\Windows\notepad.exe");
    unsafe {
        nw_app_typing_target(app, request + 1, notes.as_ptr(), notepad.as_ptr(), true);
        assert_eq!(stage(), NwTypingStage::Target);
        nw_app_typing_target(app, request, notes.as_ptr(), notepad.as_ptr(), true);
        nw_app_typing_target(ptr::null(), request, ptr::null(), ptr::null(), true);
    }
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_typing_stage(snapshot), NwTypingStage::Fields);
        assert_eq!(
            str_from(nw_snapshot_typing_window(snapshot)),
            Some("notes.txt - Notepad")
        );
    });
    assert_eq!(take(request, 1).as_deref(), Some("guarded-password"));
    unsafe {
        nw_app_typing_cancel(app);
        assert_eq!(nw_app_type_selected(ptr::null()), 0);
        // Nothing to type while Auto-Type is off.
        nw_app_set_setting(app, setting, 0);
        assert_eq!(nw_app_type_selected(app), 0);
        nw_app_set_setting(app, setting, 1);
        nw_app_select(app, ptr::null());
    }

    // Auto-type shortcut defaults to Ctrl+Alt+B, persists to settings, and validates inputs.
    let usual = NW_SHORTCUT_CONTROL | NW_SHORTCUT_ALT | u32::from(b'B');
    let revision = || shell.read(|snapshot| unsafe { nw_snapshot_settings_revision(snapshot) });
    unsafe {
        assert_eq!(nw_app_typing_shortcut(app), usual);
        let before = revision();
        let chosen = NW_SHORTCUT_META | NW_SHORTCUT_SHIFT | u32::from(b'7');
        nw_app_set_typing_shortcut(app, chosen);
        assert_eq!(nw_app_typing_shortcut(app), chosen);
        assert_eq!(revision(), before + 1);
        let written: serde_json::Value =
            serde_json::from_slice(&std::fs::read(shell.dir.path().join("settings.json")).unwrap())
                .unwrap();
        assert_eq!(written["autotype_shortcut"], "shift+meta+7");
        // Reject bare keys, Shift-only shortcuts, non-alphanumeric keys, and modifier-only codes.
        for not_one in [
            u32::from(b'K'),
            NW_SHORTCUT_SHIFT | u32::from(b'K'),
            NW_SHORTCUT_CONTROL | u32::from(b'-'),
            NW_SHORTCUT_CONTROL,
        ] {
            nw_app_set_typing_shortcut(app, not_one);
            assert_eq!(nw_app_typing_shortcut(app), chosen, "{not_one:#x}");
            shell.read(|snapshot| {
                assert_eq!(nw_snapshot_problem(snapshot), NwProblem::InvalidInput);
            });
        }
        assert_eq!(revision(), before + 5);
    }

    // Null pointer edge cases.
    let title = c("Remote Desktop Connection");
    unsafe {
        assert_eq!(
            nw_app_type_into(ptr::null(), title.as_ptr(), ptr::null(), true),
            0
        );
        nw_app_typing_search(ptr::null(), ptr::null());
        nw_app_typing_choose(ptr::null(), ptr::null(), ptr::null());
        nw_app_typing_password(ptr::null(), ptr::null());
        nw_app_typing_cancel(ptr::null());
        assert!(nw_app_take_typing(ptr::null(), 1, 0).is_null());
        assert_eq!(nw_app_typing_shortcut(ptr::null()), 0);
        nw_app_set_typing_shortcut(ptr::null(), usual);
        assert_eq!(nw_snapshot_typing_stage(ptr::null()), NwTypingStage::None);
        assert_eq!(nw_snapshot_typing_request(ptr::null()), 0);
        assert!(nw_snapshot_typing_window(ptr::null()).is_null());
        assert!(nw_snapshot_typing_search(ptr::null()).is_null());
        assert_eq!(
            nw_snapshot_typing_caution(ptr::null()),
            NwTypingCaution::None
        );
        assert_eq!(nw_snapshot_typing_login_count(ptr::null()), 0);
        assert!(nw_snapshot_typing_login_id(ptr::null(), 0).is_null());
        assert!(nw_snapshot_typing_login(ptr::null()).is_null());
        assert_eq!(nw_snapshot_typing_field_count(ptr::null()), 0);
        assert_eq!(
            nw_snapshot_typing_field_kind(ptr::null(), 0),
            NwTypedField::Custom
        );
        assert!(nw_snapshot_typing_field_label(ptr::null(), 0).is_null());
        assert!(nw_snapshot_typing_field_shown(ptr::null(), 0).is_null());
        assert!(!nw_snapshot_typing_wrong(ptr::null()));
        assert!(nw_snapshot_typing_remember(ptr::null()).is_null());
        assert!(nw_snapshot_typing_remembered(ptr::null()).is_null());
        assert_eq!(
            nw_snapshot_typing_remember_problem(ptr::null()),
            NwProblem::None
        );
        assert!(nw_snapshot_typing_remember_problem_message(ptr::null()).is_null());
    }
    shell.read(|snapshot| unsafe {
        assert!(nw_snapshot_typing_window(snapshot).is_null());
        assert!(nw_snapshot_typing_search(snapshot).is_null());
    });
}

/// Verifies browser save-login offers through the agent socket and C ABI.
#[test]
fn a_login_that_was_typed_in_a_browser_is_offered_through_the_c_abi() {
    use nw_agent::protocol::Request;
    use nw_core::{HeldField, PageField, ScreenBox};

    let shell = Shell::open(true);
    let app = shell.app;
    unsafe { nw_app_set_setting(app, NwSetting::Browser as u32, 1) };
    let mut browser = command_line(&shell);
    let field = |field, kind: &str, value: &str, y| HeldField {
        field: PageField {
            field,
            kind: kind.to_owned(),
            form: Some(0),
            shown: true,
            editable: true,
            screen: Some(ScreenBox {
                x: 700,
                y,
                width: 200,
                height: 24,
            }),
            ..PageField::default()
        },
        value: value.to_owned(),
    };
    let typed = |tab| Request::BrowserTyped {
        tab,
        page: "https://www.typed.example/login".into(),
        fields: vec![
            field(0, "email", "somebody", 300),
            field(1, "password", "a typed password", 340),
        ],
    };
    let offered = || shell.read(|snapshot| unsafe { nw_snapshot_save_offer(snapshot) });
    assert_eq!(offered(), 0);

    // Submitted credentials wait for post-navigation confirmation before creating an offer.
    assert!(browser.call(typed(9)).unwrap().waits().ok().unwrap());
    assert_eq!(offered(), 0);
    // Landing on a page that still shows a password field means login failed (discarded).
    let landed = |tab, asks| Request::BrowserLanded { tab, asks };
    browser.call(landed(9, true)).unwrap().done().ok().unwrap();
    assert!(browser.call(typed(9)).unwrap().waits().ok().unwrap());
    browser.call(landed(9, false)).unwrap().done().ok().unwrap();
    shell.until("save offer created", |snapshot| unsafe {
        nw_snapshot_save_offer(snapshot) != 0
    });
    let offer = offered();
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_save_kind(snapshot), NwSaveKind::New);
        assert_eq!(
            string(nw_snapshot_save_site(snapshot)).as_deref(),
            Some("typed.example")
        );
        assert_eq!(
            string(nw_snapshot_save_username(snapshot)).as_deref(),
            Some("somebody")
        );
        assert!(nw_snapshot_save_login(snapshot).is_null());
        assert!(!nw_snapshot_save_saving(snapshot));
        assert_eq!(nw_snapshot_save_problem(snapshot), NwProblem::None);
        assert!(nw_snapshot_save_problem_message(snapshot).is_null());
        // Bounding box of the submitted form fields is exposed for panel anchoring.
        let (mut x, mut y, mut width, mut height) = (0i32, 0i32, 0u32, 0u32);
        assert!(nw_snapshot_save_near(
            snapshot,
            &mut x,
            &mut y,
            &mut width,
            &mut height
        ));
        assert_eq!((x, y, width, height), (700, 300, 200, 64));
        assert!(nw_snapshot_save_near(
            snapshot,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut()
        ));
    });

    // Saving against an offline test vault fails on the offer itself without setting the main
    // app problem.
    unsafe {
        nw_app_save_typed(app, offer + 1, ptr::null());
        nw_app_save_typed(ptr::null(), offer, ptr::null());
        nw_app_save_typed(app, offer, ptr::null());
    }
    shell.until("save offer error", |snapshot| unsafe {
        nw_snapshot_save_problem(snapshot) != NwProblem::None && !nw_snapshot_save_saving(snapshot)
    });
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_save_offer(snapshot), offer);
        assert!(
            !string(nw_snapshot_save_problem_message(snapshot))
                .unwrap()
                .is_empty()
        );
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::None);
    });
    // Dismissing clears the offer.
    unsafe {
        nw_app_dismiss_save(ptr::null());
        nw_app_dismiss_save(app);
    }
    assert_eq!(offered(), 0);
    unsafe {
        assert_eq!(nw_snapshot_save_offer(ptr::null()), 0);
        assert_eq!(nw_snapshot_save_kind(ptr::null()), NwSaveKind::None);
        assert!(nw_snapshot_save_site(ptr::null()).is_null());
        assert!(nw_snapshot_save_username(ptr::null()).is_null());
        assert!(nw_snapshot_save_login(ptr::null()).is_null());
        assert!(!nw_snapshot_save_saving(ptr::null()));
        assert!(!nw_snapshot_save_asks_password(ptr::null()));
        assert_eq!(nw_snapshot_save_problem(ptr::null()), NwProblem::None);
        assert!(nw_snapshot_save_problem_message(ptr::null()).is_null());
        assert!(!nw_snapshot_save_near(
            ptr::null(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut()
        ));
    }
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_save_kind(snapshot), NwSaveKind::None);
        assert!(nw_snapshot_save_site(snapshot).is_null());
    });
}

/// Verifies opening a browser save offer in the item editor and managing never-save site
/// exclusions through the C ABI.
#[test]
fn a_typed_login_is_looked_over_or_its_site_left_out_through_the_c_abi() {
    use nw_agent::protocol::Request;
    use nw_core::{HeldField, PageField};

    let shell = Shell::open(true);
    let app = shell.app;
    unsafe { nw_app_set_setting(app, NwSetting::Browser as u32, 1) };
    let mut browser = command_line(&shell);
    let field = |field, kind: &str, value: &str| HeldField {
        field: PageField {
            field,
            kind: kind.to_owned(),
            form: Some(0),
            shown: true,
            editable: true,
            ..PageField::default()
        },
        value: value.to_owned(),
    };
    let mut typed = |tab| {
        let typed = Request::BrowserTyped {
            tab,
            page: "https://www.typed.example/login".into(),
            fields: vec![
                field(0, "email", "somebody"),
                field(1, "password", "a typed password"),
            ],
        };
        assert!(browser.call(typed).unwrap().waits().ok().unwrap());
        let landed = Request::BrowserLanded { tab, asks: false };
        browser.call(landed).unwrap().done().ok().unwrap();
    };
    let offered = || shell.read(|snapshot| unsafe { nw_snapshot_save_offer(snapshot) });
    let left_out = || {
        // SAFETY: `app` is valid and each returned string is freed after copying.
        unsafe {
            (0..nw_app_never_saved_count(app))
                .map(|index| {
                    let name = nw_app_never_saved_site(app, index);
                    let read = string(name).unwrap();
                    nw_string_free(name);
                    read
                })
                .collect::<Vec<_>>()
        }
    };
    unsafe {
        assert!(!nw_snapshot_save_can_edit(ptr::null()));
        assert!(!nw_snapshot_save_can_never(ptr::null()));
        assert_eq!(nw_app_never_saved_count(ptr::null()), 0);
        assert!(nw_app_never_saved_site(ptr::null(), 0).is_null());
        assert!(!nw_app_edit_typed(ptr::null(), 1));
        nw_app_never_save_typed(ptr::null(), 1);
        nw_app_allow_saving(ptr::null(), ptr::null());
    }
    assert!(left_out().is_empty());

    // New login offers allow both editing and never-saving.
    typed(4);
    shell.until("save offer created", |snapshot| unsafe {
        nw_snapshot_save_offer(snapshot) != 0
    });
    shell.read(|snapshot| unsafe {
        assert!(nw_snapshot_save_can_edit(snapshot));
        assert!(nw_snapshot_save_can_never(snapshot));
    });

    // Excluding the site dismisses the offer, updates settings, and suppresses future offers.
    let revision = shell.read(|snapshot| unsafe { nw_snapshot_settings_revision(snapshot) });
    unsafe { nw_app_never_save_typed(app, offered()) };
    assert_eq!(offered(), 0);
    assert_eq!(left_out(), ["typed.example"]);
    unsafe { assert!(nw_app_never_saved_site(app, 1).is_null()) };
    assert!(shell.read(|snapshot| unsafe { nw_snapshot_settings_revision(snapshot) }) > revision);
    typed(4);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(offered(), 0);

    // Removing the exclusion re-enables save offers for the site.
    let site = c("typed.example");
    unsafe {
        nw_app_allow_saving(app, ptr::null());
        nw_app_allow_saving(app, site.as_ptr());
    }
    assert!(left_out().is_empty());
    typed(4);
    shell.until("save offer created again", |snapshot| unsafe {
        nw_snapshot_save_offer(snapshot) != 0
    });

    // Opening in the editor closes the offer and pre-fills a new login draft.
    let offer = offered();
    unsafe {
        assert!(!nw_app_edit_typed(app, offer + 1));
        assert_eq!(offered(), offer);
        assert!(nw_app_edit_typed(app, offer));
    }
    assert_eq!(offered(), 0);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::NewItem);
        assert!(nw_snapshot_draft_can_save(snapshot));
    });
    unsafe {
        let draft = nw_app_draft(app);
        assert_eq!(
            string(nw_draft_name(draft)).as_deref(),
            Some("typed.example")
        );
        nw_draft_free(draft);
    }
    // While the editor is already open, `can_edit` is false on new save offers.
    typed(4);
    shell.until("second save offer", |snapshot| unsafe {
        nw_snapshot_save_offer(snapshot) != 0
    });
    shell.read(|snapshot| unsafe {
        assert!(!nw_snapshot_save_can_edit(snapshot));
        assert!(nw_snapshot_save_can_never(snapshot));
    });
    unsafe { assert!(!nw_app_edit_typed(app, offered())) };
}

/// Verifies that updating a reprompt-protected login via a browser save offer requires the
/// master password.
#[test]
fn a_typed_password_for_a_login_that_asks_again_takes_the_master_password_through_the_c_abi() {
    use nw_agent::protocol::Request;
    use nw_core::{HeldField, ItemKind, NewItem, PageField, testing};

    let dir = tempfile::tempdir().unwrap();
    let paths = nw_core::Paths::in_dir(dir.path());
    let password = testing::account_on_disk(testing::CLASSIC, &paths);
    let login = |name: &str, username: &str, secret: &str, address: &str, asks: bool| {
        let mut new = NewItem::named(ItemKind::Login, name);
        new.username = Some(username.to_owned());
        new.password = Some(secret.to_owned());
        new.uris = vec![address.into()];
        new.reprompt = asks;
        new
    };
    testing::items_on_disk(
        testing::CLASSIC,
        &paths,
        &[
            login(
                "Guarded",
                "guard",
                "guarded-password",
                "https://guarded.example",
                true,
            ),
            login(
                "Plain",
                "plain",
                "plain-password",
                "https://plain.example",
                false,
            ),
        ],
    );
    let shell = Shell::in_dir(dir, true);
    let password = c(&password);
    shell.unlock(&password);
    let app = shell.app;
    unsafe { nw_app_set_setting(app, NwSetting::Browser as u32, 1) };
    let mut browser = command_line(&shell);
    let field = |field, kind: &str, value: &str| HeldField {
        field: PageField {
            field,
            kind: kind.to_owned(),
            form: Some(0),
            shown: true,
            editable: true,
            ..PageField::default()
        },
        value: value.to_owned(),
    };
    let mut offered = |tab, page: &str, username: &str| {
        let before = shell.read(|snapshot| unsafe { nw_snapshot_save_offer(snapshot) });
        let typed = Request::BrowserTyped {
            tab,
            page: page.into(),
            fields: vec![
                field(0, "text", username),
                field(1, "password", "typed another"),
            ],
        };
        assert!(browser.call(typed).unwrap().waits().ok().unwrap());
        let landed = Request::BrowserLanded { tab, asks: false };
        browser.call(landed).unwrap().done().ok().unwrap();
        shell.until("save offer created", |snapshot| unsafe {
            nw_snapshot_save_offer(snapshot) > before
        });
        shell.read(|snapshot| unsafe { nw_snapshot_save_offer(snapshot) })
    };

    // Unprotected login update does not ask for the master password.
    let offer = offered(1, "https://plain.example/login", "plain");
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_save_kind(snapshot), NwSaveKind::Update);
        assert!(!nw_snapshot_save_asks_password(snapshot));
    });
    unsafe {
        nw_app_attend_save(ptr::null(), offer);
        nw_app_attend_save(app, offer);
    }

    // Reprompt-protected login update sets `asks_password = true`.
    let offer = offered(2, "https://guarded.example/login", "guard");
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_save_kind(snapshot), NwSaveKind::Update);
        assert_eq!(
            string(nw_snapshot_save_login(snapshot)).as_deref(),
            Some("Guarded")
        );
        assert!(nw_snapshot_save_asks_password(snapshot));
    });
    // Submits `nw_app_save_typed` and returns the resulting offer problem code.
    let said = |given: Option<&CStr>| {
        unsafe { nw_app_save_typed(app, offer, given.map_or(ptr::null(), CStr::as_ptr)) };
        shell.until("save offer outcome", |snapshot| unsafe {
            nw_snapshot_save_problem(snapshot) != NwProblem::None
                && !nw_snapshot_save_saving(snapshot)
        });
        shell.read(|snapshot| unsafe {
            assert_eq!(nw_snapshot_save_offer(snapshot), offer);
            assert!(nw_snapshot_save_asks_password(snapshot));
            nw_snapshot_save_problem(snapshot)
        })
    };
    assert_eq!(said(None), NwProblem::PasswordRequired);
    assert_eq!(said(Some(&c(""))), NwProblem::PasswordRequired);
    assert_eq!(
        said(Some(&c("not the master password"))),
        NwProblem::WrongPassword
    );
    // With the correct master password, verification passes and proceeds to the (offline) server.
    let then = said(Some(&password));
    assert!(
        !matches!(
            then,
            NwProblem::PasswordRequired | NwProblem::WrongPassword | NwProblem::Internal
        ),
        "{then:?}"
    );
    unsafe { nw_app_dismiss_save(app) };
}
