//! Non-blocking commands sent from the shell to the core. Each command updates state and
//! triggers a change notification.

use std::{ffi::c_char, ptr};

use nw_core::{DeviceAnswer, Scope, TwoFactorProvider, Wanted, linked_role};

use super::{
    NwApp, NwDeviceAnswer, NwFieldRole, NwWanted, SecretText, app_of, bytes_from, field_role,
    guard, kind_of, scope_of, setting_of, str_from, with_app,
};

/// Returns whether this client can complete login with the given `NwTwoFactorProvider` wire ID.
///
/// Code-based providers are supported. Providers requiring a browser or hardware protocol appear
/// in `nw_snapshot_two_factor_provider` only when the account has no supported method, so the UI
/// can explain why login cannot proceed.
#[unsafe(no_mangle)]
pub extern "C" fn nw_two_factor_can_complete(provider: u32) -> bool {
    TwoFactorProvider::from_wire_id(provider).is_supported()
}

/// Updates the server URL in the login form as the user types. The snapshot updates
/// `nw_snapshot_login_warns_unencrypted` and `nw_snapshot_login_allows_unencrypted` accordingly.
///
/// # Safety
///
/// `app` must be null or valid; `server` must be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_set_login_server(app: *const NwApp, server: *const c_char) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        if let (Some(app), Some(server)) = (unsafe { app_of(app) }, unsafe { str_from(server) }) {
            app.set_login_server(server);
        }
    });
}

/// Sets whether the user explicitly confirmed logging in over unencrypted HTTP for the current
/// server URL. Only applies when `nw_snapshot_login_warns_unencrypted` is true.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_set_login_allows_unencrypted(app: *const NwApp, allows: bool) {
    with_app(app, |app| app.set_login_allows_unencrypted(allows));
}

/// Starts logging in to the server configured in the login form. The login asynchronously
/// transitions to `NW_SCREEN_UNLOCKED`, a login challenge, or a problem.
///
/// Plain HTTP servers on non-local hosts require explicit confirmation via
/// `nw_app_set_login_allows_unencrypted`; otherwise login fails with a problem.
///
/// # Safety
///
/// `app` must be null or valid; `email` and `password` must be null or NUL-terminated UTF-8
/// strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_login(
    app: *const NwApp,
    email: *const c_char,
    password: *const c_char,
) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        let (Some(app), email, password) =
            (unsafe { app_of(app) }, unsafe { str_from(email) }, unsafe {
                str_from(password)
            })
        else {
            return;
        };
        app.submit_login(email.unwrap_or_default(), password.unwrap_or_default());
    });
}

/// Selects the active two-step login method by index into `nw_snapshot_two_factor_provider`.
/// Updates `nw_snapshot_login_offers_email_code` and `nw_snapshot_login_takes_code` in the
/// snapshot.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_choose_two_factor(app: *const NwApp, method: usize) {
    with_app(app, |app| app.choose_two_factor(method));
}

/// Submits the verification code for a pending two-step login or new-device verification
/// challenge.
///
/// # Safety
///
/// `app` must be null or valid; `code` must be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_answer_code(app: *const NwApp, code: *const c_char) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        if let (Some(app), Some(code)) = (unsafe { app_of(app) }, unsafe { str_from(code) }) {
            app.answer_code(code);
        }
    });
}

/// Requests that the server send a two-step login code by email when email is the selected
/// method.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_request_email_code(app: *const NwApp) {
    // SAFETY: the caller promises `app` is null or valid.
    with_app(app, |app| app.request_email_code());
}

/// Cancels an in-progress login challenge and returns to the login form.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_cancel_login(app: *const NwApp) {
    // SAFETY: the caller promises `app` is null or valid.
    with_app(app, |app| app.cancel_login());
}

/// Starts unlocking the vault with the master password.
///
/// # Safety
///
/// `app` must be null or valid; `password` must be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_unlock(app: *const NwApp, password: *const c_char) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        if let (Some(app), Some(password)) = (unsafe { app_of(app) }, unsafe { str_from(password) })
        {
            app.unlock(password);
        }
    });
}

/// Enables device unlock (such as Touch ID or Windows Hello) for the current vault.
///
/// `secret` is `secret_length` bytes (at least 32) generated by the platform's secure hardware
/// after user verification. The core wraps the vault key with a key derived from `secret` and
/// never stores `secret` itself; the shell should discard it after this call returns. `handle` is
/// opaque platform metadata (`handle_length` bytes) stored verbatim and returned later by
/// `nw_app_device_unlock_handle` so the shell can re-derive the same secret.
///
/// The vault must be unlocked, and `password` must match the master password (verified in the
/// background). On success, `nw_snapshot_device_unlock` becomes true; on failure, a problem is
/// set (such as `NW_PROBLEM_WRONG_PASSWORD`).
///
/// # Safety
///
/// `app` must be null or valid; `secret` and `handle` must each be null or point to the
/// specified number of readable bytes; `password` must be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_enable_device_unlock(
    app: *const NwApp,
    secret: *const u8,
    secret_length: usize,
    handle: *const u8,
    handle_length: usize,
    password: *const c_char,
) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        let (Some(app), secret, handle, password) = (
            unsafe { app_of(app) },
            unsafe { bytes_from(secret, secret_length) },
            unsafe { bytes_from(handle, handle_length) },
            unsafe { str_from(password) },
        ) else {
            return;
        };
        if let (Some(secret), Some(handle), Some(password)) = (secret, handle, password) {
            app.enable_device_unlock(secret, handle, password);
        }
    });
}

/// Disables device unlock and removes the stored wrapped key and handle.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_disable_device_unlock(app: *const NwApp) {
    with_app(app, |app| app.disable_device_unlock());
}

/// Returns the opaque handle previously passed to `nw_app_enable_device_unlock` and writes its
/// byte length to `length`. Returns null if device unlock is not enabled or `length` is null.
/// Free the returned buffer with `nw_bytes_free`, passing the same length.
///
/// # Safety
///
/// `app` must be null or valid; `length` must be null or point to writable storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_device_unlock_handle(
    app: *const NwApp,
    length: *mut usize,
) -> *mut u8 {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises `app` is null or valid.
        let Some(app) = (unsafe { app_of(app) }) else {
            return ptr::null_mut();
        };
        if length.is_null() {
            return ptr::null_mut();
        }
        let Some(handle) = app.device_unlock_handle() else {
            return ptr::null_mut();
        };
        let bytes: Box<[u8]> = handle.into_boxed_slice();
        // SAFETY: the caller promises `length` is writable, and it is not null.
        unsafe { *length = bytes.len() };
        Box::into_raw(bytes).cast()
    })
}

/// Synchronously unlocks the vault using the device secret previously registered with
/// `nw_app_enable_device_unlock`. Unlike `nw_app_unlock`, no slow KDF runs, so the vault is
/// unlocked (or a problem is set) before this function returns.
///
/// # Safety
///
/// `app` must be null or valid; `secret` must be null or point to `secret_length` readable
/// bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_unlock_with_device(
    app: *const NwApp,
    secret: *const u8,
    secret_length: usize,
) {
    with_app(app, |app| {
        // SAFETY: the caller promises `secret` is null or points to that many bytes.
        if let Some(secret) = unsafe { bytes_from(secret, secret_length) } {
            app.unlock_with_device(secret);
        }
    });
}

/// Reports the outcome of a device authentication prompt triggered by `nw_snapshot_ssh_question`,
/// `nw_snapshot_asks_device`, or the lock screen's unlock button.
///
/// `answer` must be a `NwDeviceAnswer` discriminant. `request` is the associated SSH request ID,
/// or 0 if not prompted for an SSH request. For `NW_DEVICE_ANSWER_PROVED`, `secret` contains the
/// device unlock secret (required when unlocking a locked vault; may be null if the vault is
/// already unlocked and only user presence was verified). `secret` is ignored for other answers.
///
/// The core handles all state transitions: a valid proof unlocks the vault and approves an
/// eligible SSH request; declining cancels an open-vault SSH request; failures or unavailability
/// fall back to a text confirmation dialog (`NW_SSH_QUESTION_WORDS`) once the vault is unlocked.
///
/// # Safety
///
/// `app` must be null or valid; `secret` must be null or point to `secret_length` readable
/// bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_device_answered(
    app: *const NwApp,
    request: u64,
    answer: u32,
    secret: *const u8,
    secret_length: usize,
) {
    with_app(app, |app| {
        let about = (request != 0).then_some(request);
        let answer = if answer == NwDeviceAnswer::Proved as u32 {
            // SAFETY: Caller guarantees `secret` is null or points to `secret_length` bytes.
            // An empty secret will not unlock a locked vault (enforced in the core).
            DeviceAnswer::Proved(unsafe { bytes_from(secret, secret_length) }.unwrap_or_default())
        } else if answer == NwDeviceAnswer::Declined as u32 {
            DeviceAnswer::Declined
        } else if answer == NwDeviceAnswer::Failed as u32 {
            DeviceAnswer::Failed
        } else if answer == NwDeviceAnswer::Unavailable as u32 {
            DeviceAnswer::Unavailable
        } else {
            return;
        };
        app.device_answered(about, answer);
    });
}

/// Locks the vault.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_lock(app: *const NwApp) {
    // SAFETY: the caller promises `app` is null or valid.
    with_app(app, |app| app.lock());
}

/// Notifies the core that the user is away (system sleep, screen lock, or fast user switch).
/// The core locks the vault if `NW_SETTING_LOCK_WHEN_AWAY` is enabled.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_note_away(app: *const NwApp) {
    // SAFETY: the caller promises `app` is null or valid.
    with_app(app, |app| app.note_away());
}

/// Notifies the core that the user brought the app window to the foreground (or first opened it).
/// The core decides whether to automatically trigger a device unlock prompt and exposes that via
/// `nw_snapshot_asks_device`. Explicitly locking the vault does not count as returning to the app.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_note_present(app: *const NwApp) {
    // SAFETY: the caller promises `app` is null or valid.
    with_app(app, |app| app.note_present());
}

/// Prompts for confirmation to log out and clear local account data.
///
/// This does not log out immediately: `nw_snapshot_confirm` transitions to `NW_CONFIRM_LOG_OUT`,
/// and confirming via `nw_app_answer_confirm` performs the logout.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_logout(app: *const NwApp) {
    // SAFETY: the caller promises `app` is null or valid.
    with_app(app, |app| app.logout());
}

/// Responds to the pending confirmation prompt indicated by `nw_snapshot_confirm`.
///
/// Passing `true` executes the destructive action; passing `false` cancels it. Either way the
/// prompt is cleared. Passing `true` when no confirmation is pending sets a problem; passing
/// `false` is a no-op since prompts can dismiss automatically.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_answer_confirm(app: *const NwApp, yes: bool) {
    // SAFETY: the caller promises `app` is null or valid.
    with_app(app, |app| app.answer_confirm(yes));
}

/// Dismisses the active notice reported by `nw_snapshot_notice`, resetting it to `NW_NOTICE_NONE`.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_dismiss_notice(app: *const NwApp) {
    // SAFETY: the caller promises `app` is null or valid.
    with_app(app, |app| app.dismiss_notice());
}

/// Starts syncing the vault from the server.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_sync(app: *const NwApp) {
    // SAFETY: the caller promises `app` is null or valid.
    with_app(app, |app| app.sync());
}

/// Filters the item list to items matching `text` in their name, username, or URI. Passing null
/// or an empty string clears the filter.
///
/// # Safety
///
/// `app` must be null or valid; `text` must be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_set_search(app: *const NwApp, text: *const c_char) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        if let Some(app) = unsafe { app_of(app) } {
            // SAFETY: as above.
            app.set_search(unsafe { str_from(text) }.unwrap_or_default());
        }
    });
}

/// Selects an item by `item_id` to show in the detail view. Passing null clears the selection.
///
/// # Safety
///
/// `app` must be null or valid; `item_id` must be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_select(app: *const NwApp, item_id: *const c_char) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        if let Some(app) = unsafe { app_of(app) } {
            // SAFETY: as above.
            app.select(unsafe { str_from(item_id) });
        }
    });
}

/// Sets the active list scope to a parameterless `NwScope` value (`All`, `Favorites`, `Trash`,
/// `NoFolder`, or `Sends`). Other values and calls while the editor is open are ignored. Clears
/// the selection if the selected item is outside the new scope.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_set_scope(app: *const NwApp, scope: u32) {
    with_app(app, |app| {
        if let Some(scope) = scope_of(scope) {
            app.set_scope(scope);
        }
    });
}

/// Filters the item list to a single `NwItemKind` (any value other than `NW_ITEM_KIND_OTHER`;
/// invalid values are ignored).
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_set_scope_kind(app: *const NwApp, kind: u32) {
    with_app(app, |app| {
        if let Some(kind) = kind_of(kind) {
            app.set_scope(Scope::Kind(kind));
        }
    });
}

/// Filters the item list to the folder named `folder`. Falls back to `NW_SCOPE_ALL` if the
/// folder does not exist.
///
/// # Safety
///
/// `app` must be null or valid; `folder` must be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_set_scope_folder(app: *const NwApp, folder: *const c_char) {
    with_app(app, |app| {
        // SAFETY: the caller promises `folder` is null or NUL-terminated.
        if let Some(folder) = unsafe { str_from(folder) } {
            app.set_scope(Scope::Folder(folder.to_owned()));
        }
    });
}

/// Filters the item list to the collection identified by `collection` (from
/// `nw_snapshot_place_collection`). Falls back to `NW_SCOPE_ALL` if the collection does not
/// exist.
///
/// # Safety
///
/// `app` must be null or valid; `collection` must be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_set_scope_collection(app: *const NwApp, collection: *const c_char) {
    with_app(app, |app| {
        // SAFETY: the caller promises `collection` is null or NUL-terminated.
        if let Some(collection) = unsafe { str_from(collection) } {
            app.set_scope(Scope::Collection(collection.to_owned()));
        }
    });
}

/// Selects a sidebar navigation entry by its index in the snapshot's places list. Ignored while
/// the editor is open.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_choose_place(app: *const NwApp, place: usize) {
    with_app(app, |app| app.choose_place(place));
}

/// Returns whether the app should start hidden (without opening its main window) and remain
/// accessible via its status bar/tray icon.
///
/// Call once at startup, passing `by_the_user = false` when launched automatically at login or
/// by an extension. Returns true only when `by_the_user` is false and `NW_SETTING_STATUS_ICON`
/// is enabled. Returns false if `app` is null.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_starts_quietly(app: *const NwApp, by_the_user: bool) -> bool {
    guard(false, || {
        // SAFETY: the caller promises `app` is null or valid.
        unsafe { app_of(app) }.is_some_and(|app| app.starts_quietly(by_the_user))
    })
}

/// Returns the current value of a `NwSetting`, or 0 for an invalid setting or null app.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_setting(app: *const NwApp, setting: u32) -> u64 {
    guard(0, || {
        // SAFETY: the caller promises `app` is null or valid.
        let app = unsafe { app_of(app) };
        app.zip(setting_of(setting))
            .map_or(0, |(app, setting)| app.setting(setting).0)
    })
}

/// Returns the number of preset choices to offer in the UI for `setting` (in display order,
/// including the current value if it is non-standard).
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_setting_choice_count(app: *const NwApp, setting: u32) -> usize {
    guard(0, || {
        // SAFETY: the caller promises `app` is null or valid.
        let app = unsafe { app_of(app) };
        app.zip(setting_of(setting))
            .map_or(0, |(app, setting)| app.setting(setting).1.len())
    })
}

/// Returns the preset choice at `index` for `setting`. Returns 0 if out of range (which may also
/// be a valid choice, so check `nw_app_setting_choice_count` first).
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_setting_choice(
    app: *const NwApp,
    setting: u32,
    index: usize,
) -> u64 {
    guard(0, || {
        // SAFETY: the caller promises `app` is null or valid.
        let app = unsafe { app_of(app) };
        app.zip(setting_of(setting))
            .and_then(|(app, setting)| app.setting(setting).1.get(index).copied())
            .unwrap_or(0)
    })
}

/// Updates a `NwSetting` immediately, persists it to `settings.json`, and increments
/// `nw_snapshot_settings_revision`. Unknown setting numbers are ignored. Sets a snapshot problem
/// if the setting is invalid or cannot be saved (for example, while locked).
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_set_setting(app: *const NwApp, setting: u32, value: u64) {
    with_app(app, |app| {
        if let Some(setting) = setting_of(setting) {
            app.set_setting(setting, value);
        }
    });
}

/// Converts a `NwWanted` discriminant and item index into a `Wanted` action.
fn wanted_of(wanted: u32, index: usize) -> Option<Wanted> {
    Some(match wanted {
        wanted if wanted == NwWanted::ShowField as u32 => Wanted::ShowField(index),
        wanted if wanted == NwWanted::CopyField as u32 => Wanted::CopyField(index),
        wanted if wanted == NwWanted::ShowPastPassword as u32 => Wanted::ShowPastPassword(index),
        wanted if wanted == NwWanted::CopyPastPassword as u32 => Wanted::CopyPastPassword(index),
        wanted if wanted == NwWanted::SaveAttachment as u32 => Wanted::SaveAttachment(index),
        wanted if wanted == NwWanted::RemoveAttachment as u32 => Wanted::RemoveAttachment(index),
        wanted if wanted == NwWanted::Editor as u32 => Wanted::Editor,
        wanted if wanted == NwWanted::Trash as u32 => Wanted::Trash,
        wanted if wanted == NwWanted::Delete as u32 => Wanted::Delete,
        wanted if wanted == NwWanted::TypeIntoApp as u32 => Wanted::TypeIntoApp,
        _ => return None,
    })
}

/// Checks whether a protected action (`NwWanted`) on the selected item can proceed immediately.
/// `index` is the field, password-history, or attachment index when relevant, and ignored
/// otherwise.
///
/// Call this before revealing, copying, saving/removing attachments, editing, trashing,
/// deleting, or typing the selected item into another app. Returns true if the action can run immediately. Returns false if
/// the item requires a master password reprompt; in that case the core sets
/// `nw_snapshot_password_ask` and remembers the pending action. Once the user confirms their
/// master password, `nw_app_take_granted` returns the action for the shell to execute.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_ready_for(app: *const NwApp, wanted: u32, index: usize) -> bool {
    guard(false, || {
        let Some(wanted) = wanted_of(wanted, index) else {
            return false;
        };
        // SAFETY: the caller promises `app` is null or valid.
        unsafe { app_of(app) }.is_some_and(|app| app.ready_for(wanted))
    })
}

/// Consumes and returns a previously deferred `NwWanted` action once its master password
/// reprompt succeeds. Writes the action to `wanted` and its associated index (or 0) to `index`.
/// Returns false without writing if no granted action is pending.
///
/// Shells should poll this after state changes and perform the returned action. Each granted
/// action is returned at most once, and is cleared if the user selects a different item.
///
/// # Safety
///
/// `app` must be null or valid; `wanted` and `index` must each be null or point to writable
/// storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_take_granted(
    app: *const NwApp,
    wanted: *mut NwWanted,
    index: *mut usize,
) -> bool {
    guard(false, || {
        // SAFETY: the caller promises `app` is null or valid.
        let Some(granted) = unsafe { app_of(app) }.and_then(|app| app.take_granted()) else {
            return false;
        };
        let (what, position) = match granted {
            Wanted::ShowField(position) => (NwWanted::ShowField, position),
            Wanted::CopyField(position) => (NwWanted::CopyField, position),
            Wanted::ShowPastPassword(position) => (NwWanted::ShowPastPassword, position),
            Wanted::CopyPastPassword(position) => (NwWanted::CopyPastPassword, position),
            Wanted::SaveAttachment(position) => (NwWanted::SaveAttachment, position),
            Wanted::RemoveAttachment(position) => (NwWanted::RemoveAttachment, position),
            Wanted::Editor => (NwWanted::Editor, 0),
            Wanted::Trash => (NwWanted::Trash, 0),
            Wanted::Delete => (NwWanted::Delete, 0),
            Wanted::TypeIntoApp => (NwWanted::TypeIntoApp, 0),
        };
        // SAFETY: the caller promises each is null or writable.
        unsafe {
            if let Some(wanted) = wanted.as_mut() {
                *wanted = what;
            }
            if let Some(index) = index.as_mut() {
                *index = position;
            }
        }
        true
    })
}

/// Verifies the master password entered for a pending reprompt (`nw_snapshot_password_ask`).
///
/// While checking, activity is `NW_ACTIVITY_VERIFYING` and `nw_snapshot_password_ask` is
/// `NW_PASSWORD_ASK_CHECKING`. On success, the prompt closes and the selected item remains
/// verified until deselected or locked. On failure, `nw_snapshot_password_ask` becomes
/// `NW_PASSWORD_ASK_WRONG` (without setting a top-level snapshot problem).
///
/// # Safety
///
/// `app` must be null or valid; `password` must be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_confirm_password(app: *const NwApp, password: *const c_char) {
    with_app(app, |app| {
        // SAFETY: the caller promises `password` is null or NUL-terminated.
        if let Some(password) = unsafe { str_from(password) } {
            app.confirm_password(password);
        }
    });
}

/// Cancels the active master password reprompt and discards the pending action.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_decline_password(app: *const NwApp) {
    with_app(app, |app| app.decline_password());
}

/// Returns a historical password for `item_id` at `index` (newest first).
///
/// Returns null if the item or index does not exist, the vault is locked, or the item requires a
/// master password reprompt. Free the returned string promptly with `nw_string_free`.
///
/// # Safety
///
/// `app` must be null or valid; `item_id` must be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_past_password(
    app: *const NwApp,
    item_id: *const c_char,
    index: usize,
) -> *mut c_char {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller's promises, as stated above.
        let (Some(app), Some(item_id)) = (unsafe { app_of(app) }, unsafe { str_from(item_id) })
        else {
            return ptr::null_mut();
        };
        match app.past_password(item_id, index) {
            Ok(password) => SecretText::from(password).into_raw(),
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Maps a Bitwarden linked-field protocol ID (the numeric value of a `NW_FIELD_ROLE_CUSTOM_LINKED`
/// field) to its corresponding `NwFieldRole`. Returns `NW_FIELD_ROLE_CUSTOM` for unknown IDs.
#[unsafe(no_mangle)]
pub extern "C" fn nw_linked_field_role(linked_id: u32) -> NwFieldRole {
    guard(NwFieldRole::Custom, || {
        linked_role(linked_id).map_or(NwFieldRole::Custom, field_role)
    })
}

/// Creates a new folder named `name`. Sets a snapshot problem if a folder with that name already
/// exists.
///
/// # Safety
///
/// `app` must be null or valid; `name` must be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_create_folder(app: *const NwApp, name: *const c_char) {
    with_app(app, |app| {
        // SAFETY: the caller promises `name` is null or NUL-terminated.
        if let Some(name) = unsafe { str_from(name) } {
            app.create_folder(name);
        }
    });
}

/// Renames the folder `name` to `new_name`. If the folder is currently the active scope, the
/// scope follows the new name.
///
/// # Safety
///
/// `app` must be null or valid; `name` and `new_name` must be null or NUL-terminated UTF-8
/// strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_rename_folder(
    app: *const NwApp,
    name: *const c_char,
    new_name: *const c_char,
) {
    with_app(app, |app| {
        // SAFETY: the caller promises both are null or NUL-terminated.
        if let (Some(name), Some(new_name)) =
            (unsafe { str_from(name) }, unsafe { str_from(new_name) })
        {
            app.rename_folder(name, new_name);
        }
    });
}

/// Prompts for confirmation to delete the folder `name`.
///
/// This does not delete immediately: `nw_snapshot_confirm` transitions to
/// `NW_CONFIRM_DELETE_FOLDER`, and confirming via `nw_app_answer_confirm` deletes the folder.
/// Items inside the folder remain in the vault with no folder assigned.
///
/// # Safety
///
/// `app` must be null or valid; `name` must be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_delete_folder(app: *const NwApp, name: *const c_char) {
    with_app(app, |app| {
        // SAFETY: the caller promises `name` is null or NUL-terminated.
        if let Some(name) = unsafe { str_from(name) } {
            app.delete_folder(name);
        }
    });
}

/// Downloads, decrypts, and saves an attachment of the selected item (by index) to `path`,
/// overwriting any existing file. Activity is `NW_ACTIVITY_DOWNLOADING` while in progress;
/// failures set a snapshot problem.
///
/// # Safety
///
/// `app` must be null or valid; `path` must be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_save_attachment(
    app: *const NwApp,
    attachment: usize,
    path: *const c_char,
) {
    with_app(app, |app| {
        // SAFETY: the caller promises `path` is null or NUL-terminated.
        if let Some(path) = unsafe { str_from(path) } {
            app.save_attachment(attachment, std::path::Path::new(path));
        }
    });
}

/// Encrypts and uploads the file at `path` as an attachment on the selected item using its
/// filename. Activity is `NW_ACTIVITY_SAVING` while uploading; failures set a snapshot problem.
///
/// # Safety
///
/// `app` must be null or valid; `path` must be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_attach_file(app: *const NwApp, path: *const c_char) {
    with_app(app, |app| {
        // SAFETY: the caller promises `path` is null or NUL-terminated.
        if let Some(path) = unsafe { str_from(path) } {
            app.attach_file(std::path::Path::new(path));
        }
    });
}

/// Prompts for confirmation to permanently remove an attachment (by index) from the selected
/// item.
///
/// Sets `nw_snapshot_confirm` to `NW_CONFIRM_REMOVE_ATTACHMENT`; confirming via
/// `nw_app_answer_confirm` deletes the attachment (`NW_ACTIVITY_SAVING` while in progress). If
/// the item requires a master password reprompt, call `nw_app_ready_for` with
/// `NW_WANTED_REMOVE_ATTACHMENT` first.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_remove_attachment(app: *const NwApp, attachment: usize) {
    with_app(app, |app| app.remove_attachment(attachment));
}

/// Returns cached website icon image bytes (PNG, ICO, or similar) for `host` (from
/// `nw_snapshot_item_icon` or `nw_snapshot_detail_icon`), writing the byte count to `length`.
///
/// Never blocks on network I/O. Returns null if the icon is unavailable or not yet fetched; an
/// asynchronous fetch starts in the background and increments `nw_snapshot_icons_revision` when
/// ready. Free the returned buffer with `nw_bytes_free`, passing the same length.
///
/// # Safety
///
/// `app` must be null or valid; `host` must be null or a NUL-terminated UTF-8 string; `length`
/// must be null or point to writable storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_icon(
    app: *const NwApp,
    host: *const c_char,
    length: *mut usize,
) -> *mut u8 {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller's promises, as stated above.
        let (Some(app), Some(host)) = (unsafe { app_of(app) }, unsafe { str_from(host) }) else {
            return ptr::null_mut();
        };
        if length.is_null() {
            return ptr::null_mut();
        }
        let Some(icon) = app.icon(host).filter(|icon| !icon.is_empty()) else {
            return ptr::null_mut();
        };
        let bytes: Box<[u8]> = icon.as_slice().into();
        // SAFETY: the caller promises `length` is writable, and it is not null.
        unsafe { *length = bytes.len() };
        Box::into_raw(bytes).cast()
    })
}

/// Frees a byte buffer returned by this library (such as an icon or device-unlock handle).
/// `length` must match the length returned alongside `bytes`. Null is ignored.
///
/// # Safety
///
/// `bytes` must be null or an unfreed pointer returned by this library, with its matching
/// `length`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_bytes_free(bytes: *mut u8, length: usize) {
    guard((), || {
        if !bytes.is_null() {
            // SAFETY: the caller promises the pointer and the length came from here.
            drop(unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(bytes, length)) });
        }
    });
}
