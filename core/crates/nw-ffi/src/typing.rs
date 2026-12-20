//! Auto-type support: triggering a login-typing session for another application's window,
//! tracking session state in snapshots, and fetching individual fields to type.
//!
//! The shell owns platform mechanics: global hotkey registration, frontmost window detection, a
//! non-activating floating field picker, and simulated keyboard input. The core owns matching
//! rules, login selection, master password reprompts, and the ordered list of typable fields.
//! A session starts from the global shortcut (`nw_app_type_into`) or from the login selected in
//! the app (`nw_app_type_selected`).

use std::{
    ffi::{CString, c_char},
    ptr,
};

use nw_core::{Shortcut, TypeCaution, TypeTarget, TypedFieldKind, TypingStage};

use super::{
    NwApp, NwProblem, NwSnapshot, NwTypedField, NwTypingCaution, NwTypingStage, SecretText, app_of,
    guard, optional, problem_code, read, str_from, with_app,
};

/// C-string fields for an active auto-type session.
pub(crate) struct TypingText {
    pub(crate) window: CString,
    pub(crate) search: CString,
    pub(crate) login: Option<CString>,
    /// Candidate logins: `(item_id, name, username)`.
    pub(crate) logins: Vec<(CString, CString, CString)>,
    /// Typable fields: `(custom_label, optional_non_secret_preview)`.
    pub(crate) fields: Vec<(CString, Option<CString>)>,
    /// Suggested window-title substring to remember, saved substring, and any error message.
    pub(crate) remember: Option<CString>,
    pub(crate) remembered: Option<CString>,
    pub(crate) remember_problem: Option<CString>,
}

/// Modifier bit for Control in encoded shortcut bitfields.
pub const NW_SHORTCUT_CONTROL: u32 = 1 << 8;
/// Modifier bit for Alt (Option on macOS) in encoded shortcut bitfields.
pub const NW_SHORTCUT_ALT: u32 = 1 << 9;
/// Modifier bit for Shift in encoded shortcut bitfields.
pub const NW_SHORTCUT_SHIFT: u32 = 1 << 10;
/// Modifier bit for Windows (Command on macOS) in encoded shortcut bitfields.
pub const NW_SHORTCUT_META: u32 = 1 << 11;

/// Returns the global auto-type keyboard shortcut, to listen for while
/// `nw_app_uses_typing_shortcut` (and to show in Settings either way).
///
/// Encoded as a bitfield: the lowest 8 bits contain the ASCII code of an uppercase letter or
/// digit, and the upper bits combine `NW_SHORTCUT_CONTROL`, `NW_SHORTCUT_ALT`,
/// `NW_SHORTCUT_SHIFT`, and `NW_SHORTCUT_META`. Returns 0 if `app` is null.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_typing_shortcut(app: *const NwApp) -> u32 {
    guard(0, || {
        // SAFETY: the caller promises `app` is null or valid.
        let Some(app) = (unsafe { app_of(app) }) else {
            return 0;
        };
        number_of(app.typing_shortcut())
    })
}

/// Returns whether to listen for the global auto-type shortcut (`nw_app_typing_shortcut`) in
/// every app: true while both `NW_SETTING_AUTOTYPE` and `NW_SETTING_AUTOTYPE_BY_SHORTCUT` are on.
/// Returns false if `app` is null.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_uses_typing_shortcut(app: *const NwApp) -> bool {
    guard(false, || {
        // SAFETY: the caller promises `app` is null or valid.
        unsafe { app_of(app) }.is_some_and(|app| app.uses_typing_shortcut())
    })
}

/// Encodes a `Shortcut` into the C ABI bitfield format.
pub(crate) fn number_of(shortcut: Shortcut) -> u32 {
    let mut number = u32::from(shortcut.key);
    for (held, bit) in [
        (shortcut.control, NW_SHORTCUT_CONTROL),
        (shortcut.alt, NW_SHORTCUT_ALT),
        (shortcut.shift, NW_SHORTCUT_SHIFT),
        (shortcut.meta, NW_SHORTCUT_META),
    ] {
        if held {
            number |= bit;
        }
    }
    number
}

/// Persists a new global auto-type shortcut (while the vault is unlocked), encoded in the same
/// bitfield format as `nw_app_typing_shortcut`.
///
/// A valid shortcut requires an ASCII letter or digit combined with at least one of Control,
/// Alt, or Meta; invalid shortcuts set a snapshot problem without modifying the setting.
/// `nw_snapshot_settings_revision` increments either way. OS hotkey registration conflicts are
/// handled by the shell.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_set_typing_shortcut(app: *const NwApp, shortcut: u32) {
    with_app(app, |app| {
        app.set_typing_shortcut(Shortcut {
            control: shortcut & NW_SHORTCUT_CONTROL != 0,
            alt: shortcut & NW_SHORTCUT_ALT != 0,
            shift: shortcut & NW_SHORTCUT_SHIFT != 0,
            meta: shortcut & NW_SHORTCUT_META != 0,
            // Non-ASCII or invalid keys become '\0' and are rejected by validation.
            key: char::from_u32(shortcut & 0xFF).unwrap_or('\0'),
        });
    });
}

/// Starts an auto-type session for the frontmost external application window when the global
/// shortcut is pressed and returns its request ID, or 0 if the shortcut is not in use
/// (`nw_app_uses_typing_shortcut`), no account is logged in, or pressing the shortcut again
/// toggles off an active session for the same window.
///
/// `title` is the target window's title (on platforms like macOS where window titles omit the
/// app name, append the application name). `program` is the executable path or name if known, or
/// null. `reachable` indicates whether simulated input can reach that window. Do not call this
/// for NativeWarden's own windows.
///
/// Track session progress via `nw_snapshot_typing_stage`, keying any platform window handle by
/// the returned request ID. Starting a new session replaces any prior session.
///
/// # Safety
///
/// `app` must be null or valid; `title` and `program` must be null or NUL-terminated UTF-8
/// strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_type_into(
    app: *const NwApp,
    title: *const c_char,
    program: *const c_char,
    reachable: bool,
) -> u64 {
    guard(0, || {
        // SAFETY: the caller promises `app` is null or valid.
        let Some(app) = (unsafe { app_of(app) }) else {
            return 0;
        };
        // SAFETY: the caller promises null or NUL-terminated strings.
        app.type_into(unsafe { target_of(title, program, reachable) })
    })
}

/// Starts typing the selected login into another app (`NW_COMMAND_TYPE_INTO_APP`) and returns
/// the request ID, or 0 if the command is not available (the reason is in the snapshot's
/// problem). Call `nw_app_ready_for` with `NW_WANTED_TYPE_INTO_APP` first: a login that requires
/// master password reprompt is refused until it has been given.
///
/// The session waits at `NW_TYPING_STAGE_TARGET`. Step aside, so the app the person was using
/// comes back to the front, and report the first other application window that does with
/// `nw_app_typing_target`. Starting a new session replaces any prior session; one left waiting
/// ends after the usual idle timeout.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_type_selected(app: *const NwApp) -> u64 {
    guard(0, || {
        // SAFETY: the caller promises `app` is null or valid.
        unsafe { app_of(app) }.map_or(0, |app| app.type_selected())
    })
}

/// Reports the window the person went to while `request` waits at `NW_TYPING_STAGE_TARGET`,
/// described as for `nw_app_type_into`. The session moves on to `NW_TYPING_STAGE_FIELDS` for that
/// window, or `NW_TYPING_STAGE_UNREACHABLE` if `reachable` is false. Does nothing for any other
/// request or stage. Do not call this for NativeWarden's own windows.
///
/// # Safety
///
/// `app` must be null or valid; `title` and `program` must be null or NUL-terminated UTF-8
/// strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_typing_target(
    app: *const NwApp,
    request: u64,
    title: *const c_char,
    program: *const c_char,
    reachable: bool,
) {
    with_app(app, |app| {
        // SAFETY: the caller promises null or NUL-terminated strings.
        let target = unsafe { target_of(title, program, reachable) };
        app.typing_target(request, target);
    });
}

/// Describes a window from its title, program, and reachability as passed across the C ABI.
///
/// # Safety
///
/// `title` and `program` must be null or NUL-terminated UTF-8 strings.
unsafe fn target_of(title: *const c_char, program: *const c_char, reachable: bool) -> TypeTarget {
    TypeTarget {
        // SAFETY: the caller promises null or NUL-terminated strings.
        title: unsafe { str_from(title) }.unwrap_or_default().to_owned(),
        // SAFETY: as above.
        program: unsafe { str_from(program) }
            .filter(|program| !program.is_empty())
            .map(str::to_owned),
        reachable,
    }
}

/// Searches all vault logins (by name, username, or URI) during `NW_TYPING_STAGE_CHOOSE`.
/// Passing null or an empty string restores the window-matched candidates.
///
/// # Safety
///
/// `app` must be null or valid; `text` must be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_typing_search(app: *const NwApp, text: *const c_char) {
    with_app(app, |app| {
        // SAFETY: the caller promises null or a NUL-terminated string.
        app.typing_search(unsafe { str_from(text) }.unwrap_or_default());
    });
}

/// Selects a candidate login by `item_id` during `NW_TYPING_STAGE_CHOOSE`. The ID must be in the
/// current candidate list. Transitions to `NW_TYPING_STAGE_FIELDS` (or
/// `NW_TYPING_STAGE_PASSWORD` if the login requires a master password reprompt).
///
/// If `remember` is non-null, saves an `apptitle://` URI for those words onto the login once
/// selected so future sessions match the window automatically (status reported via
/// `nw_snapshot_typing_remembered` or `nw_snapshot_typing_remember_problem`). If `remember` does
/// not appear in the window title, selection stays at `NW_TYPING_STAGE_CHOOSE` and sets
/// `nw_snapshot_typing_remember_problem`.
///
/// # Safety
///
/// `app` must be null or valid; `item_id` and `remember` must be null or NUL-terminated UTF-8
/// strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_typing_choose(
    app: *const NwApp,
    item_id: *const c_char,
    remember: *const c_char,
) {
    with_app(app, |app| {
        // SAFETY: the caller promises null or NUL-terminated strings.
        let (item, remember) = unsafe { (str_from(item_id), str_from(remember)) };
        app.typing_choose(item.unwrap_or_default(), remember);
    });
}

/// Returns the keyboard shortcut for typing the field at `field` (0-based index into
/// `nw_snapshot_typing_field_count`), encoded like `nw_app_typing_shortcut`: the auto-type
/// modifiers combined with digits `1`–`9`.
///
/// Shells register these shortcuts while the non-activating field panel is visible so users can
/// trigger fields from the keyboard without stealing focus. Returns 0 for indices >= 9, if a
/// digit conflicts with the main auto-type shortcut, or if the shortcut is not in use
/// (`nw_app_uses_typing_shortcut`). Pressing the main auto-type shortcut again
/// in the same window dismisses the panel (`nw_app_type_into` returns 0).
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_typing_field_shortcut(app: *const NwApp, field: usize) -> u32 {
    guard(0, || {
        // SAFETY: the caller promises `app` is null or valid.
        unsafe { app_of(app) }
            .and_then(|app| app.typing_field_shortcut(field))
            .map_or(0, number_of)
    })
}

/// Submits the master password during `NW_TYPING_STAGE_PASSWORD`. Activity is
/// `NW_ACTIVITY_VERIFYING` while checking. Advances to `NW_TYPING_STAGE_FIELDS` on success, or
/// sets `nw_snapshot_typing_wrong` on failure.
///
/// # Safety
///
/// `app` must be null or valid; `password` must be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_typing_password(app: *const NwApp, password: *const c_char) {
    with_app(app, |app| {
        // SAFETY: the caller promises null or a NUL-terminated string.
        app.typing_password(unsafe { str_from(password) }.unwrap_or_default());
    });
}

/// Cancels the active auto-type session at any stage. Call when the user finishes typing or the
/// target window closes.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_typing_cancel(app: *const NwApp) {
    with_app(app, |app| app.typing_cancel());
}

/// Returns the secret text to type for `field` (index into `nw_snapshot_typing_field_count`) on
/// active `request` during `NW_TYPING_STAGE_FIELDS`. For TOTP fields, generates the current
/// code. Returns null if `request`, stage, or `field` is invalid. The session stays active so
/// additional fields can be typed.
///
/// Before calling this, verify that the original target window is still frontmost. Type the
/// returned string at the cursor and free it immediately with `nw_string_free`.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_take_typing(
    app: *const NwApp,
    request: u64,
    field: usize,
) -> *mut c_char {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises `app` is null or valid.
        unsafe { app_of(app) }
            .and_then(|app| app.take_typing(request, field))
            .map_or(ptr::null_mut(), |text| {
                SecretText::from(text.as_str().to_owned()).into_raw()
            })
    })
}

/// Returns the current stage of an active auto-type session, or `NW_TYPING_STAGE_NONE`.
///
/// - `NW_TYPING_STAGE_TARGET`: A login chosen in the app (`nw_snapshot_typing_login`) waits for
///   the window to type it into; report it via `nw_app_typing_target`.
/// - `NW_TYPING_STAGE_UNLOCK`: Vault is locked; show the unlock UI and note that auto-type is
///   waiting.
/// - `NW_TYPING_STAGE_CHOOSE`: Present candidate logins (`nw_snapshot_typing_login_count`) with
///   search (`nw_app_typing_search`) and submit the selection via `nw_app_typing_choose`.
/// - `NW_TYPING_STAGE_PASSWORD`: Prompt for the master password and submit via
///   `nw_app_typing_password`.
/// - `NW_TYPING_STAGE_FIELDS`: Show typable fields (`nw_snapshot_typing_field_count`) in a
///   non-activating floating panel; fetch each chosen field via `nw_app_take_typing` and type it
///   into the target window.
/// - `NW_TYPING_STAGE_UNREACHABLE`: Inform the user that the target window cannot receive
///   keystrokes, then call `nw_app_typing_cancel`.
///
/// Sessions also end automatically if replaced, if the vault locks, if the login is deleted, or
/// after an idle timeout.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_stage(snapshot: *const NwSnapshot) -> NwTypingStage {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwTypingStage::None, |snapshot| {
            match snapshot.view.typing.as_ref().map(|typing| typing.stage) {
                None => NwTypingStage::None,
                Some(TypingStage::Target) => NwTypingStage::Target,
                Some(TypingStage::Unlock) => NwTypingStage::Unlock,
                Some(TypingStage::Choose) => NwTypingStage::Choose,
                Some(TypingStage::Password) => NwTypingStage::Password,
                Some(TypingStage::Fields) => NwTypingStage::Fields,
                Some(TypingStage::Unreachable) => NwTypingStage::Unreachable,
            }
        })
    }
}

/// Returns the request ID of the active auto-type session (matching `nw_app_type_into`), or 0 if
/// no session is active.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_request(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, 0, |snapshot| {
            snapshot
                .view
                .typing
                .as_ref()
                .map_or(0, |typing| typing.request)
        })
    }
}

/// Returns the title of the target window for the active auto-type session, or null if no
/// session is active.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_window(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .typing
                .as_ref()
                .map_or(ptr::null(), |typing| typing.window.as_ptr())
        })
    }
}

/// Returns any security caution for the active auto-type session (such as `NW_TYPING_CAUTION_BROWSER`
/// when a browser window title cannot verify the active website).
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_caution(
    snapshot: *const NwSnapshot,
) -> NwTypingCaution {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwTypingCaution::None, |snapshot| {
            match snapshot
                .view
                .typing
                .as_ref()
                .and_then(|typing| typing.caution)
            {
                None => NwTypingCaution::None,
                Some(TypeCaution::Browser) => NwTypingCaution::Browser,
            }
        })
    }
}

/// Returns the current search filter set via `nw_app_typing_search`, or null if no auto-type
/// session is active.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_search(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .typing
                .as_ref()
                .map_or(ptr::null(), |typing| typing.search.as_ptr())
        })
    }
}

/// Returns the number of candidate logins available during `NW_TYPING_STAGE_CHOOSE` (matching
/// the window title when unfiltered, or matching the search query otherwise).
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_login_count(snapshot: *const NwSnapshot) -> usize {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, 0, |snapshot| {
            snapshot
                .typing
                .as_ref()
                .map_or(0, |typing| typing.logins.len())
        })
    }
}

/// Returns the vault item ID of the candidate login at `index` (for `nw_app_typing_choose`), or
/// null if out of range.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_login_id(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .typing
                .as_ref()
                .and_then(|typing| typing.logins.get(index))
                .map_or(ptr::null(), |(id, _, _)| id.as_ptr())
        })
    }
}

/// Returns the display name of the candidate login at `index`, or null if out of range.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_login_name(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .typing
                .as_ref()
                .and_then(|typing| typing.logins.get(index))
                .map_or(ptr::null(), |(_, name, _)| name.as_ptr())
        })
    }
}

/// Returns the username of the candidate login at `index` (empty string if none), or null if out
/// of range.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_login_username(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .typing
                .as_ref()
                .and_then(|typing| typing.logins.get(index))
                .map_or(ptr::null(), |(_, _, username)| username.as_ptr())
        })
    }
}

/// Returns the name of the selected login during `NW_TYPING_STAGE_TARGET`,
/// `NW_TYPING_STAGE_PASSWORD`, or `NW_TYPING_STAGE_FIELDS`, or null at other stages.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_login(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .typing
                .as_ref()
                .map_or(ptr::null(), |typing| optional(&typing.login))
        })
    }
}

/// Returns the number of typable fields during `NW_TYPING_STAGE_FIELDS` (in display order:
/// username, password, TOTP code, and custom text fields).
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_field_count(snapshot: *const NwSnapshot) -> usize {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, 0, |snapshot| {
            snapshot
                .typing
                .as_ref()
                .map_or(0, |typing| typing.fields.len())
        })
    }
}

/// Returns the kind (`NwTypedField`) of the typable field at `index`, or `NW_TYPED_FIELD_CUSTOM`
/// if out of range.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_field_kind(
    snapshot: *const NwSnapshot,
    index: usize,
) -> NwTypedField {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwTypedField::Custom, |snapshot| {
            match snapshot
                .view
                .typing
                .as_ref()
                .and_then(|typing| typing.fields.get(index))
                .map(|field| field.kind)
            {
                Some(TypedFieldKind::Username) => NwTypedField::Username,
                Some(TypedFieldKind::Password) => NwTypedField::Password,
                Some(TypedFieldKind::Code) => NwTypedField::Code,
                Some(TypedFieldKind::Custom) | None => NwTypedField::Custom,
            }
        })
    }
}

/// Returns the custom label of the typable field at `index`, an empty string for built-in fields
/// (which shells label themselves), or null if out of range.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_field_label(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .typing
                .as_ref()
                .and_then(|typing| typing.fields.get(index))
                .map_or(ptr::null(), |(label, _)| label.as_ptr())
        })
    }
}

/// Returns a non-secret preview value for the typable field at `index` (such as username or a
/// non-hidden custom field), or null for concealed fields or out-of-range indices. Retrieve the
/// actual value to type via `nw_app_take_typing`.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_field_shown(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .typing
                .as_ref()
                .and_then(|typing| typing.fields.get(index))
                .map_or(ptr::null(), |(_, shown)| optional(shown))
        })
    }
}

/// Returns whether the master password submitted via `nw_app_typing_password` was incorrect.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_wrong(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot
                .view
                .typing
                .as_ref()
                .is_some_and(|typing| typing.wrong)
        })
    }
}

/// Returns a suggested window-title substring to remember for the chosen login during
/// `NW_TYPING_STAGE_CHOOSE`, or null if remembering is unavailable (browser windows, read-only
/// vaults, or other stages). Pass the user's edited string to `nw_app_typing_choose`.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_remember(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .typing
                .as_ref()
                .map_or(ptr::null(), |typing| optional(&typing.remember))
        })
    }
}

/// Returns the window-title substring saved onto the login once remembering succeeds, or null
/// otherwise.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_remembered(
    snapshot: *const NwSnapshot,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .typing
                .as_ref()
                .map_or(ptr::null(), |typing| optional(&typing.remembered))
        })
    }
}

/// Returns why remembering the login for this window failed, or `NW_PROBLEM_NONE`. During
/// `NW_TYPING_STAGE_CHOOSE`, indicates invalid match text; during `NW_TYPING_STAGE_FIELDS`,
/// indicates saving the URI to the server failed (typing still works).
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_remember_problem(
    snapshot: *const NwSnapshot,
) -> NwProblem {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwProblem::None, |snapshot| {
            snapshot
                .view
                .typing
                .as_ref()
                .and_then(|typing| typing.remember_problem.as_ref())
                .map_or(NwProblem::None, |problem| problem_code(problem.code))
        })
    }
}

/// Returns an error message explaining why remembering the window match failed, or null if none.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_remember_problem_message(
    snapshot: *const NwSnapshot,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .typing
                .as_ref()
                .map_or(ptr::null(), |typing| optional(&typing.remember_problem))
        })
    }
}
