//! The C ABI for the NativeWarden core.
//!
//! This is the only crate that exports `extern "C"` symbols. It builds the static library linked
//! by every native GUI shell. Its public surface is mirrored in `core/include/nativewarden.h`,
//! which `tests/header.rs` verifies is up to date.
//!
//! This crate adds no business logic of its own: every function translates `nw_core::App` into
//! C-compatible types.
//!
//! # Contract
//!
//! - **One app per process.** `nw_app_new` initializes the core and starts its background threads.
//!   `nw_app_free` stops them, and no callbacks are invoked after it returns.
//! - **Commands never block.** Functions like `nw_app_login` return immediately; their results
//!   arrive asynchronously via state updates.
//! - **State is read from immutable snapshots.** `nw_app_snapshot` returns a point-in-time view of
//!   everything the UI needs to render. Snapshot accessors are cheap and thread-safe. Returned
//!   strings are owned by the snapshot and remain valid until `nw_snapshot_free`.
//! - **Changes are signaled, not pushed.** Whenever state changes, `on_change` is invoked (via
//!   `dispatch` if provided, so it runs on the UI thread). The shell then calls `nw_app_snapshot`
//!   to read the new state. Multiple changes may be coalesced into a single notification.
//! - **Snapshots contain no secrets.** Concealed fields have null values in snapshots. Use
//!   `nw_app_reveal` on demand and free the returned string with `nw_string_free`.
//! - **String ownership follows the return type.** Borrowed strings from a snapshot, draft, or
//!   list live as long as their parent object. Heap-allocated strings returned as `char *` must
//!   be freed with `nw_string_free`, which zeroes memory before freeing in case the string is a
//!   secret. A few static strings (documented as such) are owned by the library and must never
//!   be freed.
//! - **Presentation decisions live in the core.** The snapshot specifies available commands, field
//!   roles, editor controls, section headings, master password reprompt state, SSH approval
//!   prompts, login form state, and status bar state. Shells render what the snapshot describes
//!   rather than duplicating policy logic.
//! - **Editing happens in the core.** `nw_app_edit_selected` and `nw_app_new_item` open an editor
//!   session, reflected in the snapshot. Because drafts contain item secrets, they are fetched
//!   separately via `nw_app_draft` whenever `nw_snapshot_draft_revision` increments. User input
//!   is sent back via `nw_app_draft_set_*`, and the snapshot reports whether there are unsaved
//!   changes or whether the draft can be saved.
//! - **No panics unwind across FFI.** Null pointers, out-of-range indices, and invalid UTF-8
//!   return null, zero, or a safe default instead of crashing.
//! - **All strings are NUL-terminated UTF-8**, in both directions.
//! - **Input enums are passed as `uint32_t`.** Accepting invalid enum discriminants directly in
//!   Rust would be undefined behavior, so enum parameters take `uint32_t` and reject unknown
//!   values safely.

use std::{
    ffi::{CString, c_void},
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
    thread::{self, ThreadId},
};

use nw_core::{App, Core, Draft, DraftGroup, View};

// Exported C API modules. cbindgen emits declarations in module order, so blank lines keep
// rustfmt from sorting these declarations alphabetically.

mod lifetime;

mod commands;

mod changes;

mod draft;

mod secrets;

mod snapshot;

mod detail;

mod ssh;

mod rules;

mod code;
mod fill;
mod passkey;
mod save;
mod typing;

mod update;

// Internal helpers and shared FFI types.
mod convert;
mod types;

#[cfg(test)]
mod tests;

pub use changes::*;
pub use code::*;
pub use commands::*;
pub(crate) use convert::*;
pub use detail::*;
pub use draft::*;
pub use fill::*;
pub use lifetime::*;
pub use passkey::*;
pub use rules::*;
pub use save::*;
pub use secrets::*;
pub use snapshot::*;
pub use ssh::*;
pub use types::*;
pub use typing::*;
pub use update::*;

// ---------------------------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------------------------

/// Opaque handle to the NativeWarden app instance, its background runtime, and UI state.
pub struct NwApp {
    app: Arc<App>,
    /// Underlying core handle for direct operations such as autofill serving.
    core: Arc<Core>,
    /// Background task serving autofill requests once `nw_app_serve_fills` is called.
    fills: Mutex<Option<tokio::task::JoinHandle<()>>>,
    hooks: Arc<Hooks>,
    /// Dropped last to shut down background tasks cleanly.
    runtime: Option<tokio::runtime::Runtime>,
}

/// Immutable snapshot of the current UI state. Read via `nw_snapshot_*` accessors.
pub struct NwSnapshot {
    view: Arc<View>,
    email: Option<CString>,
    server: Option<CString>,
    problem: Option<CString>,
    /// Current server URL in the login form.
    login_server: CString,
    search: CString,
    /// Active folder filter name, if viewing a folder.
    scope_folder: Option<CString>,
    /// Active collection filter ID, if viewing a collection.
    scope_collection: Option<CString>,
    places: Vec<PlaceText>,
    items: Vec<RowText>,
    detail: Option<DetailText>,
    ssh_request: Option<SshRequestText>,
    typing: Option<typing::TypingText>,
    /// Name of the login whose verification code is currently offered.
    code_login: Option<CString>,
    /// Details for a pending save-login offer: site name, username, existing login name (for
    /// updates), and any save error message.
    save_site: Option<CString>,
    save_username: Option<CString>,
    save_login: Option<CString>,
    save_problem: Option<CString>,
    /// Name of the item currently requesting a master password reprompt.
    password_ask_item: Option<CString>,
    confirm_subject: Option<CString>,
}

/// C-string fields for a pending SSH key signing request.
struct SshRequestText {
    item_id: CString,
    key_name: CString,
    fingerprint: CString,
    /// Remote login username or signature namespace, if available.
    use_detail: Option<CString>,
    process: Option<CString>,
    parent: Option<CString>,
}

struct PlaceText {
    /// Folder name, if this sidebar place represents a folder.
    folder: Option<CString>,
    /// Collection ID and display name, if this sidebar place represents a collection.
    collection: Option<CString>,
    name: Option<CString>,
}

struct RowText {
    id: CString,
    name: CString,
    subtitle: CString,
    icon: Option<CString>,
}

struct DetailText {
    id: CString,
    name: CString,
    folder: Option<CString>,
    organization: Option<CString>,
    icon: Option<CString>,
    /// Label and optional non-secret display value for each field.
    fields: Vec<(CString, Option<CString>)>,
    /// Browser-openable URL for each field, if applicable.
    opens: Vec<Option<CString>>,
    /// Display filenames of attachments.
    attachments: Vec<CString>,
    /// Sanitized default filenames for saving each attachment.
    save_names: Vec<Option<CString>>,
    /// Display names of collections containing this item.
    collections: Vec<CString>,
}

/// Snapshot of the item currently open in the editor, including secrets. Read via `nw_draft_*`
/// accessors and free promptly with `nw_draft_free`.
pub struct NwDraft {
    draft: Draft,
    name: CString,
    folder: Option<CString>,
    /// Label and value (possibly secret) for each editable field.
    fields: Vec<(CString, SecretText)>,
    /// Allowed choices for each dropdown/enum field.
    choices: Vec<Vec<CString>>,
    folders: Vec<CString>,
    /// Field groups in editor display order.
    groups: Vec<DraftGroup>,
}

// ---------------------------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------------------------

/// Callback state used to notify the shell of state changes.
struct Hooks {
    on_change: Option<extern "C" fn(*mut c_void)>,
    dispatch: Option<extern "C" fn(*mut c_void, extern "C" fn(*mut c_void), *mut c_void)>,
    context: *mut c_void,
    calls: Mutex<Calls>,
    /// Signaled whenever an in-flight shell callback returns.
    returned: Condvar,
}

/// Tracks in-flight callbacks into the shell so `nw_app_free` can synchronize shutdown.
#[derive(Default)]
struct Calls {
    /// Set during `nw_app_free` to suppress further notifications.
    closed: bool,
    /// Threads currently executing a shell callback.
    inside: Vec<ThreadId>,
}

// SAFETY: `context` is never dereferenced here, only passed back to the shell's callbacks, and
// `NwAppOptions` requires callbacks to be callable from core threads.
unsafe impl Send for Hooks {}
// SAFETY: Same as above; function pointers are immutable and mutable state is mutex-protected.
unsafe impl Sync for Hooks {}

impl Hooks {
    fn changed(&self) {
        let Some(on_change) = self.on_change else {
            return;
        };
        let me = thread::current().id();
        {
            let mut calls = self.calls();
            if calls.closed {
                return;
            }
            calls.inside.push(me);
        }
        // Release the lock before invoking shell callbacks, since the shell may call back into
        // the library and trigger another state change on this same thread.
        match self.dispatch {
            Some(dispatch) => dispatch(self.context, on_change, self.context),
            None => on_change(self.context),
        }
        let mut calls = self.calls();
        if let Some(at) = calls.inside.iter().position(|thread| *thread == me) {
            calls.inside.swap_remove(at);
        }
        drop(calls);
        self.returned.notify_all();
    }

    /// Stops future change notifications and waits for any in-flight callbacks on other threads
    /// to return. Calling this from inside a callback on the current thread is allowed.
    fn close(&self) {
        let me = thread::current().id();
        let mut calls = self.calls();
        calls.closed = true;
        while calls.inside.iter().any(|thread| *thread != me) {
            calls = self
                .returned
                .wait(calls)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn calls(&self) -> MutexGuard<'_, Calls> {
        self.calls.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Runs `body`, converting any panic into `fallback` so panics never unwind across FFI.
fn guard<T>(fallback: T, body: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(body)).unwrap_or(fallback)
}

/// Reads a value from `snapshot`, returning `fallback` if `snapshot` is null or panics.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot` pointer.
unsafe fn read<T: Copy>(
    snapshot: *const NwSnapshot,
    fallback: T,
    get: impl FnOnce(&NwSnapshot) -> T,
) -> T {
    guard(fallback, || {
        // SAFETY: Caller guarantees `snapshot` is null or valid.
        unsafe { snapshot.as_ref() }.map_or(fallback, get)
    })
}

/// Reads a value from `draft`, returning `fallback` if `draft` is null or panics.
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft` pointer.
unsafe fn read_draft<T: Copy>(
    draft: *const NwDraft,
    fallback: T,
    get: impl FnOnce(&NwDraft) -> T,
) -> T {
    guard(fallback, || {
        // SAFETY: Caller guarantees `draft` is null or valid.
        unsafe { draft.as_ref() }.map_or(fallback, get)
    })
}

/// Executes a command against `app`, ignoring null pointers and catching panics.
fn with_app(app: *const NwApp, command: impl FnOnce(&Arc<App>)) {
    guard((), || {
        // SAFETY: Every caller's contract guarantees `app` is null or valid.
        if let Some(app) = unsafe { app_of(app) } {
            command(&app);
        }
    });
}

/// Clones the `Arc<App>` behind a raw `NwApp` pointer. Taking an owned reference ensures the
/// `App` stays alive even if a synchronous callback frees `NwApp` before the command returns.
///
/// # Safety
///
/// `app` must be null or a valid `NwApp` pointer.
unsafe fn app_of(app: *const NwApp) -> Option<Arc<App>> {
    // SAFETY: Caller guarantees `app` is null or valid.
    unsafe { app.as_ref() }.map(|app| app.app.clone())
}
