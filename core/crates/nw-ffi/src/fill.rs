//! System AutoFill IPC: serving credentials from the main app and querying them from a
//! separate AutoFill extension process.
//!
//! The main app exports non-secret login metadata for OS AutoFill suggestions
//! (`nw_app_fill_identities`) and listens on a private local socket (`nw_app_serve_fills`). The
//! AutoFill extension process links this same library and connects to the main app through an
//! `NwFiller` client handle.
//!
//! All `nw_filler_*` calls perform synchronous IPC with the main app (unlocking can take as long
//! as KDF derivation), so call them off the UI thread.

use std::{
    ffi::{CString, c_char, c_void},
    path::PathBuf,
    ptr,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use nw_agent::{FillClient, FillPeer, FillPeerCheck, FillState, Unanswered};
use nw_core::{FillCandidate, FillIdentity, FillTarget, FillWanted};

use super::{NwApp, NwFillWanted, NwProblem, SecretText, guard, problem_code, str_from, text};

// ---------------------------------------------------------------------------------------------
// Peer authentication
// ---------------------------------------------------------------------------------------------

/// Callback that verifies whether the peer process on the autofill socket is trusted before
/// exchanging messages (including the master password).
///
/// Same-user ownership is already verified before this callback runs. Because any process owned
/// by the same user passes that check, shells can verify code-signing identity here. On macOS,
/// `audit_token` points to the peer's `length`-byte audit token for code-signature verification.
/// On platforms without audit tokens, `audit_token` is null and `length` is 0.
///
/// May be invoked concurrently from core worker threads until the owning `NwApp` or `NwFiller`
/// is freed. `context` is the opaque pointer registered alongside the callback.
pub type NwFillPeerCheck =
    Option<extern "C" fn(context: *mut c_void, audit_token: *const u8, length: usize) -> bool>;

/// Pairs a shell's peer verification callback with its user context pointer.
struct ShellPeerCheck {
    check: extern "C" fn(context: *mut c_void, audit_token: *const u8, length: usize) -> bool,
    context: *mut c_void,
}

// SAFETY: `context` is never dereferenced here, only passed back to the shell's callback, which
// the caller guarantees is thread-safe.
unsafe impl Send for ShellPeerCheck {}
// SAFETY: Same as above.
unsafe impl Sync for ShellPeerCheck {}

impl ShellPeerCheck {
    /// Wraps a C peer check callback as an `nw_agent::FillPeerCheck`, or returns `None`.
    fn from(check: NwFillPeerCheck, context: *mut c_void) -> Option<FillPeerCheck> {
        let check = Self {
            check: check?,
            context,
        };
        Some(Arc::new(move |peer: &FillPeer| check.allows(peer)))
    }

    fn allows(&self, peer: &FillPeer) -> bool {
        match &peer.audit_token {
            Some(token) => (self.check)(self.context, token.as_ptr(), token.len()),
            None => (self.check)(self.context, ptr::null(), 0),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// App side (autofill server & identity export)
// ---------------------------------------------------------------------------------------------

/// Starts listening for autofill requests on a private local socket at `socket` (a shared path
/// reachable by both the app and its AutoFill extension, such as a macOS app-group container).
/// Calling this again replaces any previous listener. Existing stale files at `socket` are
/// replaced.
///
/// The socket is restricted to the current user and only exposes autofill operations (status,
/// unlock, candidate lookup, and credential retrieval). If `peers` is provided, untrusted peer
/// processes are disconnected without response; see `NwFillPeerCheck`. `context` must remain
/// valid until `nw_app_free` returns.
///
/// Returns true if listening started, or false if `socket` is invalid, binding failed, or local
/// sockets are unsupported on this platform.
///
/// # Safety
///
/// `app` must be null or valid, and `socket` must be null or a NUL-terminated UTF-8 string.
/// `peers`, if non-null, must be callable from any thread until `nw_app_free` returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_serve_fills(
    app: *const NwApp,
    socket: *const c_char,
    peers: NwFillPeerCheck,
    context: *mut c_void,
) -> bool {
    guard(false, || {
        // SAFETY: Caller guarantees `app` is null or valid.
        let Some(app) = (unsafe { app.as_ref() }) else {
            return false;
        };
        // SAFETY: Caller guarantees `socket` is null or a NUL-terminated string.
        let Some(socket) = (unsafe { str_from(socket) }).map(PathBuf::from) else {
            return false;
        };
        let Some(runtime) = &app.runtime else {
            return false;
        };
        // Bind synchronously so the shell immediately learns whether listening succeeded.
        let listener = match nw_agent::listen_for_fills(&socket) {
            Ok(listener) => listener,
            Err(error) => {
                eprintln!("failed to listen on autofill socket: {error}");
                return false;
            }
        };
        let core = app.core.clone();
        let peers = ShellPeerCheck::from(peers, context);
        let serving = runtime.spawn(async move {
            if let Err(error) = nw_agent::serve_fills(core, listener, peers).await {
                eprintln!("failed to serve autofill requests: {error}");
            }
        });
        let mut fills = app.fills.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(before) = fills.replace(serving) {
            before.abort();
        }
        true
    })
}

/// Non-secret login identities exported to OS AutoFill stores. See `nw_app_fill_identities`.
pub struct NwFillIdentities {
    rows: Vec<IdentityRow>,
}

struct IdentityRow {
    id: CString,
    username: CString,
    service: CString,
    is_url: bool,
    has_code: bool,
}

/// Exports non-secret login identities (item ID, username, and target domain/URL) for all logins
/// in the unlocked vault that have both a username and password. Does not reset the idle
/// auto-lock timer.
///
/// Returns null if the vault is locked or `app` is null. Free the result with
/// `nw_fill_identities_free`.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_fill_identities(app: *const NwApp) -> *mut NwFillIdentities {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises `app` is null or valid.
        let Some(app) = (unsafe { app.as_ref() }) else {
            return ptr::null_mut();
        };
        let Ok(identities) = app.core.fill_identities() else {
            return ptr::null_mut();
        };
        let rows = identities.into_iter().map(identity_row).collect();
        Box::into_raw(Box::new(NwFillIdentities { rows }))
    })
}

fn identity_row(identity: FillIdentity) -> IdentityRow {
    let (service, is_url) = match &identity.service {
        FillTarget::Url(address) => (address, true),
        FillTarget::Domain(domain) => (domain, false),
    };
    IdentityRow {
        id: text(&identity.id),
        username: text(&identity.username),
        service: text(service),
        is_url,
        has_code: identity.has_code,
    }
}

/// Reads a field from the identity at `index`, returning `fallback` if null or out of range.
///
/// # Safety
///
/// `identities` must be null or valid.
unsafe fn identity<T>(
    identities: *const NwFillIdentities,
    index: usize,
    fallback: T,
    of: impl FnOnce(&IdentityRow) -> T,
) -> T {
    // SAFETY: the caller promises `identities` is null or valid.
    let row = unsafe { identities.as_ref() }.and_then(|identities| identities.rows.get(index));
    match row {
        Some(row) => of(row),
        None => fallback,
    }
}

/// Returns the number of exported identities.
///
/// # Safety
///
/// `identities` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_identities_count(identities: *const NwFillIdentities) -> usize {
    // SAFETY: the caller promises `identities` is null or valid.
    unsafe { identities.as_ref() }.map_or(0, |identities| identities.rows.len())
}

/// Returns the vault item ID for the identity at `index`, or null if out of range. Valid until
/// `nw_fill_identities_free`.
///
/// # Safety
///
/// `identities` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_identities_id(
    identities: *const NwFillIdentities,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `identities` is null or valid.
    unsafe { identity(identities, index, ptr::null(), |row| row.id.as_ptr()) }
}

/// Returns the username for the identity at `index`, or null if out of range. Valid until
/// `nw_fill_identities_free`.
///
/// # Safety
///
/// `identities` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_identities_username(
    identities: *const NwFillIdentities,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `identities` is null or valid.
    unsafe { identity(identities, index, ptr::null(), |row| row.username.as_ptr()) }
}

/// Returns the service domain (e.g., `login.example.com`) or URL (when
/// `nw_fill_identities_service_is_url` is true) for the identity at `index`, or null if out of
/// range. Valid until `nw_fill_identities_free`.
///
/// # Safety
///
/// `identities` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_identities_service(
    identities: *const NwFillIdentities,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `identities` is null or valid.
    unsafe { identity(identities, index, ptr::null(), |row| row.service.as_ptr()) }
}

/// Returns whether the service identifier at `index` is a full URL rather than a domain name.
///
/// # Safety
///
/// `identities` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_identities_service_is_url(
    identities: *const NwFillIdentities,
    index: usize,
) -> bool {
    // SAFETY: the caller promises `identities` is null or valid.
    unsafe { identity(identities, index, false, |row| row.is_url) }
}

/// Returns whether the login at `index` has a TOTP authenticator key.
///
/// # Safety
///
/// `identities` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_identities_has_code(
    identities: *const NwFillIdentities,
    index: usize,
) -> bool {
    // SAFETY: the caller promises `identities` is null or valid.
    unsafe { identity(identities, index, false, |row| row.has_code) }
}

/// Frees an `NwFillIdentities` list returned by `nw_app_fill_identities`. Null is ignored.
///
/// # Safety
///
/// `identities` must be null or an unfreed pointer returned by `nw_app_fill_identities`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_identities_free(identities: *mut NwFillIdentities) {
    if !identities.is_null() {
        // SAFETY: the caller promises it came from `nw_app_fill_identities`.
        drop(unsafe { Box::from_raw(identities) });
    }
}

// ---------------------------------------------------------------------------------------------
// Autofill client side
// ---------------------------------------------------------------------------------------------

/// Connection and vault state reported by an `NwFiller` client.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwFillerState {
    /// The main app is not running or cannot be reached.
    Unreachable = 0,
    /// The main app speaks a different protocol version (one side was updated separately).
    Incompatible = 1,
    /// No account is logged in.
    LoggedOut = 2,
    /// The vault is locked.
    Locked = 3,
    /// The vault is unlocked and ready to serve credentials.
    Unlocked = 4,
    /// Another process is listening on the socket and failed the `NwFillPeerCheck` callback.
    /// No data was sent to it. Launching the main app replaces the socket.
    Untrusted = 5,
}

/// Client handle used by an AutoFill extension process to talk to the main app over IPC. See
/// `nw_filler_*`.
//
// Thin C ABI wrapper around `nw_agent::FillClient`.
pub struct NwFiller {
    client: Mutex<FillClient>,
}

impl NwFiller {
    pub(crate) fn client(&self) -> MutexGuard<'_, FillClient> {
        self.client.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn filler_state(state: FillState) -> NwFillerState {
    match state {
        FillState::Unreachable => NwFillerState::Unreachable,
        FillState::Incompatible => NwFillerState::Incompatible,
        FillState::Untrusted => NwFillerState::Untrusted,
        FillState::LoggedOut => NwFillerState::LoggedOut,
        FillState::Locked => NwFillerState::Locked,
        FillState::Unlocked => NwFillerState::Unlocked,
    }
}

/// Maps an autofill IPC error to `NwProblem`.
pub(crate) fn unanswered(why: Unanswered) -> NwProblem {
    match why {
        Unanswered::Unreachable | Unanswered::Incompatible | Unanswered::Untrusted => {
            NwProblem::Network
        }
        Unanswered::Failed(code) => problem_code(code),
        Unanswered::Unexpected => NwProblem::Internal,
    }
}

/// Creates an `NwFiller` client configured to connect to the main app's autofill socket at
/// `socket`. Does not connect immediately; the main app does not need to be running yet.
///
/// If `peers` is provided, the server process is verified before sending any data (including
/// master passwords); an untrusted peer yields `NW_FILLER_STATE_UNTRUSTED`. See
/// `NwFillPeerCheck`. `context` must remain valid until `nw_filler_free` returns.
///
/// Returns null if `socket` is null or invalid UTF-8. Free the result with `nw_filler_free`.
///
/// # Safety
///
/// `socket` must be null or a NUL-terminated UTF-8 string. `peers`, if non-null, must be
/// callable from any thread until `nw_filler_free` returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_filler_new(
    socket: *const c_char,
    peers: NwFillPeerCheck,
    context: *mut c_void,
) -> *mut NwFiller {
    guard(ptr::null_mut(), || {
        // Keep credentials passed through the AutoFill extension out of core dumps.
        nw_agent::keep_memory_out_of_core_files();
        // SAFETY: Caller guarantees `socket` is null or a NUL-terminated string.
        match unsafe { str_from(socket) } {
            Some(socket) => Box::into_raw(Box::new(NwFiller {
                client: Mutex::new(FillClient::new(
                    PathBuf::from(socket),
                    ShellPeerCheck::from(peers, context),
                )),
            })),
            None => ptr::null_mut(),
        }
    })
}

/// Frees an `NwFiller` client returned by `nw_filler_new`. Null is ignored.
///
/// # Safety
///
/// `filler` must be null or an unfreed pointer returned by `nw_filler_new`, with no concurrent
/// calls in progress.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_filler_free(filler: *mut NwFiller) {
    if !filler.is_null() {
        // SAFETY: the caller promises it came from `nw_filler_new`.
        drop(unsafe { Box::from_raw(filler) });
    }
}

/// Adds a target URL (`is_url = true`) or domain (`is_url = false`) for matching autofill
/// candidates. May be called multiple times to match against any of several identifiers.
///
/// # Safety
///
/// `filler` must be null or valid; `value` must be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_filler_add_target(
    filler: *const NwFiller,
    value: *const c_char,
    is_url: bool,
) {
    guard((), || {
        // SAFETY: the caller promises both are null or valid.
        let (Some(filler), Some(value)) = (unsafe { filler.as_ref() }, unsafe { str_from(value) })
        else {
            return;
        };
        let target = if is_url {
            FillTarget::Url(value.to_owned())
        } else {
            FillTarget::Domain(value.to_owned())
        };
        filler.client().add_target(target);
    });
}

/// Queries the main app's current vault and connection state.
///
/// # Safety
///
/// `filler` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_filler_state(filler: *const NwFiller) -> NwFillerState {
    guard(NwFillerState::Unreachable, || {
        // SAFETY: the caller promises `filler` is null or valid.
        match unsafe { filler.as_ref() } {
            Some(filler) => filler_state(filler.client().state()),
            None => NwFillerState::Unreachable,
        }
    })
}

/// Polls until the main app becomes reachable after being launched, returning its state (or
/// `NW_FILLER_STATE_UNREACHABLE` / `NW_FILLER_STATE_UNTRUSTED` on timeout). Blocks the calling
/// thread; call off the main thread.
///
/// # Safety
///
/// `filler` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_filler_wait_for_app(filler: *const NwFiller) -> NwFillerState {
    guard(NwFillerState::Unreachable, || {
        // SAFETY: the caller promises `filler` is null or valid.
        match unsafe { filler.as_ref() } {
            Some(filler) => filler_state(filler.client().wait_for_app()),
            None => NwFillerState::Unreachable,
        }
    })
}

/// Returns the account email reported by the most recent `nw_filler_state` or `nw_filler_unlock`
/// call, or null if none. Free the returned string with `nw_string_free`.
///
/// # Safety
///
/// `filler` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_filler_account(filler: *const NwFiller) -> *mut c_char {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises `filler` is null or valid.
        let Some(filler) = (unsafe { filler.as_ref() }) else {
            return ptr::null_mut();
        };
        match filler.client().account() {
            Some(account) => text(account).into_raw(),
            None => ptr::null_mut(),
        }
    })
}

/// Returns whether device unlock (such as Touch ID) is enabled on the main app, as reported by
/// the last `nw_filler_state` call. If true, use `nw_filler_ask_device_unlock` to request it.
///
/// # Safety
///
/// `filler` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_filler_device_unlock(filler: *const NwFiller) -> bool {
    guard(false, || {
        // SAFETY: the caller promises `filler` is null or valid.
        unsafe { filler.as_ref() }.is_some_and(|filler| filler.client().offers_device_unlock())
    })
}

/// Requests that the main app trigger a device unlock prompt (such as Touch ID). The biometric
/// prompt and device secret stay entirely within the main app process. Returns once the request
/// is sent; poll `nw_filler_state` to detect when the vault unlocks.
///
/// Returns `NW_PROBLEM_NONE` if the request was accepted (or the vault is already unlocked),
/// `NW_PROBLEM_UNSUPPORTED` if device unlock is disabled, or `NW_PROBLEM_NETWORK` if the app is
/// unreachable.
///
/// # Safety
///
/// `filler` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_filler_ask_device_unlock(filler: *const NwFiller) -> NwProblem {
    guard(NwProblem::Internal, || {
        // SAFETY: the caller promises `filler` is null or valid.
        let Some(filler) = (unsafe { filler.as_ref() }) else {
            return NwProblem::InvalidInput;
        };
        match filler.client().ask_device_unlock() {
            Ok(()) => NwProblem::None,
            Err(why) => unanswered(why),
        }
    })
}

/// Returns the error message from the last failed `nw_filler_*` call, or null if the last call
/// succeeded or produced no message. Free the returned string with `nw_string_free`.
///
/// # Safety
///
/// `filler` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_filler_message(filler: *const NwFiller) -> *mut c_char {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises `filler` is null or valid.
        let Some(filler) = (unsafe { filler.as_ref() }) else {
            return ptr::null_mut();
        };
        match filler.client().message() {
            Some(message) => text(message).into_raw(),
            None => ptr::null_mut(),
        }
    })
}

/// Unlocks the main app's vault with the master password (also unlocking it for the main app and
/// CLI). Blocks during key derivation.
///
/// Returns `NW_PROBLEM_NONE` on success, `NW_PROBLEM_WRONG_PASSWORD` if the password is wrong,
/// or `NW_PROBLEM_NETWORK` if the main app is unreachable.
///
/// # Safety
///
/// `filler` must be null or valid; `password` must be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_filler_unlock(
    filler: *const NwFiller,
    password: *const c_char,
) -> NwProblem {
    guard(NwProblem::Internal, || {
        // SAFETY: the caller promises both are null or valid.
        let (Some(filler), Some(password)) =
            (unsafe { filler.as_ref() }, unsafe { str_from(password) })
        else {
            return NwProblem::InvalidInput;
        };
        match filler.client().unlock(password) {
            Ok(()) => NwProblem::None,
            Err(why) => unanswered(why),
        }
    })
}

/// List of matching login candidates returned by `nw_filler_candidates`.
pub struct NwFillCandidates {
    rows: Vec<CandidateRow>,
}

struct CandidateRow {
    id: CString,
    name: CString,
    username: Option<CString>,
    has_password: bool,
    has_code: bool,
    reprompt: bool,
}

impl From<FillCandidate> for CandidateRow {
    fn from(candidate: FillCandidate) -> Self {
        Self {
            id: text(&candidate.id),
            name: text(&candidate.name),
            username: candidate.username.as_deref().map(text),
            has_password: candidate.has_password,
            has_code: candidate.has_code,
            reprompt: candidate.reprompt,
        }
    }
}

impl NwFillCandidates {
    /// Wraps the logins of a reply for C.
    pub(crate) fn of(candidates: Vec<FillCandidate>) -> Self {
        Self {
            rows: candidates.into_iter().map(CandidateRow::from).collect(),
        }
    }
}

/// Queries candidate logins matching the targets registered with `nw_filler_add_target`, or
/// matching `search` across the entire vault when `search` is non-empty.
///
/// When `with_code` is true, restricts results to logins that have a TOTP verification code.
///
/// Returns null if the vault is locked or unreachable. Free the result with
/// `nw_fill_candidates_free`.
///
/// # Safety
///
/// `filler` must be null or valid; `search` must be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_filler_candidates(
    filler: *const NwFiller,
    search: *const c_char,
    with_code: bool,
) -> *mut NwFillCandidates {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises `filler` is null or valid.
        let Some(filler) = (unsafe { filler.as_ref() }) else {
            return ptr::null_mut();
        };
        // SAFETY: the caller promises `search` is null or a NUL-terminated string.
        let search = unsafe { str_from(search) }.unwrap_or_default();
        match filler.client().candidates(search, with_code) {
            Ok(candidates) => Box::into_raw(Box::new(NwFillCandidates::of(candidates))),
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Reads a field from the candidate at `index`, returning `fallback` if null or out of range.
///
/// # Safety
///
/// `candidates` must be null or valid.
unsafe fn candidate<T>(
    candidates: *const NwFillCandidates,
    index: usize,
    fallback: T,
    of: impl FnOnce(&CandidateRow) -> T,
) -> T {
    // SAFETY: the caller promises `candidates` is null or valid.
    let row = unsafe { candidates.as_ref() }.and_then(|candidates| candidates.rows.get(index));
    match row {
        Some(row) => of(row),
        None => fallback,
    }
}

/// Returns the number of matching candidates.
///
/// # Safety
///
/// `candidates` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_candidates_count(candidates: *const NwFillCandidates) -> usize {
    // SAFETY: the caller promises `candidates` is null or valid.
    unsafe { candidates.as_ref() }.map_or(0, |candidates| candidates.rows.len())
}

/// Returns the vault item ID of the candidate at `index`, or null if out of range. Valid until
/// `nw_fill_candidates_free`.
///
/// # Safety
///
/// `candidates` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_candidates_id(
    candidates: *const NwFillCandidates,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `candidates` is null or valid.
    unsafe { candidate(candidates, index, ptr::null(), |row| row.id.as_ptr()) }
}

/// Returns the display name of the candidate at `index`, or null if out of range. Valid until
/// `nw_fill_candidates_free`.
///
/// # Safety
///
/// `candidates` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_candidates_name(
    candidates: *const NwFillCandidates,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `candidates` is null or valid.
    unsafe { candidate(candidates, index, ptr::null(), |row| row.name.as_ptr()) }
}

/// Returns the username of the candidate at `index`, or null if absent or out of range. Valid
/// until `nw_fill_candidates_free`.
///
/// # Safety
///
/// `candidates` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_candidates_username(
    candidates: *const NwFillCandidates,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `candidates` is null or valid.
    unsafe {
        candidate(candidates, index, ptr::null(), |row| {
            row.username.as_ref().map_or(ptr::null(), |it| it.as_ptr())
        })
    }
}

/// Returns whether the candidate at `index` has a password.
///
/// # Safety
///
/// `candidates` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_candidates_has_password(
    candidates: *const NwFillCandidates,
    index: usize,
) -> bool {
    // SAFETY: the caller promises `candidates` is null or valid.
    unsafe { candidate(candidates, index, false, |row| row.has_password) }
}

/// Returns whether the candidate at `index` has a TOTP authenticator key.
///
/// # Safety
///
/// `candidates` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_candidates_has_code(
    candidates: *const NwFillCandidates,
    index: usize,
) -> bool {
    // SAFETY: the caller promises `candidates` is null or valid.
    unsafe { candidate(candidates, index, false, |row| row.has_code) }
}

/// Returns whether the candidate at `index` requires a master password reprompt before
/// retrieving credentials.
///
/// # Safety
///
/// `candidates` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_candidates_reprompt(
    candidates: *const NwFillCandidates,
    index: usize,
) -> bool {
    // SAFETY: the caller promises `candidates` is null or valid.
    unsafe { candidate(candidates, index, false, |row| row.reprompt) }
}

/// Frees an `NwFillCandidates` list returned by `nw_filler_candidates` or
/// `nw_filler_passkey_homes`. Null is ignored.
///
/// # Safety
///
/// `candidates` must be null or an unfreed pointer returned by one of them.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_candidates_free(candidates: *mut NwFillCandidates) {
    if !candidates.is_null() {
        // SAFETY: the caller promises it came from `nw_filler_candidates`.
        drop(unsafe { Box::from_raw(candidates) });
    }
}

/// Retrieved login credential (username, password, and optional TOTP code). Contains secrets;
/// free promptly with `nw_fill_credential_free`.
pub struct NwFillCredential {
    username: SecretText,
    password: SecretText,
    code: Option<SecretText>,
}

/// Retrieves the full credential (username, password, and current TOTP code if present) for
/// vault item `id`.
///
/// If the item requires a master password reprompt, `password` must be provided; omitting it
/// sets `problem` to `NW_PROBLEM_PASSWORD_REQUIRED` and a wrong password sets
/// `NW_PROBLEM_WRONG_PASSWORD`. Other failure codes include `NW_PROBLEM_LOCKED`,
/// `NW_PROBLEM_NOT_FOUND`, and `NW_PROBLEM_NETWORK`.
///
/// `wanted` indicates whether the credential is being filled for `NW_FILL_WANTED_PASSWORD` or
/// `NW_FILL_WANTED_CODE`. When filled for password on a login that also has a TOTP key, the main
/// app automatically presents a floating TOTP code offer (`nw_snapshot_code_offer`) for the next
/// page; filling for `NW_FILL_WANTED_CODE` dismisses any active code offer.
///
/// Returns null on failure (writing the error code to `problem` if non-null). Free the returned
/// credential promptly with `nw_fill_credential_free`.
///
/// # Safety
///
/// `filler` must be null or valid; `id` and `password` must be null or NUL-terminated UTF-8
/// strings; `problem` must be null or point to writable storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_filler_credential(
    filler: *const NwFiller,
    id: *const c_char,
    password: *const c_char,
    wanted: NwFillWanted,
    problem: *mut NwProblem,
) -> *mut NwFillCredential {
    let (credential, why) = guard((ptr::null_mut(), NwProblem::Internal), || {
        // SAFETY: Caller guarantees both are null or valid.
        let (Some(filler), Some(id)) = (unsafe { filler.as_ref() }, unsafe { str_from(id) }) else {
            return (ptr::null_mut(), NwProblem::InvalidInput);
        };
        // SAFETY: Caller guarantees `password` is null or a NUL-terminated string.
        let password = unsafe { str_from(password) };
        let wanted = match wanted {
            NwFillWanted::Password => FillWanted::Password,
            NwFillWanted::Code => FillWanted::Code,
        };
        match filler.client().credential(id, password, wanted) {
            Ok(mut credential) => {
                // Move each secret into `SecretText` (which zeroes on drop); the original reply
                // struct zeroizes itself on drop.
                let credential = NwFillCredential {
                    username: SecretText::from(std::mem::take(&mut credential.username)),
                    password: SecretText::from(std::mem::take(&mut credential.password)),
                    code: credential.code.take().map(SecretText::from),
                };
                (Box::into_raw(Box::new(credential)), NwProblem::None)
            }
            Err(why) => (ptr::null_mut(), unanswered(why)),
        }
    });
    if !problem.is_null() {
        // SAFETY: Caller guarantees `problem` is null or writable.
        unsafe { problem.write(why) };
    }
    credential
}

/// Returns the username (which may be empty), or null if `credential` is null. Valid until
/// `nw_fill_credential_free`.
///
/// # Safety
///
/// `credential` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_credential_username(
    credential: *const NwFillCredential,
) -> *const c_char {
    // SAFETY: Caller guarantees `credential` is null or valid.
    unsafe { credential.as_ref() }.map_or(ptr::null(), |it| it.username.as_ptr())
}

/// Returns the password (which may be empty), or null if `credential` is null. Valid until
/// `nw_fill_credential_free`.
///
/// # Safety
///
/// `credential` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_credential_password(
    credential: *const NwFillCredential,
) -> *const c_char {
    // SAFETY: Caller guarantees `credential` is null or valid.
    unsafe { credential.as_ref() }.map_or(ptr::null(), |it| it.password.as_ptr())
}

/// Returns the current TOTP code, or null if the login has no authenticator key or `credential`
/// is null. Valid until `nw_fill_credential_free`.
///
/// # Safety
///
/// `credential` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_credential_code(
    credential: *const NwFillCredential,
) -> *const c_char {
    // SAFETY: Caller guarantees `credential` is null or valid.
    unsafe { credential.as_ref() }
        .and_then(|it| it.code.as_ref())
        .map_or(ptr::null(), |code| code.as_ptr())
}

/// Zeroes and frees an `NwFillCredential` returned by `nw_filler_credential`. Null is ignored.
///
/// # Safety
///
/// `credential` must be null or an unfreed pointer returned by `nw_filler_credential`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_credential_free(credential: *mut NwFillCredential) {
    if credential.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `credential` came from `nw_filler_credential`. Each `SecretText`
    // zeroes its buffer on drop.
    drop(unsafe { Box::from_raw(credential) });
}
