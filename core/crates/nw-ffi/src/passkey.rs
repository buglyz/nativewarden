//! Passkeys over the C ABI: telling the system which passkeys the vault holds, and signing in
//! with one or creating one from a separate AutoFill extension process.
//!
//! The main app exports the non-secret description of every passkey for OS AutoFill suggestions
//! (`nw_app_passkey_identities`). The AutoFill extension holds no vault; like logins, passkeys
//! are asked of the main app over its private socket through an `NwFiller` (see `nw_filler_new`),
//! so every `nw_filler_passkey*` call performs synchronous IPC and belongs off the UI thread.
//!
//! A passkey's private key never crosses this boundary. The extension hands over what the
//! system's WebAuthn client gave it (the website's relying party ID and the hash of the client
//! data) and gets back what to hand the system: a signature, or a new passkey's public half.
//! Binary values are passed as bytes with a length, and never need to be NUL-terminated.

use std::{
    ffi::{CString, c_char},
    ptr,
};

use nw_core::{
    NewPasskey, PasskeyAsked, PasskeyCandidate, PasskeyIdentity, from_base64url, to_base64url,
};

use super::{NwApp, NwFillCandidates, NwFiller, NwProblem, bytes_from, guard, str_from, text};
use crate::fill::unanswered;

/// Writes the length of `bytes` to `length` (when it is not null) and returns where they are.
///
/// # Safety
///
/// `length` must be null or point to writable storage.
unsafe fn given(bytes: &[u8], length: *mut usize) -> *const u8 {
    if !length.is_null() {
        // SAFETY: the caller promises `length` is writable, and it is not null.
        unsafe { length.write(bytes.len()) };
    }
    bytes.as_ptr()
}

/// Reports no bytes: writes zero to `length` (when it is not null) and returns null.
///
/// # Safety
///
/// `length` must be null or point to writable storage.
unsafe fn none(length: *mut usize) -> *const u8 {
    if !length.is_null() {
        // SAFETY: the caller promises `length` is writable, and it is not null.
        unsafe { length.write(0) };
    }
    ptr::null()
}

/// Reads a binary value of a reply, which the core encodes as base64url.
fn decoded(encoded: &str) -> Vec<u8> {
    from_base64url(encoded).unwrap_or_default()
}

// ---------------------------------------------------------------------------------------------
// App side (identity export)
// ---------------------------------------------------------------------------------------------

/// Non-secret passkey identities exported to OS AutoFill stores. See
/// `nw_app_passkey_identities`.
pub struct NwPasskeyIdentities {
    rows: Vec<PasskeyIdentityRow>,
}

struct PasskeyIdentityRow {
    id: CString,
    rp_id: CString,
    user_name: CString,
    credential_id: Vec<u8>,
    user_handle: Vec<u8>,
}

impl From<PasskeyIdentity> for PasskeyIdentityRow {
    fn from(identity: PasskeyIdentity) -> Self {
        Self {
            id: text(&identity.id),
            rp_id: text(&identity.rp_id),
            user_name: text(&identity.user_name),
            credential_id: decoded(&identity.credential_id),
            user_handle: decoded(&identity.user_handle),
        }
    }
}

/// Exports the non-secret description of every passkey in the unlocked vault that can sign in
/// (item ID, website, account name, credential ID, and user handle), none from the trash. Does
/// not reset the idle auto-lock timer.
///
/// Returns null if the vault is locked or `app` is null. Free the result with
/// `nw_passkey_identities_free`.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_passkey_identities(app: *const NwApp) -> *mut NwPasskeyIdentities {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises `app` is null or valid.
        let Some(app) = (unsafe { app.as_ref() }) else {
            return ptr::null_mut();
        };
        let Ok(identities) = app.core.passkey_identities() else {
            return ptr::null_mut();
        };
        let rows = identities.into_iter().map(Into::into).collect();
        Box::into_raw(Box::new(NwPasskeyIdentities { rows }))
    })
}

/// Reads a field from the identity at `index`, returning `fallback` if null or out of range.
///
/// # Safety
///
/// `identities` must be null or valid.
unsafe fn identity<T>(
    identities: *const NwPasskeyIdentities,
    index: usize,
    fallback: impl FnOnce() -> T,
    of: impl FnOnce(&PasskeyIdentityRow) -> T,
) -> T {
    // SAFETY: the caller promises `identities` is null or valid.
    let row = unsafe { identities.as_ref() }.and_then(|identities| identities.rows.get(index));
    match row {
        Some(row) => of(row),
        None => fallback(),
    }
}

/// Returns the number of exported passkey identities.
///
/// # Safety
///
/// `identities` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_passkey_identities_count(
    identities: *const NwPasskeyIdentities,
) -> usize {
    // SAFETY: the caller promises `identities` is null or valid.
    unsafe { identities.as_ref() }.map_or(0, |identities| identities.rows.len())
}

/// Returns the vault item ID of the login holding the passkey at `index`, or null if out of
/// range. Valid until `nw_passkey_identities_free`.
///
/// # Safety
///
/// `identities` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_passkey_identities_id(
    identities: *const NwPasskeyIdentities,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `identities` is null or valid.
    unsafe { identity(identities, index, ptr::null, |row| row.id.as_ptr()) }
}

/// Returns the relying party ID (the website's domain, e.g. `example.com`) of the passkey at
/// `index`, or null if out of range. Valid until `nw_passkey_identities_free`.
///
/// # Safety
///
/// `identities` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_passkey_identities_rp_id(
    identities: *const NwPasskeyIdentities,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `identities` is null or valid.
    unsafe { identity(identities, index, ptr::null, |row| row.rp_id.as_ptr()) }
}

/// Returns the name of the account the passkey at `index` signs in to (the name the website
/// gave it, or else the login's username or name), or null if out of range. Valid until
/// `nw_passkey_identities_free`.
///
/// # Safety
///
/// `identities` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_passkey_identities_user_name(
    identities: *const NwPasskeyIdentities,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `identities` is null or valid.
    unsafe { identity(identities, index, ptr::null, |row| row.user_name.as_ptr()) }
}

/// Returns the credential ID of the passkey at `index` and writes its length in bytes to
/// `length`, or returns null (and writes zero) if out of range. Valid until
/// `nw_passkey_identities_free`.
///
/// # Safety
///
/// `identities` must be null or valid; `length` must be null or point to writable storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_passkey_identities_credential_id(
    identities: *const NwPasskeyIdentities,
    index: usize,
    length: *mut usize,
) -> *const u8 {
    // SAFETY: the caller promises `identities` is null or valid and `length` null or writable.
    unsafe {
        identity(
            identities,
            index,
            || none(length),
            |row| given(&row.credential_id, length),
        )
    }
}

/// Returns the user handle (the website's identifier for the account) of the passkey at `index`
/// and writes its length in bytes to `length`, which is zero for a passkey that has none.
/// Returns null (and writes zero) if out of range. Valid until `nw_passkey_identities_free`.
///
/// # Safety
///
/// `identities` must be null or valid; `length` must be null or point to writable storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_passkey_identities_user_handle(
    identities: *const NwPasskeyIdentities,
    index: usize,
    length: *mut usize,
) -> *const u8 {
    // SAFETY: the caller promises `identities` is null or valid and `length` null or writable.
    unsafe {
        identity(
            identities,
            index,
            || none(length),
            |row| given(&row.user_handle, length),
        )
    }
}

/// Frees an `NwPasskeyIdentities` list returned by `nw_app_passkey_identities`. Null is ignored.
///
/// # Safety
///
/// `identities` must be null or an unfreed pointer returned by `nw_app_passkey_identities`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_passkey_identities_free(identities: *mut NwPasskeyIdentities) {
    if !identities.is_null() {
        // SAFETY: the caller promises it came from `nw_app_passkey_identities`.
        drop(unsafe { Box::from_raw(identities) });
    }
}

// ---------------------------------------------------------------------------------------------
// AutoFill client side: signing in
// ---------------------------------------------------------------------------------------------

/// A list of credential IDs: the passkeys a sign-in request allows, for `nw_filler_passkeys`.
/// Build one with `nw_passkey_ids_new` and `nw_passkey_ids_add`.
#[derive(Default)]
pub struct NwPasskeyIds {
    /// Each ID in base64url, as the core takes them.
    ids: Vec<String>,
}

/// Creates an empty list of credential IDs. Free it with `nw_passkey_ids_free`.
#[unsafe(no_mangle)]
pub extern "C" fn nw_passkey_ids_new() -> *mut NwPasskeyIds {
    guard(ptr::null_mut(), || {
        Box::into_raw(Box::new(NwPasskeyIds::default()))
    })
}

/// Adds the credential ID of `length` bytes at `id` to the list.
///
/// # Safety
///
/// `ids` must be null or valid, with no concurrent calls on it; `id` must be null or point to
/// `length` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_passkey_ids_add(ids: *mut NwPasskeyIds, id: *const u8, length: usize) {
    guard((), || {
        // SAFETY: the caller promises both are null or valid.
        let (Some(ids), Some(id)) = (unsafe { ids.as_mut() }, unsafe { bytes_from(id, length) })
        else {
            return;
        };
        ids.ids.push(to_base64url(id));
    });
}

/// Frees an `NwPasskeyIds` list returned by `nw_passkey_ids_new`. Null is ignored.
///
/// # Safety
///
/// `ids` must be null or an unfreed pointer returned by `nw_passkey_ids_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_passkey_ids_free(ids: *mut NwPasskeyIds) {
    if !ids.is_null() {
        // SAFETY: the caller promises it came from `nw_passkey_ids_new`.
        drop(unsafe { Box::from_raw(ids) });
    }
}

/// List of passkeys that can answer a sign-in request, returned by `nw_filler_passkeys`.
pub struct NwPasskeyCandidates {
    rows: Vec<PasskeyCandidateRow>,
}

struct PasskeyCandidateRow {
    id: CString,
    name: CString,
    user_name: Option<CString>,
    credential_id: Vec<u8>,
    reprompt: bool,
}

impl From<PasskeyCandidate> for PasskeyCandidateRow {
    fn from(candidate: PasskeyCandidate) -> Self {
        Self {
            id: text(&candidate.id),
            name: text(&candidate.name),
            user_name: candidate.user_name.as_deref().map(text),
            credential_id: decoded(&candidate.credential_id),
            reprompt: candidate.reprompt,
        }
    }
}

/// Queries the passkeys that can answer a sign-in request for the website `rp_id` (its relying
/// party ID), sorted by the name of their logins: those among `allowed`, or with `allowed` null
/// or empty, those that can sign in without the website naming them.
///
/// Returns null if the vault is locked or unreachable. Free the result with
/// `nw_passkey_candidates_free`.
///
/// # Safety
///
/// `filler` and `allowed` must be null or valid; `rp_id` must be null or a NUL-terminated UTF-8
/// string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_filler_passkeys(
    filler: *const NwFiller,
    rp_id: *const c_char,
    allowed: *const NwPasskeyIds,
) -> *mut NwPasskeyCandidates {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises both are null or valid.
        let (Some(filler), Some(rp_id)) = (unsafe { filler.as_ref() }, unsafe { str_from(rp_id) })
        else {
            return ptr::null_mut();
        };
        // SAFETY: the caller promises `allowed` is null or valid.
        let allowed = unsafe { allowed.as_ref() }.map_or(&[][..], |allowed| &allowed.ids[..]);
        match filler.client().passkeys(rp_id, allowed) {
            Ok(candidates) => Box::into_raw(Box::new(NwPasskeyCandidates {
                rows: candidates.into_iter().map(Into::into).collect(),
            })),
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Reads a field from the passkey at `index`, returning `fallback` if null or out of range.
///
/// # Safety
///
/// `candidates` must be null or valid.
unsafe fn candidate<T>(
    candidates: *const NwPasskeyCandidates,
    index: usize,
    fallback: impl FnOnce() -> T,
    of: impl FnOnce(&PasskeyCandidateRow) -> T,
) -> T {
    // SAFETY: the caller promises `candidates` is null or valid.
    let row = unsafe { candidates.as_ref() }.and_then(|candidates| candidates.rows.get(index));
    match row {
        Some(row) => of(row),
        None => fallback(),
    }
}

/// Returns the number of passkeys in the list.
///
/// # Safety
///
/// `candidates` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_passkey_candidates_count(
    candidates: *const NwPasskeyCandidates,
) -> usize {
    // SAFETY: the caller promises `candidates` is null or valid.
    unsafe { candidates.as_ref() }.map_or(0, |candidates| candidates.rows.len())
}

/// Returns the vault item ID of the login holding the passkey at `index`, or null if out of
/// range. Valid until `nw_passkey_candidates_free`.
///
/// # Safety
///
/// `candidates` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_passkey_candidates_id(
    candidates: *const NwPasskeyCandidates,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `candidates` is null or valid.
    unsafe { candidate(candidates, index, ptr::null, |row| row.id.as_ptr()) }
}

/// Returns the name of the login holding the passkey at `index`, or null if out of range. Valid
/// until `nw_passkey_candidates_free`.
///
/// # Safety
///
/// `candidates` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_passkey_candidates_name(
    candidates: *const NwPasskeyCandidates,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `candidates` is null or valid.
    unsafe { candidate(candidates, index, ptr::null, |row| row.name.as_ptr()) }
}

/// Returns the name of the account the passkey at `index` signs in to, or null if it has none
/// or `index` is out of range. Valid until `nw_passkey_candidates_free`.
///
/// # Safety
///
/// `candidates` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_passkey_candidates_user_name(
    candidates: *const NwPasskeyCandidates,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `candidates` is null or valid.
    unsafe {
        candidate(candidates, index, ptr::null, |row| {
            row.user_name.as_ref().map_or(ptr::null(), |it| it.as_ptr())
        })
    }
}

/// Returns the credential ID of the passkey at `index` and writes its length in bytes to
/// `length`, or returns null (and writes zero) if out of range. Valid until
/// `nw_passkey_candidates_free`.
///
/// # Safety
///
/// `candidates` must be null or valid; `length` must be null or point to writable storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_passkey_candidates_credential_id(
    candidates: *const NwPasskeyCandidates,
    index: usize,
    length: *mut usize,
) -> *const u8 {
    // SAFETY: the caller promises `candidates` is null or valid and `length` null or writable.
    unsafe {
        candidate(
            candidates,
            index,
            || none(length),
            |row| given(&row.credential_id, length),
        )
    }
}

/// Returns whether the login holding the passkey at `index` requires a master password reprompt
/// before the passkey signs.
///
/// # Safety
///
/// `candidates` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_passkey_candidates_reprompt(
    candidates: *const NwPasskeyCandidates,
    index: usize,
) -> bool {
    // SAFETY: the caller promises `candidates` is null or valid.
    unsafe { candidate(candidates, index, || false, |row| row.reprompt) }
}

/// Frees an `NwPasskeyCandidates` list returned by `nw_filler_passkeys`. Null is ignored.
///
/// # Safety
///
/// `candidates` must be null or an unfreed pointer returned by `nw_filler_passkeys`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_passkey_candidates_free(candidates: *mut NwPasskeyCandidates) {
    if !candidates.is_null() {
        // SAFETY: the caller promises it came from `nw_filler_passkeys`.
        drop(unsafe { Box::from_raw(candidates) });
    }
}

/// A passkey's answer to a sign-in request, returned by `nw_filler_passkey_assert`: what the
/// system's WebAuthn client hands to the website. It holds no secret.
pub struct NwPasskeyAssertion {
    item: CString,
    credential_id: Vec<u8>,
    authenticator_data: Vec<u8>,
    signature: Vec<u8>,
    user_handle: Option<Vec<u8>>,
}

/// Signs in to the website `rp_id` (its relying party ID) with the passkey whose credential ID
/// is the `credential_id_length` bytes at `credential_id`, for a request whose client data
/// hashes (SHA-256) to the `client_data_hash_length` bytes at `client_data_hash`.
///
/// The passkey signs only for the website it was created for and only while the vault is
/// unlocked, and its signature reports the user as present and verified, so ask the user before
/// calling this. If the login requires a master password reprompt, `password` must be provided;
/// omitting it sets `problem` to `NW_PROBLEM_PASSWORD_REQUIRED` and a wrong password sets
/// `NW_PROBLEM_WRONG_PASSWORD`. Other failure codes include `NW_PROBLEM_LOCKED`,
/// `NW_PROBLEM_NOT_FOUND` (no such passkey for this website), and `NW_PROBLEM_NETWORK`.
///
/// Returns null on failure (writing the error code to `problem` if non-null). Free the result
/// with `nw_passkey_assertion_free`.
///
/// # Safety
///
/// `filler` must be null or valid; `rp_id` and `password` must be null or NUL-terminated UTF-8
/// strings; `credential_id` and `client_data_hash` must be null or point to as many readable
/// bytes as their lengths say; `problem` must be null or point to writable storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_filler_passkey_assert(
    filler: *const NwFiller,
    rp_id: *const c_char,
    credential_id: *const u8,
    credential_id_length: usize,
    client_data_hash: *const u8,
    client_data_hash_length: usize,
    password: *const c_char,
    problem: *mut NwProblem,
) -> *mut NwPasskeyAssertion {
    let (assertion, why) = guard((ptr::null_mut(), NwProblem::Internal), || {
        // SAFETY: the caller promises each is null or valid.
        let (Some(filler), Some(rp_id), Some(credential_id), Some(client_data_hash)) = (
            unsafe { filler.as_ref() },
            unsafe { str_from(rp_id) },
            unsafe { bytes_from(credential_id, credential_id_length) },
            unsafe { bytes_from(client_data_hash, client_data_hash_length) },
        ) else {
            return (ptr::null_mut(), NwProblem::InvalidInput);
        };
        // SAFETY: the caller promises `password` is null or a NUL-terminated string.
        let password = unsafe { str_from(password) };
        let asked = PasskeyAsked {
            rp_id: rp_id.to_owned(),
            credential_id: to_base64url(credential_id),
            client_data_hash: to_base64url(client_data_hash),
        };
        match filler.client().passkey_assert(&asked, password) {
            Ok(assertion) => {
                let assertion = NwPasskeyAssertion {
                    item: text(&assertion.id),
                    credential_id: decoded(&assertion.credential_id),
                    authenticator_data: decoded(&assertion.authenticator_data),
                    signature: decoded(&assertion.signature),
                    user_handle: assertion.user_handle.as_deref().map(decoded),
                };
                (Box::into_raw(Box::new(assertion)), NwProblem::None)
            }
            Err(why) => (ptr::null_mut(), unanswered(why)),
        }
    });
    if !problem.is_null() {
        // SAFETY: the caller promises `problem` is null or writable.
        unsafe { problem.write(why) };
    }
    assertion
}

/// Returns the vault item ID of the login whose passkey signed, or null if `assertion` is null.
/// Valid until `nw_passkey_assertion_free`.
///
/// # Safety
///
/// `assertion` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_passkey_assertion_item(
    assertion: *const NwPasskeyAssertion,
) -> *const c_char {
    // SAFETY: the caller promises `assertion` is null or valid.
    unsafe { assertion.as_ref() }.map_or(ptr::null(), |it| it.item.as_ptr())
}

/// Returns the credential ID of the passkey that signed and writes its length in bytes to
/// `length`, or returns null (and writes zero) if `assertion` is null. Valid until
/// `nw_passkey_assertion_free`.
///
/// # Safety
///
/// `assertion` must be null or valid; `length` must be null or point to writable storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_passkey_assertion_credential_id(
    assertion: *const NwPasskeyAssertion,
    length: *mut usize,
) -> *const u8 {
    // SAFETY: the caller promises `assertion` is null or valid and `length` null or writable.
    match unsafe { assertion.as_ref() } {
        Some(assertion) => unsafe { given(&assertion.credential_id, length) },
        None => unsafe { none(length) },
    }
}

/// Returns the authenticator data that was signed and writes its length in bytes to `length`,
/// or returns null (and writes zero) if `assertion` is null. Valid until
/// `nw_passkey_assertion_free`.
///
/// # Safety
///
/// `assertion` must be null or valid; `length` must be null or point to writable storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_passkey_assertion_authenticator_data(
    assertion: *const NwPasskeyAssertion,
    length: *mut usize,
) -> *const u8 {
    // SAFETY: the caller promises `assertion` is null or valid and `length` null or writable.
    match unsafe { assertion.as_ref() } {
        Some(assertion) => unsafe { given(&assertion.authenticator_data, length) },
        None => unsafe { none(length) },
    }
}

/// Returns the signature (ECDSA with SHA-256 on P-256, in ASN.1 DER) over the authenticator
/// data and the hash of the client data, and writes its length in bytes to `length`. Returns
/// null (and writes zero) if `assertion` is null. Valid until `nw_passkey_assertion_free`.
///
/// # Safety
///
/// `assertion` must be null or valid; `length` must be null or point to writable storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_passkey_assertion_signature(
    assertion: *const NwPasskeyAssertion,
    length: *mut usize,
) -> *const u8 {
    // SAFETY: the caller promises `assertion` is null or valid and `length` null or writable.
    match unsafe { assertion.as_ref() } {
        Some(assertion) => unsafe { given(&assertion.signature, length) },
        None => unsafe { none(length) },
    }
}

/// Returns the user handle (the website's identifier for the account) and writes its length in
/// bytes to `length`. Returns null (and writes zero) if the passkey has none or `assertion` is
/// null. Valid until `nw_passkey_assertion_free`.
///
/// # Safety
///
/// `assertion` must be null or valid; `length` must be null or point to writable storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_passkey_assertion_user_handle(
    assertion: *const NwPasskeyAssertion,
    length: *mut usize,
) -> *const u8 {
    // SAFETY: the caller promises `assertion` is null or valid and `length` null or writable.
    match unsafe { assertion.as_ref() }.and_then(|it| it.user_handle.as_ref()) {
        Some(user_handle) => unsafe { given(user_handle, length) },
        None => unsafe { none(length) },
    }
}

/// Frees an `NwPasskeyAssertion` returned by `nw_filler_passkey_assert`. Null is ignored.
///
/// # Safety
///
/// `assertion` must be null or an unfreed pointer returned by `nw_filler_passkey_assert`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_passkey_assertion_free(assertion: *mut NwPasskeyAssertion) {
    if !assertion.is_null() {
        // SAFETY: the caller promises it came from `nw_filler_passkey_assert`.
        drop(unsafe { Box::from_raw(assertion) });
    }
}

// ---------------------------------------------------------------------------------------------
// AutoFill client side: creating a passkey
// ---------------------------------------------------------------------------------------------

/// Queries the logins a new passkey for the website `rp_id` (its relying party ID) could be
/// kept in, sorted by name: the logins for that website, or matching `search` across the entire
/// vault when `search` is non-empty. A login that already holds a passkey is never among them,
/// since a login keeps one.
///
/// Returns null if the vault is locked, unreachable, or cannot be written by this client (see
/// `nw_filler_message`). Read the result with the `nw_fill_candidates_*` accessors and free it
/// with `nw_fill_candidates_free`.
///
/// # Safety
///
/// `filler` must be null or valid; `rp_id` and `search` must be null or NUL-terminated UTF-8
/// strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_filler_passkey_homes(
    filler: *const NwFiller,
    rp_id: *const c_char,
    search: *const c_char,
) -> *mut NwFillCandidates {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises both are null or valid.
        let (Some(filler), Some(rp_id)) = (unsafe { filler.as_ref() }, unsafe { str_from(rp_id) })
        else {
            return ptr::null_mut();
        };
        // SAFETY: the caller promises `search` is null or a NUL-terminated string.
        let search = unsafe { str_from(search) }.unwrap_or_default();
        match filler.client().passkey_homes(rp_id, search) {
            Ok(homes) => Box::into_raw(Box::new(NwFillCandidates::of(homes))),
            Err(_) => ptr::null_mut(),
        }
    })
}

/// A request to create a passkey, for `nw_filler_passkey_create`. Build one with
/// `nw_new_passkey` and the `nw_new_passkey_*` functions.
pub struct NwNewPasskey {
    new: NewPasskey,
}

/// Starts a request to create a passkey for the account `user_name` at the website `rp_id` (its
/// relying party ID), whose identifier for the account (the user handle) is the
/// `user_handle_length` bytes at `user_handle`, for client data that hashes (SHA-256) to the
/// `client_data_hash_length` bytes at `client_data_hash`.
///
/// Returns null if `rp_id`, `user_handle`, or `client_data_hash` is null or `rp_id` is invalid
/// UTF-8. Free the result with `nw_new_passkey_free`.
///
/// # Safety
///
/// `rp_id` and `user_name` must be null or NUL-terminated UTF-8 strings; `user_handle` and
/// `client_data_hash` must be null or point to as many readable bytes as their lengths say.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_new_passkey(
    rp_id: *const c_char,
    user_name: *const c_char,
    user_handle: *const u8,
    user_handle_length: usize,
    client_data_hash: *const u8,
    client_data_hash_length: usize,
) -> *mut NwNewPasskey {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises each is null or valid.
        let (Some(rp_id), Some(user_handle), Some(client_data_hash)) = (
            unsafe { str_from(rp_id) },
            unsafe { bytes_from(user_handle, user_handle_length) },
            unsafe { bytes_from(client_data_hash, client_data_hash_length) },
        ) else {
            return ptr::null_mut();
        };
        // SAFETY: the caller promises `user_name` is null or a NUL-terminated string.
        let user_name = unsafe { str_from(user_name) }.unwrap_or_default();
        let new = NewPasskey {
            rp_id: rp_id.to_owned(),
            rp_name: None,
            user_handle: to_base64url(user_handle),
            user_name: user_name.to_owned(),
            user_display_name: None,
            client_data_hash: to_base64url(client_data_hash),
            algorithms: Vec::new(),
            excluded: Vec::new(),
            home: None,
        };
        Box::into_raw(Box::new(NwNewPasskey { new }))
    })
}

/// Sets the website's name for itself and the account's display name, when the system gives
/// them. Either may be null to leave it unset.
///
/// # Safety
///
/// `new_passkey` must be null or valid, with no concurrent calls on it; `rp_name` and
/// `user_display_name` must be null or NUL-terminated UTF-8 strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_new_passkey_name(
    new_passkey: *mut NwNewPasskey,
    rp_name: *const c_char,
    user_display_name: *const c_char,
) {
    guard((), || {
        // SAFETY: the caller promises `new_passkey` is null or valid.
        let Some(new_passkey) = (unsafe { new_passkey.as_mut() }) else {
            return;
        };
        // SAFETY: the caller promises both are null or NUL-terminated strings.
        let (rp_name, display_name) = (unsafe { str_from(rp_name) }, unsafe {
            str_from(user_display_name)
        });
        if let Some(rp_name) = rp_name {
            new_passkey.new.rp_name = Some(rp_name.to_owned());
        }
        if let Some(display_name) = display_name {
            new_passkey.new.user_display_name = Some(display_name.to_owned());
        }
    });
}

/// Adds a COSE algorithm identifier the website accepts for the new passkey's key. A request
/// that names none accepts any; one that names some must name ES256 (-7), the only kind of key
/// made here, or `nw_filler_passkey_create` fails with `NW_PROBLEM_UNSUPPORTED`.
///
/// # Safety
///
/// `new_passkey` must be null or valid, with no concurrent calls on it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_new_passkey_accept(new_passkey: *mut NwNewPasskey, algorithm: i64) {
    guard((), || {
        // SAFETY: the caller promises `new_passkey` is null or valid.
        if let Some(new_passkey) = unsafe { new_passkey.as_mut() } {
            new_passkey.new.algorithms.push(algorithm);
        }
    });
}

/// Adds the credential ID of a passkey the website says the account already has (the `length`
/// bytes at `credential_id`). If the vault holds one of these, no second passkey is made.
///
/// # Safety
///
/// `new_passkey` must be null or valid, with no concurrent calls on it; `credential_id` must be
/// null or point to `length` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_new_passkey_exclude(
    new_passkey: *mut NwNewPasskey,
    credential_id: *const u8,
    length: usize,
) {
    guard((), || {
        // SAFETY: the caller promises both are null or valid.
        let (Some(new_passkey), Some(credential_id)) = (unsafe { new_passkey.as_mut() }, unsafe {
            bytes_from(credential_id, length)
        }) else {
            return;
        };
        new_passkey.new.excluded.push(to_base64url(credential_id));
    });
}

/// Frees an `NwNewPasskey` returned by `nw_new_passkey`. Null is ignored.
///
/// # Safety
///
/// `new_passkey` must be null or an unfreed pointer returned by `nw_new_passkey`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_new_passkey_free(new_passkey: *mut NwNewPasskey) {
    if !new_passkey.is_null() {
        // SAFETY: the caller promises it came from `nw_new_passkey`.
        drop(unsafe { Box::from_raw(new_passkey) });
    }
}

/// A newly created passkey, returned by `nw_filler_passkey_create`: what the system's WebAuthn
/// client hands to the website to register it. It holds no secret.
pub struct NwPasskeyCreated {
    item: CString,
    credential_id: Vec<u8>,
    attestation_object: Vec<u8>,
}

/// Creates the passkey `new_passkey` describes and saves it: in the login with the vault item
/// ID `home` (one of `nw_filler_passkey_homes`), or with `home` null, in a new login named after
/// the website. Blocks while the main app saves it on the server, and succeeds only once it is
/// stored, so that a website is never told of a passkey the vault does not hold.
///
/// Ask the user before calling this. If `home` requires a master password reprompt, `password`
/// must be provided; omitting it sets `problem` to `NW_PROBLEM_PASSWORD_REQUIRED` and a wrong
/// password sets `NW_PROBLEM_WRONG_PASSWORD`. `NW_PROBLEM_INVALID_INPUT` means the vault already
/// holds one of the passkeys the request excludes, or `home` already holds a passkey;
/// `NW_PROBLEM_UNSUPPORTED` that the website accepts no key of the kind made here or the vault
/// cannot be written by this client. `nw_filler_message` says which.
///
/// Returns null on failure (writing the error code to `problem` if non-null). Free the result
/// with `nw_passkey_created_free`.
///
/// # Safety
///
/// `filler` and `new_passkey` must be null or valid; `home` and `password` must be null or
/// NUL-terminated UTF-8 strings; `problem` must be null or point to writable storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_filler_passkey_create(
    filler: *const NwFiller,
    new_passkey: *const NwNewPasskey,
    home: *const c_char,
    password: *const c_char,
    problem: *mut NwProblem,
) -> *mut NwPasskeyCreated {
    let (created, why) = guard((ptr::null_mut(), NwProblem::Internal), || {
        // SAFETY: the caller promises both are null or valid.
        let (Some(filler), Some(new_passkey)) =
            (unsafe { filler.as_ref() }, unsafe { new_passkey.as_ref() })
        else {
            return (ptr::null_mut(), NwProblem::InvalidInput);
        };
        // SAFETY: the caller promises both are null or NUL-terminated strings.
        let (home, password) = (unsafe { str_from(home) }, unsafe { str_from(password) });
        let new = NewPasskey {
            home: home.map(str::to_owned),
            ..new_passkey.new.clone()
        };
        match filler.client().passkey_create(&new, password) {
            Ok(created) => {
                let created = NwPasskeyCreated {
                    item: text(&created.id),
                    credential_id: decoded(&created.credential_id),
                    attestation_object: decoded(&created.attestation_object),
                };
                (Box::into_raw(Box::new(created)), NwProblem::None)
            }
            Err(why) => (ptr::null_mut(), unanswered(why)),
        }
    });
    if !problem.is_null() {
        // SAFETY: the caller promises `problem` is null or writable.
        unsafe { problem.write(why) };
    }
    created
}

/// Returns the vault item ID of the login the passkey was saved in, or null if `created` is
/// null. Valid until `nw_passkey_created_free`.
///
/// # Safety
///
/// `created` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_passkey_created_item(
    created: *const NwPasskeyCreated,
) -> *const c_char {
    // SAFETY: the caller promises `created` is null or valid.
    unsafe { created.as_ref() }.map_or(ptr::null(), |it| it.item.as_ptr())
}

/// Returns the credential ID of the new passkey and writes its length in bytes to `length`, or
/// returns null (and writes zero) if `created` is null. Valid until `nw_passkey_created_free`.
///
/// # Safety
///
/// `created` must be null or valid; `length` must be null or point to writable storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_passkey_created_credential_id(
    created: *const NwPasskeyCreated,
    length: *mut usize,
) -> *const u8 {
    // SAFETY: the caller promises `created` is null or valid and `length` null or writable.
    match unsafe { created.as_ref() } {
        Some(created) => unsafe { given(&created.credential_id, length) },
        None => unsafe { none(length) },
    }
}

/// Returns the attestation object of the new passkey (its authenticator data, with the public
/// key, and no attestation statement) and writes its length in bytes to `length`. Returns null
/// (and writes zero) if `created` is null. Valid until `nw_passkey_created_free`.
///
/// # Safety
///
/// `created` must be null or valid; `length` must be null or point to writable storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_passkey_created_attestation_object(
    created: *const NwPasskeyCreated,
    length: *mut usize,
) -> *const u8 {
    // SAFETY: the caller promises `created` is null or valid and `length` null or writable.
    match unsafe { created.as_ref() } {
        Some(created) => unsafe { given(&created.attestation_object, length) },
        None => unsafe { none(length) },
    }
}

/// Frees an `NwPasskeyCreated` returned by `nw_filler_passkey_create`. Null is ignored.
///
/// # Safety
///
/// `created` must be null or an unfreed pointer returned by `nw_filler_passkey_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_passkey_created_free(created: *mut NwPasskeyCreated) {
    if !created.is_null() {
        // SAFETY: the caller promises it came from `nw_filler_passkey_create`.
        drop(unsafe { Box::from_raw(created) });
    }
}
