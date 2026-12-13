//! Reading the signed update list, for shells that update themselves.
//!
//! A mechanism only: `nw_update_list_read` authenticates the bytes of `update.json` and reports
//! what they offer. Scheduling checks, downloading, verifying the installer and running it are
//! the shell's. See `nw_core::update`.

use std::{ffi::CString, os::raw::c_char, ptr};

use nw_core::update::{Architecture, read_update_list};

use crate::{NwProblem, bytes_from, guard, problem_code, str_from, text};

/// Processor architecture whose installer an update list is read for.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwArchitecture {
    /// 64-bit x86 (x86_64 / AMD64).
    X64 = 0,
    /// 64-bit ARM (AArch64).
    Arm64 = 1,
}

/// An authentic update list, as read by `nw_update_list_read`. Free with `nw_update_list_free`.
pub struct NwUpdateList {
    version: CString,
    newer: bool,
    page: CString,
    notes: CString,
    installer_url: CString,
    installer_size: u64,
    installer_sha256: CString,
}

/// Authenticates the update list in `document` (the `length` bytes of `update.json`) against
/// `public_key` (the base64 Ed25519 public key built into the shell) and reads what it offers
/// for `architecture` (an `NwArchitecture`), compared with this library's version.
///
/// Returns null on failure, writing the reason to `problem` if non-null:
/// `NW_PROBLEM_INTERNAL` when the signature does not verify, `NW_PROBLEM_UNSUPPORTED` for a newer
/// list format or no installer for `architecture`, and `NW_PROBLEM_INVALID_INPUT` for anything
/// malformed. Nothing in the list is trusted unless this returns non-null.
///
/// # Safety
///
/// `document` must be null or point to `length` readable bytes; `public_key` must be null or a
/// NUL-terminated UTF-8 string; `problem` must be null or point to writable storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_update_list_read(
    document: *const u8,
    length: usize,
    public_key: *const c_char,
    architecture: u32,
    problem: *mut NwProblem,
) -> *mut NwUpdateList {
    let (list, why) = guard((ptr::null_mut(), NwProblem::Internal), || {
        // SAFETY: Caller guarantees both are null or valid.
        let (Some(document), Some(public_key)) =
            (unsafe { bytes_from(document, length) }, unsafe {
                str_from(public_key)
            })
        else {
            return (ptr::null_mut(), NwProblem::InvalidInput);
        };
        let architecture = match architecture {
            x if x == NwArchitecture::X64 as u32 => Architecture::X64,
            x if x == NwArchitecture::Arm64 as u32 => Architecture::Arm64,
            _ => return (ptr::null_mut(), NwProblem::InvalidInput),
        };
        match read_update_list(document, public_key, architecture) {
            Ok(list) => {
                let list = NwUpdateList {
                    version: text(&list.version),
                    newer: list.newer,
                    page: text(&list.page),
                    notes: text(&list.notes),
                    installer_url: text(&list.installer.url),
                    installer_size: list.installer.size,
                    installer_sha256: text(&list.installer.sha256),
                };
                (Box::into_raw(Box::new(list)), NwProblem::None)
            }
            Err(error) => (ptr::null_mut(), problem_code(error.code())),
        }
    });
    if !problem.is_null() {
        // SAFETY: Caller guarantees `problem` is null or writable.
        unsafe { problem.write(why) };
    }
    list
}

/// Returns whether the list's version is newer than this library's, and so worth offering.
/// False for null.
///
/// # Safety
///
/// `list` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_update_list_newer(list: *const NwUpdateList) -> bool {
    // SAFETY: Caller guarantees `list` is null or valid.
    unsafe { list.as_ref() }.is_some_and(|it| it.newer)
}

/// Returns the latest released version (three numbers), or null for null. Valid until
/// `nw_update_list_free`.
///
/// # Safety
///
/// `list` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_update_list_version(list: *const NwUpdateList) -> *const c_char {
    // SAFETY: Caller guarantees `list` is null or valid.
    unsafe { list.as_ref() }.map_or(ptr::null(), |it| it.version.as_ptr())
}

/// Returns the release's page (an `https://` address), or null for null. Valid until
/// `nw_update_list_free`.
///
/// # Safety
///
/// `list` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_update_list_page(list: *const NwUpdateList) -> *const c_char {
    // SAFETY: Caller guarantees `list` is null or valid.
    unsafe { list.as_ref() }.map_or(ptr::null(), |it| it.page.as_ptr())
}

/// Returns the release notes as Markdown (possibly empty), or null for null. Valid until
/// `nw_update_list_free`.
///
/// # Safety
///
/// `list` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_update_list_notes(list: *const NwUpdateList) -> *const c_char {
    // SAFETY: Caller guarantees `list` is null or valid.
    unsafe { list.as_ref() }.map_or(ptr::null(), |it| it.notes.as_ptr())
}

/// Returns the installer's download address (`https://`), or null for null. Valid until
/// `nw_update_list_free`.
///
/// # Safety
///
/// `list` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_update_list_installer_url(list: *const NwUpdateList) -> *const c_char {
    // SAFETY: Caller guarantees `list` is null or valid.
    unsafe { list.as_ref() }.map_or(ptr::null(), |it| it.installer_url.as_ptr())
}

/// Returns the installer's exact size in bytes, or 0 for null. A download of any other size
/// must be discarded.
///
/// # Safety
///
/// `list` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_update_list_installer_size(list: *const NwUpdateList) -> u64 {
    // SAFETY: Caller guarantees `list` is null or valid.
    unsafe { list.as_ref() }.map_or(0, |it| it.installer_size)
}

/// Returns the installer's SHA-256 as 64 lowercase hexadecimal digits, or null for null. A
/// download that hashes to anything else must be discarded, and the file that is run must be the
/// one that was hashed. Valid until `nw_update_list_free`.
///
/// # Safety
///
/// `list` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_update_list_installer_sha256(
    list: *const NwUpdateList,
) -> *const c_char {
    // SAFETY: Caller guarantees `list` is null or valid.
    unsafe { list.as_ref() }.map_or(ptr::null(), |it| it.installer_sha256.as_ptr())
}

/// Frees an `NwUpdateList` returned by `nw_update_list_read`. Null is ignored.
///
/// # Safety
///
/// `list` must be null or an unfreed pointer returned by `nw_update_list_read`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_update_list_free(list: *mut NwUpdateList) {
    if list.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `list` came from `nw_update_list_read`.
    drop(unsafe { Box::from_raw(list) });
}
