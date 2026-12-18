//! Vault mutation commands: item actions and draft editor updates.

use std::ffi::c_char;

use nw_core::{Picture, SendKind};

use super::{
    NwApp, NwItemKind, NwPicture, addable_role, app_of, bytes_from, guard, kind_of, matching_of,
    str_from, with_app,
};

/// Marks or unmarks the selected item as a favorite.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_set_favorite(app: *const NwApp, favorite: bool) {
    with_app(app, |app| app.set_favorite(favorite));
}

/// Moves the selected item to the trash. If the item requires a master password reprompt, the
/// shell must call `nw_app_ready_for` with `NW_WANTED_TRASH` first; calling this directly without
/// verification sets a problem and leaves the item unchanged.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_trash_selected(app: *const NwApp) {
    with_app(app, |app| app.trash_selected());
}

/// Restores the selected item from the trash.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_restore_selected(app: *const NwApp) {
    with_app(app, |app| app.restore_selected());
}

/// Prompts for confirmation to permanently delete the selected item or Send.
///
/// This does not delete immediately: `nw_snapshot_confirm` transitions to
/// `NW_CONFIRM_DELETE_ITEM` (or `NW_CONFIRM_DELETE_SEND` for a Send), and confirming via
/// `nw_app_answer_confirm` performs the deletion. Only trashed items and Sends can be deleted;
/// otherwise this sets a problem without prompting. If the item requires a master password
/// reprompt, call `nw_app_ready_for` with `NW_WANTED_DELETE` first.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_delete_selected(app: *const NwApp) {
    with_app(app, |app| app.delete_selected());
}

/// Opens the editor to create a new item of `kind` (any `NwItemKind` value other than
/// `NW_ITEM_KIND_OTHER`; invalid values are ignored).
///
/// The new item inherits the active folder or favorite scope when applicable. If the current
/// scope is Trash or a different item kind, the scope switches to All. New SSH key items are
/// pre-populated with a freshly generated key pair.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_new_item(app: *const NwApp, kind: u32) {
    with_app(app, |app| {
        if let Some(kind) = kind_of(kind) {
            app.new_item(kind);
        }
    });
}

/// Opens the editor for the selected item.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_edit_selected(app: *const NwApp) {
    with_app(app, |app| app.edit_selected());
}

/// Starts saving the active draft to the server. On success, the editor closes and the saved
/// item becomes selected. On failure, the editor stays open and the snapshot reports the problem.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_save(app: *const NwApp) {
    with_app(app, |app| app.save());
}

/// Closes the editor. If there are unsaved changes, `nw_snapshot_confirm` transitions to
/// `NW_CONFIRM_DISCARD_EDITS` and confirming with `nw_app_answer_confirm` discards them. If
/// nothing has changed, the editor closes immediately.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_cancel_edit(app: *const NwApp) {
    with_app(app, |app| app.cancel_edit());
}

/// Sets the name of the item in the active draft.
///
/// # Safety
///
/// `app` must be null or valid; `name` must be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_set_name(app: *const NwApp, name: *const c_char) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        if let Some(app) = unsafe { app_of(app) } {
            // SAFETY: as above.
            app.set_draft_name(unsafe { str_from(name) }.unwrap_or_default());
        }
    });
}

/// Sets the value of a draft field by its index in the draft.
///
/// # Safety
///
/// `app` must be null or valid; `value` must be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_set_value(
    app: *const NwApp,
    field: usize,
    value: *const c_char,
) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        if let Some(app) = unsafe { app_of(app) } {
            // SAFETY: as above.
            app.set_draft_value(field, unsafe { str_from(value) }.unwrap_or_default());
        }
    });
}

/// Sets the label of a custom field in the active draft. Non-custom fields ignore this call.
///
/// # Safety
///
/// `app` must be null or valid; `label` must be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_set_label(
    app: *const NwApp,
    field: usize,
    label: *const c_char,
) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        if let Some(app) = unsafe { app_of(app) } {
            // SAFETY: as above.
            app.set_draft_label(field, unsafe { str_from(label) }.unwrap_or_default());
        }
    });
}

/// Sets whether a custom field or Send text field in the active draft is concealed. Because this
/// changes the editor control type, `nw_snapshot_draft_revision` increments.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_set_concealed(
    app: *const NwApp,
    field: usize,
    concealed: bool,
) {
    with_app(app, |app| app.set_draft_concealed(field, concealed));
}

/// Opens the editor to create a new Send. `kind` must be `NW_ITEM_KIND_TEXT_SEND` or
/// `NW_ITEM_KIND_FILE_SEND`; other values are ignored. Switches the active scope to Sends.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_new_send(app: *const NwApp, kind: u32) {
    with_app(app, |app| {
        if kind == NwItemKind::TextSend as u32 {
            app.new_send(SendKind::Text);
        } else if kind == NwItemKind::FileSend as u32 {
            app.new_send(SendKind::File);
        }
    });
}

/// Removes password protection from the selected Send so anyone with the link can open it.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_remove_send_password(app: *const NwApp) {
    with_app(app, |app| app.remove_send_password());
}

/// Sets whether the draft item requires a master password reprompt before revealing or editing
/// secrets.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_set_reprompt(app: *const NwApp, reprompt: bool) {
    with_app(app, |app| app.set_draft_reprompt(reprompt));
}

/// Sets the URI match rule for a login URI field in the active draft. `matching` must be a valid
/// `NwUriMatch` discriminant; invalid values and non-URI fields are ignored.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_set_matching(app: *const NwApp, field: usize, matching: u32) {
    with_app(app, |app| {
        if let Some(matching) = matching_of(matching) {
            app.set_draft_matching(field, matching);
        }
    });
}

/// Replaces the key pair in an SSH key draft with a newly generated one. Increments
/// `nw_snapshot_draft_revision` so the shell refreshes the draft fields.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_generate_ssh_key(app: *const NwApp) {
    with_app(app, |app| app.generate_draft_ssh_key());
}

/// Appends an empty field of `role` after the last field of that kind in the active draft.
/// `role` must be a `NwFieldRole` for which `nw_draft_can_add` returns true; other values are
/// ignored.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_add_field(app: *const NwApp, role: u32) {
    with_app(app, |app| {
        if let Some(role) = addable_role(role) {
            app.add_draft_field(role);
        }
    });
}

/// Removes a field from the active draft if `nw_draft_field_can_remove` returns true. Subsequent
/// field indices shift down by one.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_remove_field(app: *const NwApp, field: usize) {
    with_app(app, |app| app.remove_draft_field(field));
}

/// Assigns the draft item to the folder named `folder` (which must be listed in the draft), or
/// removes it from any folder if `folder` is null.
///
/// # Safety
///
/// `app` must be null or valid; `folder` must be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_set_folder(app: *const NwApp, folder: *const c_char) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        if let Some(app) = unsafe { app_of(app) } {
            // SAFETY: as above.
            app.set_draft_folder(unsafe { str_from(folder) });
        }
    });
}

/// Sets whether the draft item is marked as a favorite.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_set_favorite(app: *const NwApp, favorite: bool) {
    with_app(app, |app| app.set_draft_favorite(favorite));
}

/// Replaces the password in a login draft with a newly generated one. Increments
/// `nw_snapshot_draft_revision` so the shell refreshes the field value.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_generate_password(app: *const NwApp) {
    with_app(app, |app| app.generate_draft_password());
}

/// Reads an authenticator key from a QR code on the screen into the login draft, for the field
/// whose `nw_draft_field_scans` is true. A website that sets up two-step login shows the key as
/// a QR code; the shell lets the user select the area of the screen that shows it, captures
/// that area, and the core finds the code in it.
///
/// `picture` is the area as it looks without the shell's own windows, which may have been
/// covering the code. Its pixels are copied before this returns. A null picture, or one of no
/// size or with null pixels, stands for an area that could not be captured and is answered as
/// one that shows no code; a shell does not call this at all when the user selects nothing.
///
/// Like other commands this returns at once. The key arrives with a new
/// `nw_snapshot_draft_revision`; if there is none, `nw_snapshot_problem` becomes
/// `NW_PROBLEM_INVALID_INPUT` with the reason as its detail, and the draft stays as it was.
/// Ignored when no draft with such a field is open.
///
/// # Safety
///
/// `app` must be null or valid. `picture` must be null or point to a picture whose `pixels` are
/// null or point to as many readable bytes as `NwPicture` says are read.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_scan_totp(app: *const NwApp, picture: *const NwPicture) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        let Some(app) = (unsafe { app_of(app) }) else {
            return;
        };
        // SAFETY: as above.
        let picture = unsafe { picture.as_ref() }.and_then(|picture| {
            let (width, height, stride) = (picture.width, picture.height, picture.stride);
            let length = Picture::bytes_of(width, height, stride)?;
            // SAFETY: as above.
            let pixels = unsafe { bytes_from(picture.pixels, length) }?;
            Picture::from_bgra(pixels, width, height, stride)
        });
        app.scan_draft_totp(picture);
    });
}

/// Returns the configured clipboard auto-clear timeout in seconds, or 0 if secrets should not be
/// cleared automatically. Shells should clear copied secrets after this delay if the clipboard
/// still contains the copied value.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_clear_clipboard_seconds(app: *const NwApp) -> u32 {
    guard(0, || {
        // SAFETY: the caller promises `app` is null or valid.
        unsafe { app_of(app) }.map_or(0, |app| {
            u32::try_from(app.clear_clipboard_secs()).unwrap_or(u32::MAX)
        })
    })
}
