//! Draft editor accessors: snapshotting the active draft, freeing it, and reading its fields.

use std::{ffi::c_char, ptr};

use nw_core::{Control, DraftField, DraftPart, Makes};
use zeroize::Zeroize;

use super::{
    NwApp, NwControl, NwDraft, NwDraftPart, NwFieldGroup, NwFieldRole, NwItemKind, NwMakes,
    NwUriMatch, SecretText, addable_role, app_of, field_group, field_role, guard, kind_number,
    matching_number, optional, read_draft, text,
};

/// Returns a snapshot of the item currently open in the editor, or null if the editor is closed.
/// Because the draft contains secrets, read its fields to populate the editor and free it
/// promptly with `nw_draft_free`.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft(app: *const NwApp) -> *mut NwDraft {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises `app` is null or valid.
        let Some(draft) = unsafe { app_of(app) }.and_then(|app| app.draft()) else {
            return ptr::null_mut();
        };
        Box::into_raw(Box::new(NwDraft {
            name: text(&draft.name),
            folder: draft.folder.as_deref().map(text),
            fields: draft
                .fields
                .iter()
                .map(|field| (text(&field.label), SecretText::from(field.value.clone())))
                .collect(),
            choices: draft
                .fields
                .iter()
                .map(|field| field.choices.iter().map(|choice| text(choice)).collect())
                .collect(),
            folders: draft.folders.iter().map(|folder| text(folder)).collect(),
            groups: draft.groups(),
            draft,
        }))
    })
}

/// Frees a draft returned by `nw_app_draft`, invalidating all strings borrowed from it. Null is
/// ignored. Field values (including secrets) are zeroed before memory is released.
///
/// # Safety
///
/// `draft` must be null or an unfreed pointer returned by `nw_app_draft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_free(draft: *mut NwDraft) {
    guard((), || {
        if !draft.is_null() {
            // SAFETY: the caller promises the pointer came from `nw_app_draft`.
            let mut draft = unsafe { Box::from_raw(draft) };
            for field in &mut draft.draft.fields {
                field.value.zeroize();
            }
        }
    });
}

/// Returns the item kind of the draft.
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_kind(draft: *const NwDraft) -> NwItemKind {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, NwItemKind::Other, |draft| {
            kind_number(draft.draft.kind, draft.draft.send)
        })
    }
}

/// Returns the draft item's name, or null if `draft` is null.
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_name(draft: *const NwDraft) -> *const c_char {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe { read_draft(draft, ptr::null(), |draft| draft.name.as_ptr()) }
}

/// Returns the draft item's folder name, or null if unfiled.
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_folder(draft: *const NwDraft) -> *const c_char {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe { read_draft(draft, ptr::null(), |draft| optional(&draft.folder)) }
}

/// Returns whether the draft item is marked as a favorite.
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_favorite(draft: *const NwDraft) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe { read_draft(draft, false, |draft| draft.draft.favorite) }
}

/// Returns whether the draft item requires a master password reprompt.
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_reprompt(draft: *const NwDraft) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe { read_draft(draft, false, |draft| draft.draft.reprompt) }
}

/// Returns the number of folders available to assign in the editor.
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_folder_count(draft: *const NwDraft) -> usize {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe { read_draft(draft, 0, |draft| draft.folders.len()) }
}

/// Returns the available folder name at `index`, or null if out of range.
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_folder_name(
    draft: *const NwDraft,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, ptr::null(), |draft| {
            draft
                .folders
                .get(index)
                .map_or(ptr::null(), |folder| folder.as_ptr())
        })
    }
}

/// Returns whether a new field of `role` (`NwFieldRole` discriminant) can be added to the draft.
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_can_add(draft: *const NwDraft, role: u32) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, false, |draft| {
            addable_role(role).is_some_and(|role| draft.draft.can_add(role))
        })
    }
}

/// Returns the total number of fields in the draft in display order, including empty editable
/// fields.
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_count(draft: *const NwDraft) -> usize {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe { read_draft(draft, 0, |draft| draft.fields.len()) }
}

/// Returns the semantic role of the draft field at `index`. For `NW_FIELD_ROLE_TOTP`, the field
/// value is the authenticator secret key or `otpauth://` URI, not a generated code.
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_role(draft: *const NwDraft, index: usize) -> NwFieldRole {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, NwFieldRole::Custom, |draft| {
            draft
                .draft
                .fields
                .get(index)
                .map_or(NwFieldRole::Custom, |field| field_role(field.role))
        })
    }
}

/// Returns the custom label of the draft field at `index`, an empty string for built-in fields,
/// or null if out of range.
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_label(
    draft: *const NwDraft,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, ptr::null(), |draft| {
            draft
                .fields
                .get(index)
                .map_or(ptr::null(), |(label, _)| label.as_ptr())
        })
    }
}

/// Returns the current value of the draft field at `index` (including secrets), or null if out
/// of range.
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_value(
    draft: *const NwDraft,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, ptr::null(), |draft| {
            draft
                .fields
                .get(index)
                .map_or(ptr::null(), |(_, value)| value.as_ptr())
        })
    }
}

/// Returns whether the draft field at `index` should mask input while editing.
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_concealed(draft: *const NwDraft, index: usize) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, false, |draft| {
            draft
                .draft
                .fields
                .get(index)
                .is_some_and(|field| field.concealed)
        })
    }
}

/// Returns whether the draft field at `index` can be removed via `nw_app_draft_remove_field`
/// (true for URI and custom fields; built-in fields can only be cleared).
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_can_remove(draft: *const NwDraft, index: usize) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe { read_draft(draft, false, |draft| draft.draft.can_remove(index)) }
}

/// Returns the URI match rule for a `NW_FIELD_ROLE_URI` draft field, or `NW_URI_MATCH_DEFAULT`
/// otherwise.
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_matching(
    draft: *const NwDraft,
    index: usize,
) -> NwUriMatch {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, NwUriMatch::Default, |draft| {
            draft
                .draft
                .fields
                .get(index)
                .map_or(NwUriMatch::Default, |field| matching_number(field.matching))
        })
    }
}

/// Returns the number of allowed choices for an enumerated draft field (such as card brand,
/// expiration month, or identity title), or 0 for free-text fields. Pass the selected choice to
/// `nw_app_draft_set_value`.
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_choice_count(draft: *const NwDraft, index: usize) -> usize {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, 0, |draft| {
            draft.choices.get(index).map_or(0, Vec::len)
        })
    }
}

/// Returns the allowed choice value at `choice` for the draft field at `index`, or null if out
/// of range.
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_choice(
    draft: *const NwDraft,
    index: usize,
    choice: usize,
) -> *const c_char {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, ptr::null(), |draft| {
            draft
                .choices
                .get(index)
                .and_then(|choices| choices.get(choice))
                .map_or(ptr::null(), |choice| choice.as_ptr())
        })
    }
}

/// Returns whether the draft field at `index` is read-only because it is derived from another
/// field (such as an SSH public key and fingerprint derived from the private key).
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_fixed(draft: *const NwDraft, index: usize) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, false, |draft| {
            draft
                .draft
                .fields
                .get(index)
                .is_some_and(|field| field.fixed)
        })
    }
}

/// Returns the number of field groups to display in the editor, in order. A group may contain
/// zero fields when empty if it allows adding fields (such as Websites or Custom Fields).
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_group_count(draft: *const NwDraft) -> usize {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe { read_draft(draft, 0, |draft| draft.groups.len()) }
}

/// Returns the section heading for editor `group`.
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_group(draft: *const NwDraft, group: usize) -> NwFieldGroup {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, NwFieldGroup::Main, |draft| {
            draft
                .groups
                .get(group)
                .map_or(NwFieldGroup::Main, |found| field_group(found.group))
        })
    }
}

/// Returns the number of fields in editor `group`.
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_group_field_count(draft: *const NwDraft, group: usize) -> usize {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, 0, |draft| {
            draft
                .groups
                .get(group)
                .map_or(0, |found| found.fields.len())
        })
    }
}

/// Returns the draft field index (for `nw_draft_field_*` accessors) of the `index`-th field in
/// editor `group`, or `SIZE_MAX` if out of range.
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_group_field(
    draft: *const NwDraft,
    group: usize,
    index: usize,
) -> usize {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, usize::MAX, |draft| {
            draft
                .groups
                .get(group)
                .and_then(|found| found.fields.get(index))
                .copied()
                .unwrap_or(usize::MAX)
        })
    }
}

/// Returns whether fields can be added to and removed from editor `group`.
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_group_adds(draft: *const NwDraft, group: usize) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, false, |draft| {
            draft
                .groups
                .get(group)
                .is_some_and(|found| !found.adds.is_empty())
        })
    }
}

/// Returns the number of field roles that can be added to editor `group`.
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_group_add_count(draft: *const NwDraft, group: usize) -> usize {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, 0, |draft| {
            draft.groups.get(group).map_or(0, |found| found.adds.len())
        })
    }
}

/// Returns the addable `NwFieldRole` at `index` for editor `group` (in display order), to pass
/// to `nw_app_draft_add_field`. Returns `NW_FIELD_ROLE_CUSTOM` if out of range.
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_group_add(
    draft: *const NwDraft,
    group: usize,
    index: usize,
) -> NwFieldRole {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, NwFieldRole::Custom, |draft| {
            draft
                .groups
                .get(group)
                .and_then(|found| found.adds.get(index))
                .map_or(NwFieldRole::Custom, |role| field_role(*role))
        })
    }
}

/// Returns the generator action available for the draft field at `index` (such as generating a
/// password or SSH key pair), or `NW_MAKES_NOTHING`.
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_makes(draft: *const NwDraft, index: usize) -> NwMakes {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, NwMakes::Nothing, |draft| {
            match draft.draft.fields.get(index).and_then(DraftField::makes) {
                Some(Makes::Password) => NwMakes::Password,
                Some(Makes::SshKey) => NwMakes::SshKey,
                None => NwMakes::Nothing,
            }
        })
    }
}

/// Returns whether the value of the draft field at `index` can be read from a QR code on the
/// screen with `nw_app_draft_scan_totp`, which is so for a login's authenticator key. A shell
/// that can capture an area of the screen offers to scan beside such a field.
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_scans(draft: *const NwDraft, index: usize) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, false, |draft| {
            draft.draft.fields.get(index).is_some_and(DraftField::scans)
        })
    }
}

/// Returns whether the draft field at `index` should display a URI match-rule selector
/// (`nw_app_draft_set_matching`).
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_chooses_matching(
    draft: *const NwDraft,
    index: usize,
) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, false, |draft| {
            draft
                .draft
                .fields
                .get(index)
                .is_some_and(DraftField::chooses_matching)
        })
    }
}

/// Returns the input control type (`NwControl`) to render for the draft field at `index`.
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_control(draft: *const NwDraft, index: usize) -> NwControl {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, NwControl::Text, |draft| {
            match draft.draft.fields.get(index).map(DraftField::control) {
                Some(Control::Secret) => NwControl::Secret,
                Some(Control::Lines) => NwControl::Lines,
                Some(Control::SecretLines) => NwControl::SecretLines,
                Some(Control::Choice) => NwControl::Choice,
                Some(Control::YesOrNo) => NwControl::YesOrNo,
                Some(Control::File) => NwControl::File,
                Some(Control::Shown) => NwControl::Shown,
                Some(Control::Text) | None => NwControl::Text,
            }
        })
    }
}

/// Returns the section group heading for the draft field at `index`.
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_group(draft: *const NwDraft, index: usize) -> NwFieldGroup {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, NwFieldGroup::Main, |draft| {
            draft
                .draft
                .fields
                .get(index)
                .map_or(NwFieldGroup::Main, |field| field_group(field.role.group()))
        })
    }
}

/// Returns whether an enumerated draft field requires a non-empty selection. When false, the UI
/// should also offer a "None" / empty choice.
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_required(draft: *const NwDraft, index: usize) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, false, |draft| {
            draft
                .draft
                .fields
                .get(index)
                .is_some_and(|field| field.required)
        })
    }
}

/// Returns whether the draft field at `index` has an editable custom label (true for user-added
/// custom fields).
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_named(draft: *const NwDraft, index: usize) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, false, |draft| {
            draft.draft.fields.get(index).is_some_and(DraftField::named)
        })
    }
}

/// Returns whether the user can toggle concealment on the draft field at `index` via
/// `nw_app_draft_set_concealed` (true for custom text fields and Send text).
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_conceals(draft: *const NwDraft, index: usize) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, false, |draft| {
            draft
                .draft
                .fields
                .get(index)
                .is_some_and(DraftField::conceals)
        })
    }
}

/// Returns whether the draft field at `index` should use a monospace font while editing.
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_fixed_width(draft: *const NwDraft, index: usize) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, false, |draft| {
            draft
                .draft
                .fields
                .get(index)
                .is_some_and(|field| field.role.fixed_width())
        })
    }
}

/// Returns whether the draft supports the metadata option identified by `part` (`NwDraftPart`
/// discriminant). Vault items have Folder, Favorite, and Reprompt; Sends have none.
///
/// # Safety
///
/// `draft` must be null or a valid, unfreed `NwDraft`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_has(draft: *const NwDraft, part: u32) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, false, |draft| {
            let part = if part == NwDraftPart::Folder as u32 {
                DraftPart::Folder
            } else if part == NwDraftPart::Favorite as u32 {
                DraftPart::Favorite
            } else if part == NwDraftPart::Reprompt as u32 {
                DraftPart::Reprompt
            } else {
                return false;
            };
            draft.draft.has(part)
        })
    }
}
