//! Selected item detail view, on-demand secret reveal, and master password reprompt handling.

use std::sync::Arc;

use super::{Activity, App, Asking, Command, draft::PROPERTIES, sends};
use crate::{
    autotype,
    error::{Error, Result},
    icons::icon_host,
    model::{AttachmentView, FieldKind, Item, ItemKind, UriMatch},
    send::SendKind,
    store::unix_now,
    totp,
};

#[cfg(doc)]
use super::{Problem, Row, View};

/// Semantic role of an item field. Shells use this to choose localized labels and formatting; only
/// custom fields carry a user-defined label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum FieldRole {
    Username,
    Password,
    /// Authenticator code. Revealing it returns the current TOTP code, not the underlying secret.
    Totp,
    Uri,
    Notes,
    CardholderName,
    CardBrand,
    CardNumber,
    CardExpiryMonth,
    CardExpiryYear,
    CardSecurityCode,
    IdentityTitle,
    IdentityFirstName,
    IdentityMiddleName,
    IdentityLastName,
    IdentityUsername,
    IdentityCompany,
    IdentitySsn,
    IdentityPassportNumber,
    IdentityLicenseNumber,
    IdentityEmail,
    IdentityPhone,
    IdentityAddress1,
    IdentityAddress2,
    IdentityAddress3,
    IdentityCity,
    IdentityState,
    IdentityPostalCode,
    IdentityCountry,
    SshPublicKey,
    SshFingerprint,
    SshPrivateKey,
    /// User-defined text or hidden field; its label is the field's name.
    Custom,
    /// User-defined boolean checkbox field (`"true"` or `"false"`).
    CustomBoolean,
    /// Text content of a Send. Concealed if created with hidden text enabled.
    SendText,
    /// File shared by a Send: filename when viewing, or local file path when creating a new Send.
    SendFile,
    /// Shareable URL for a Send. Always concealed; revealing it returns the link.
    SendLink,
    /// Deletion date of a Send. Displayed as Unix epoch seconds; edited as a relative duration in
    /// seconds (empty keeps the existing date).
    SendDeletion,
    /// Expiration date of a Send, formatted like [`FieldRole::SendDeletion`]. In the editor,
    /// `"never"` is also a valid option.
    SendExpiration,
    /// Number of times a Send has been accessed.
    SendAccessCount,
    /// Maximum number of times a Send may be accessed.
    SendMaxAccessCount,
    /// Displayed as `"true"` if the Send requires a password. In the editor, allows setting a
    /// password on a Send that does not have one.
    SendPassword,
    /// Whether the Send hides the owner's email address (`"true"` or `"false"`).
    SendHideEmail,
    /// Whether the Send is disabled (`"true"` or `"false"`).
    SendDisabled,
    /// User-defined linked field referencing one of the item's built-in fields by its Bitwarden
    /// protocol ID (see [`linked_role`]).
    CustomLinked,
    /// The login's passkey. When viewing, the value is when it was created, as Unix epoch
    /// seconds; in the editor, it is the website the passkey signs in to, and the field can
    /// only be removed. Its private key is in neither.
    Passkey,
}

/// Bitwarden protocol IDs for built-in item fields that a linked custom field can reference.
const LINKABLE: [(u32, FieldRole); 20] = [
    (100, FieldRole::Username),
    (101, FieldRole::Password),
    (300, FieldRole::CardholderName),
    (301, FieldRole::CardExpiryMonth),
    (302, FieldRole::CardExpiryYear),
    (303, FieldRole::CardSecurityCode),
    (304, FieldRole::CardBrand),
    (305, FieldRole::CardNumber),
    (400, FieldRole::IdentityTitle),
    (401, FieldRole::IdentityMiddleName),
    (402, FieldRole::IdentityAddress1),
    (405, FieldRole::IdentityCity),
    (406, FieldRole::IdentityState),
    (407, FieldRole::IdentityPostalCode),
    (408, FieldRole::IdentityCountry),
    (409, FieldRole::IdentityCompany),
    (410, FieldRole::IdentityEmail),
    (411, FieldRole::IdentityPhone),
    (416, FieldRole::IdentityFirstName),
    (417, FieldRole::IdentityLastName),
];

/// Maps a Bitwarden linked-field protocol ID to its [`FieldRole`], or `None` if unsupported.
pub fn linked_role(linked_id: u32) -> Option<FieldRole> {
    LINKABLE
        .iter()
        .find(|(id, _)| *id == linked_id)
        .map(|(_, role)| *role)
}

/// Returns the stringified protocol IDs of built-in fields that can be linked for `kind`.
pub(super) fn linkable(kind: ItemKind) -> Vec<String> {
    let range = match kind {
        ItemKind::Login => 100..200,
        ItemKind::Card => 300..400,
        ItemKind::Identity => 400..500,
        _ => return Vec::new(),
    };
    LINKABLE
        .iter()
        .filter(|(id, _)| range.contains(id))
        .map(|(id, _)| id.to_string())
        .collect()
}

/// Describes how a [`DetailField`]'s string value should be formatted for display so shells do not
/// need per-role formatting logic.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ValueKind {
    /// Plain text, displayed as-is.
    #[default]
    Text,
    /// Boolean value (`"true"` or `"false"`).
    YesOrNo,
    /// Timestamp as Unix epoch seconds.
    Moment,
    /// Non-negative integer count.
    Count,
    /// Calendar month number (`"1"` through `"12"`).
    Month,
    /// Linked built-in field ID (see [`linked_role`]).
    StandsFor,
}

impl FieldRole {
    /// Returns the display [`ValueKind`] for fields with this role.
    fn value_kind(self) -> ValueKind {
        match self {
            FieldRole::CustomBoolean
            | FieldRole::SendPassword
            | FieldRole::SendHideEmail
            | FieldRole::SendDisabled => ValueKind::YesOrNo,
            FieldRole::SendDeletion | FieldRole::SendExpiration | FieldRole::Passkey => {
                ValueKind::Moment
            }
            FieldRole::SendAccessCount | FieldRole::SendMaxAccessCount => ValueKind::Count,
            FieldRole::CardExpiryMonth => ValueKind::Month,
            FieldRole::CustomLinked => ValueKind::StandsFor,
            _ => ValueKind::Text,
        }
    }
}

/// A single field in the selected item's detail view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetailField {
    /// Semantic role of the field.
    pub role: FieldRole,
    /// Custom field name; empty for built-in fields.
    pub label: String,
    /// Field value, or `None` if concealed (fetch via [`App::reveal`]).
    pub value: Option<String>,
    /// How the string value should be formatted for display.
    pub kind: ValueKind,
    /// Whether this value is a secret that remains hidden until revealed.
    pub concealed: bool,
    /// Whether the shell should offer a copy action for this field. False for booleans, linked
    /// field references, and Send metadata where raw values (like `"true"` or epoch seconds) are
    /// not useful to copy.
    pub copies: bool,
    /// Normalized browser URL for web URIs (with `https://` prepended if no scheme was specified),
    /// or `None` for non-web URIs and other fields. Shells should only open URLs provided here.
    pub opens: Option<String>,
    /// URI match rule for [`FieldRole::Uri`] fields; default for all other fields.
    pub matching: UriMatch,
}

impl Detail {
    /// Returns the index in [`Detail::fields`] targeted by a copy command (`CopyUsername`,
    /// `CopyPassword`, `CopyCode`, or `CopySendLink`), picking the first match if multiple exist.
    /// Returns `None` for non-copy commands or if the item lacks that field.
    pub fn field_of(&self, command: super::Command) -> Option<usize> {
        use super::Command;
        let role = match command {
            Command::CopyUsername => FieldRole::Username,
            Command::CopyPassword => FieldRole::Password,
            Command::CopyCode => FieldRole::Totp,
            Command::CopySendLink => FieldRole::SendLink,
            _ => return None,
        };
        self.fields.iter().position(|field| field.role == role)
    }
}

impl DetailField {
    /// Whether this field should be rendered in a monospace font (for character-sensitive values
    /// like passwords, codes, card numbers, SSH keys, and concealed fields).
    pub fn fixed_width(&self) -> bool {
        self.role.fixed_width() || self.concealed
    }
}

/// Detail snapshot for the currently selected item or Send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Detail {
    /// Item or Send ID.
    pub id: String,
    /// Item or Send name.
    pub name: String,
    /// Item type.
    pub kind: ItemKind,
    /// Whether the item is marked as a favorite.
    pub favorite: bool,
    /// Folder name, if filed in a folder.
    pub folder: Option<String>,
    /// Owning organization name, if shared.
    pub organization: Option<String>,
    /// Whether the item is in the trash (can only be restored or permanently deleted).
    pub trashed: bool,
    /// Non-empty fields in display order.
    pub fields: Vec<DetailField>,
    /// Website host for the item's icon (see [`Row::icon`]).
    pub icon: Option<String>,
    /// Attached files, saved by index via [`App::save_attachment`].
    pub attachments: Vec<AttachmentView>,
    /// Creation timestamp (Unix epoch seconds), if known.
    pub created: Option<u64>,
    /// Last modification timestamp (Unix epoch seconds), if known.
    pub revised: Option<u64>,
    /// Send type if this detail represents a Send; `None` for vault items. Sends have no trash
    /// and are deleted directly via [`App::delete_selected`].
    pub send: Option<SendKind>,
    /// Collection names for organization-owned items.
    pub collections: Vec<String>,
    /// Whether the item requires master password reprompt and has not yet been verified. Until
    /// verified via [`App::confirm_password`], secret reveals and protected actions are refused.
    pub needs_password: bool,
    /// Timestamps (Unix epoch seconds, newest first) of previous passwords. Fetch values by index
    /// via [`App::past_password`].
    pub password_history: Vec<Option<u64>>,
    /// Whether Auto-Type is on and this is a login with something it can type into another app
    /// (see [`Command::TypeIntoApp`]).
    pub can_type: bool,
}

/// Section heading under which related fields are grouped when viewing or editing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldGroup {
    /// Primary fields for the item type (no separate heading).
    Main,
    /// Login website URIs.
    Websites,
    /// Identity government ID numbers (SSN, passport, license).
    Identification,
    /// Identity contact information (email, phone).
    Contact,
    /// Identity street address fields.
    Address,
    /// User-defined custom fields.
    Custom,
    /// Freeform notes.
    Notes,
    /// Send sharing options (link, expiration, access limits, flags).
    Sharing,
}

impl FieldRole {
    /// Returns the section [`FieldGroup`] for fields with this role.
    pub fn group(self) -> FieldGroup {
        use FieldRole::*;
        match self {
            Uri => FieldGroup::Websites,
            IdentitySsn | IdentityPassportNumber | IdentityLicenseNumber => {
                FieldGroup::Identification
            }
            IdentityEmail | IdentityPhone => FieldGroup::Contact,
            IdentityAddress1 | IdentityAddress2 | IdentityAddress3 | IdentityCity
            | IdentityState | IdentityPostalCode | IdentityCountry => FieldGroup::Address,
            Custom | CustomBoolean | CustomLinked => FieldGroup::Custom,
            Notes => FieldGroup::Notes,
            SendLink | SendDeletion | SendExpiration | SendAccessCount | SendMaxAccessCount
            | SendPassword | SendHideEmail | SendDisabled => FieldGroup::Sharing,
            Username | Password | Totp | CardholderName | CardBrand | CardNumber
            | CardExpiryMonth | CardExpiryYear | CardSecurityCode | IdentityTitle
            | IdentityFirstName | IdentityMiddleName | IdentityLastName | IdentityUsername
            | IdentityCompany | SshPublicKey | SshFingerprint | SshPrivateKey | SendText
            | SendFile | Passkey => FieldGroup::Main,
        }
    }

    /// Whether values with this role should use a monospace font.
    pub fn fixed_width(self) -> bool {
        matches!(
            self,
            FieldRole::Password
                | FieldRole::Totp
                | FieldRole::CardNumber
                | FieldRole::CardSecurityCode
                | FieldRole::SshPublicKey
                | FieldRole::SshFingerprint
                | FieldRole::SshPrivateKey
        )
    }
}

/// An action on the selected item that may be gated by master password reprompt.
///
/// Shells call [`App::ready_for`] before performing any of these actions. If it returns `true`,
/// the shell proceeds immediately; otherwise, the core prompts for the master password and returns
/// the deferred [`Wanted`] via [`App::take_granted`] once verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wanted {
    /// Reveal a field value, by index in [`Detail::fields`].
    ShowField(usize),
    /// Copy a field value, by index in [`Detail::fields`].
    CopyField(usize),
    /// Reveal a password history entry, by index in [`Detail::password_history`].
    ShowPastPassword(usize),
    /// Copy a password history entry, by index in [`Detail::password_history`].
    CopyPastPassword(usize),
    /// Save an attachment to disk, by index in [`Detail::attachments`].
    SaveAttachment(usize),
    /// Remove an attachment, by index in [`Detail::attachments`].
    RemoveAttachment(usize),
    /// Open the item editor (which displays all item secrets).
    Editor,
    /// Move the item to the trash.
    Trash,
    /// Permanently delete the item.
    Delete,
    /// Type the login into another app ([`App::type_selected`]).
    TypeIntoApp,
}

/// Active master password reprompt dialog state for a protected item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasswordAsk {
    /// Name of the item requiring verification.
    pub item_name: String,
    /// Whether the last entered password was incorrect.
    pub wrong: bool,
    /// Whether a submitted password is currently being verified.
    pub checking: bool,
}

/// A live TOTP verification code and its validity window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TotpCode {
    /// Current numeric code.
    pub code: String,
    /// Seconds remaining until this code rotates.
    pub seconds_left: u64,
    /// Total duration of each code period in seconds (typically 30).
    pub period: u64,
}

impl App {
    /// Returns whether `item` requires master password reprompt and has not been verified yet.
    fn needs_password(&self, item: &Item) -> bool {
        item.reprompt && self.ui().verified.as_deref() != Some(item.id.as_str())
    }

    /// Returns an error if `item` requires master password reprompt and has not been verified.
    pub(super) fn check_password_given(&self, item: &Item) -> Result<()> {
        if self.needs_password(item) {
            return Err(Error::InvalidInput(
                "this item requires the master password first".into(),
            ));
        }
        Ok(())
    }

    /// Returns an error if the currently selected item requires master password reprompt and has
    /// not been verified.
    pub(super) fn check_password_given_for_selected(&self) -> Result<()> {
        let needs_password = self
            .ui()
            .view
            .detail
            .as_ref()
            .is_some_and(|detail| detail.needs_password);
        if needs_password {
            return Err(Error::InvalidInput(
                "this item requires the master password first".into(),
            ));
        }
        Ok(())
    }

    /// Checks whether `wanted` can proceed immediately on the selected item.
    ///
    /// Shells should call this before revealing, copying, saving, editing, trashing, or deleting
    /// anything on the selected item. If this returns `true`, the shell can execute the action
    /// immediately.
    ///
    /// If the item requires master password reprompt for `wanted` and has not yet been verified,
    /// this returns `false`, activates [`View::password_ask`], and remembers `wanted`. Once
    /// verified, [`App::take_granted`] returns `wanted` so the shell can complete it. If the
    /// prompt is canceled or selection changes, the deferred action is discarded.
    pub fn ready_for(&self, wanted: Wanted) -> bool {
        self.core.note_use();
        {
            let mut ui = self.ui();
            let view = ui.view.clone();
            let Some(detail) = view.detail.as_ref().filter(|detail| detail.needs_password) else {
                return true;
            };
            let kept = match wanted {
                // Concealed fields and TOTP codes require reprompt; visible fields do not.
                Wanted::ShowField(index) | Wanted::CopyField(index) => detail
                    .fields
                    .get(index)
                    .is_some_and(|field| field.concealed || field.role == FieldRole::Totp),
                Wanted::ShowPastPassword(_)
                | Wanted::CopyPastPassword(_)
                | Wanted::SaveAttachment(_)
                | Wanted::RemoveAttachment(_) => true,
                // Skip prompting if the item cannot be edited anyway.
                Wanted::Editor => view.can.has(Command::Edit),
                // Require reprompt before trashing or deleting a protected item so an unattended
                // unlocked vault cannot be used to destroy protected items.
                Wanted::Trash => view.can.has(Command::MoveToTrash),
                Wanted::Delete => view.can.has(Command::Delete),
                // Typing a protected login anywhere requires the master password, as Auto-Type's
                // own login picker does.
                Wanted::TypeIntoApp => view.can.has(Command::TypeIntoApp),
            };
            if !kept {
                return true;
            }
            // Reuse any in-flight prompt, updating the deferred action to the latest request.
            match ui.asking.as_mut() {
                Some(asking) => asking.wanted = wanted,
                None => {
                    ui.asking = Some(Asking {
                        item: detail.id.clone(),
                        wrong: false,
                        checking: false,
                        wanted,
                    });
                }
            }
        }
        self.refresh();
        false
    }

    /// Consumes and returns the deferred [`Wanted`] action once master password reprompt succeeds,
    /// provided the same item is still selected. Shells call this after each view update.
    pub fn take_granted(&self) -> Option<Wanted> {
        let mut ui = self.ui();
        let granted = ui.granted.take()?;
        (ui.selected.is_some() && ui.verified == ui.selected).then_some(granted)
    }

    /// Verifies `password` for an active [`View::password_ask`] prompt.
    ///
    /// Sets activity to [`Activity::Verifying`] while running. If valid, clears the prompt and
    /// [`Detail::needs_password`] (until selection changes or the vault locks) and makes the
    /// deferred action available via [`App::take_granted`]. If incorrect, sets
    /// [`PasswordAsk::wrong`] so the user can retry without raising a top-level [`Problem`].
    pub fn confirm_password(self: &Arc<Self>, password: &str) {
        let item = {
            let mut ui = self.ui();
            match ui.asking.as_mut().filter(|asking| !asking.checking) {
                Some(asking) => {
                    asking.checking = true;
                    Some(asking.item.clone())
                }
                None => None,
            }
        };
        let Some(item) = item else {
            return self.fail(&Error::InvalidInput(
                "no master password prompt is active".into(),
            ));
        };
        let password = zeroize::Zeroizing::new(password.to_owned());
        self.run(Activity::Verifying, move |app: Arc<App>| async move {
            let checked = app.core.verify_password(&password).await;
            let mut ui = app.ui();
            // Ignore the result if the prompt was dismissed or the selection changed while
            // verifying.
            let asked = ui.asking.as_ref().is_some_and(|asking| asking.item == item);
            if !asked {
                return Ok(());
            }
            match checked {
                Ok(()) => {
                    // Grant the deferred action for the shell to execute.
                    ui.granted = ui.asking.take().map(|asking| asking.wanted);
                    ui.verified = Some(item);
                    Ok(())
                }
                Err(Error::WrongPassword) => {
                    if let Some(asking) = ui.asking.as_mut() {
                        asking.wrong = true;
                        asking.checking = false;
                    }
                    Ok(())
                }
                Err(error) => {
                    ui.asking = None;
                    Err(error)
                }
            }
        });
    }

    /// Cancels the active master password reprompt and discards the deferred action.
    pub fn decline_password(&self) {
        self.ui().asking = None;
        self.refresh();
    }

    /// Returns a previous password for `item_id`, by index in [`Detail::password_history`].
    pub fn past_password(&self, item_id: &str, index: usize) -> Result<String> {
        self.core.note_use();
        let item = self.core.peek_item(item_id)?;
        self.check_password_given(&item)?;
        item.password_history
            .into_iter()
            .nth(index)
            .map(|past| past.password)
            .ok_or_else(|| Error::NoSuchField(format!("password history entry at index {index}")))
    }

    /// Returns the value of a field on `item_id` (concealed or not), by index in
    /// [`Detail::fields`]. For [`FieldRole::Totp`], returns the current verification code.
    pub fn reveal(&self, item_id: &str, field: usize) -> Result<String> {
        self.core.note_use();
        let no_such_field = || Error::NoSuchField(format!("field at index {field}"));
        let shown = self.ui().view.detail.clone();
        if shown.is_some_and(|detail| detail.id == item_id && detail.send.is_some()) {
            let send = self.core.get_send(item_id)?;
            let found = sends::fields_of(&send).into_iter().nth(field);
            let found = found.ok_or_else(no_such_field)?;
            return match found.role {
                FieldRole::SendLink => self.core.send_link(&send.id),
                _ => Ok(found.secret),
            };
        }
        let item = self.core.peek_item(item_id)?;
        self.check_password_given(&item)?;
        let (role, value) = fields_of(&item)
            .into_iter()
            .nth(field)
            .map(|field| (field.role, field.secret))
            .ok_or_else(|| Error::NoSuchField(format!("field at index {field}")))?;
        match role {
            FieldRole::Totp => totp::code(&value, unix_now()),
            _ => Ok(value),
        }
    }

    /// Returns the current authenticator code and remaining lifetime for a login item.
    ///
    /// Unlike [`App::reveal`], this does not count as vault activity so periodic UI refreshes do
    /// not prevent auto-lock.
    pub fn totp(&self, item_id: &str) -> Result<TotpCode> {
        let item = self.core.peek_item(item_id)?;
        // Protect TOTP codes behind master password reprompt just like the underlying secret.
        self.check_password_given(&item)?;
        let key = item
            .login
            .as_ref()
            .and_then(|login| login.totp.as_deref())
            .ok_or_else(|| Error::NoSuchField("authenticator key".into()))?;
        let now = unix_now();
        Ok(TotpCode {
            code: totp::code(key, now)?,
            seconds_left: totp::seconds_left(key, now)?,
            period: totp::period(key)?,
        })
    }
}

/// Internal field representation carrying its full value. Only used by [`detail_of`] and
/// [`App::reveal`].
pub(super) struct FullField {
    pub(super) role: FieldRole,
    pub(super) label: String,
    pub(super) secret: String,
    pub(super) concealed: bool,
    pub(super) matching: UriMatch,
}

impl FullField {
    /// Converts this field into a public [`DetailField`], stripping the value if concealed.
    pub(super) fn shown(self) -> DetailField {
        let kind = self.role.value_kind();
        DetailField {
            role: self.role,
            label: self.label,
            kind,
            copies: kind == ValueKind::Text || kind == ValueKind::Month,
            opens: (self.role == FieldRole::Uri)
                .then(|| crate::autofill::web_address(&self.secret))
                .flatten(),
            value: (!self.concealed).then_some(self.secret),
            concealed: self.concealed,
            matching: self.matching,
        }
    }
}

/// Extracts all non-empty fields of `item` in display order: type-specific fields, custom fields,
/// then notes.
fn fields_of(item: &Item) -> Vec<FullField> {
    /// Pushes a field if `value` is `Some` and non-empty.
    fn add(fields: &mut Vec<FullField>, role: FieldRole, value: Option<&str>, concealed: bool) {
        if let Some(value) = value.filter(|value| !value.is_empty()) {
            fields.push(FullField {
                role,
                label: String::new(),
                secret: value.to_owned(),
                concealed,
                matching: UriMatch::Default,
            });
        }
    }
    let mut fields = Vec::new();

    if let Some(login) = &item.login {
        add(
            &mut fields,
            FieldRole::Username,
            login.username.as_deref(),
            false,
        );
        add(
            &mut fields,
            FieldRole::Password,
            login.password.as_deref(),
            true,
        );
        add(&mut fields, FieldRole::Totp, login.totp.as_deref(), true);
        // A login keeps one passkey, and official clients show and use only the first.
        if let Some(passkey) = login.passkeys.first() {
            let created = passkey.created.or(item.created).unwrap_or_default();
            add(
                &mut fields,
                FieldRole::Passkey,
                Some(&created.to_string()),
                false,
            );
        }
        for (index, uri) in login.uris.iter().enumerate() {
            let before = fields.len();
            add(&mut fields, FieldRole::Uri, Some(uri), false);
            if let Some(field) = fields.get_mut(before) {
                field.matching = login.uri_matches.get(index).copied().unwrap_or_default();
            }
        }
    }
    for (role, property, concealed) in PROPERTIES {
        add(&mut fields, role, item.part(property), concealed);
    }
    if let Some(key) = &item.ssh_key {
        add(
            &mut fields,
            FieldRole::SshPublicKey,
            key.public_key.as_deref(),
            false,
        );
        add(
            &mut fields,
            FieldRole::SshFingerprint,
            key.fingerprint.as_deref(),
            false,
        );
        add(
            &mut fields,
            FieldRole::SshPrivateKey,
            key.private_key.as_deref(),
            true,
        );
    }
    for field in &item.fields {
        let stands_for = field.linked_id.map(|id| id.to_string());
        fields.push(FullField {
            role: match field.kind {
                FieldKind::Boolean => FieldRole::CustomBoolean,
                FieldKind::Linked => FieldRole::CustomLinked,
                _ => FieldRole::Custom,
            },
            label: field.name.clone(),
            // Linked fields store the referenced built-in field's protocol ID.
            secret: match field.kind {
                FieldKind::Linked => stands_for.unwrap_or_default(),
                _ => field.value.clone().unwrap_or_default(),
            },
            concealed: field.kind == FieldKind::Hidden,
            matching: UriMatch::Default,
        });
    }
    add(&mut fields, FieldRole::Notes, item.notes.as_deref(), false);
    fields
}

/// Builds a [`Detail`] snapshot for `item` with all concealed values omitted.
/// Builds the detail view of `item`; `types` says whether Auto-Type is on.
pub(super) fn detail_of(
    item: &Item,
    shows_icons: bool,
    needs_password: bool,
    types: bool,
) -> Detail {
    let uris = item.login.as_ref().map(|login| login.uris.as_slice());
    Detail {
        id: item.id.clone(),
        name: item.name.clone(),
        kind: item.kind,
        favorite: item.favorite,
        folder: item.folder.clone(),
        organization: item.organization.clone(),
        trashed: item.trashed,
        fields: fields_of(item).into_iter().map(FullField::shown).collect(),
        icon: icon_host(uris.unwrap_or_default()).filter(|_| shows_icons),
        attachments: item.attachments.clone(),
        created: item.created,
        revised: item.revised,
        send: None,
        collections: item.collections.clone(),
        needs_password,
        password_history: item
            .password_history
            .iter()
            .map(|past| past.last_used)
            .collect(),
        can_type: types && !autotype::fields(item, unix_now()).is_empty(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::tests::login_item;
    use crate::model::FieldView;

    #[test]
    fn a_logins_passkey_is_shown_by_when_it_was_made() {
        let mut item = login_item();
        let passkey = |created| crate::PasskeyView {
            credential_id: "EBESExQVFhcYGRobHB0eHw".into(),
            rp_id: "github.com".into(),
            rp_name: None,
            user_handle: None,
            user_name: Some("octocat".into()),
            user_display_name: None,
            discoverable: true,
            counter: 0,
            created,
        };
        item.login.as_mut().unwrap().passkeys = vec![passkey(Some(1_772_600_767))];
        let detail = detail_of(&item, true, false, false);
        let roles: Vec<FieldRole> = detail.fields.iter().map(|field| field.role).collect();
        assert_eq!(
            roles[..4],
            [
                FieldRole::Username,
                FieldRole::Password,
                FieldRole::Totp,
                FieldRole::Passkey,
            ]
        );
        let shown = &detail.fields[3];
        assert_eq!(shown.value.as_deref(), Some("1772600767"));
        assert_eq!(shown.kind, ValueKind::Moment);
        assert_eq!(FieldRole::Passkey.group(), FieldGroup::Main);
        // It is nothing to reveal or to copy: the passkey's key is not in the item at all.
        assert!(!shown.concealed && !shown.copies && !shown.fixed_width());

        // One that does not say when it was made goes by its login's creation.
        item.created = Some(1_700_000_000);
        item.login.as_mut().unwrap().passkeys = vec![passkey(None)];
        let detail = detail_of(&item, true, false, false);
        assert_eq!(detail.fields[3].value.as_deref(), Some("1700000000"));
        // A login without one has no such field.
        let detail = detail_of(&login_item(), true, false, false);
        assert!(
            detail
                .fields
                .iter()
                .all(|field| field.role != FieldRole::Passkey)
        );
    }

    #[test]
    fn a_detail_lists_the_fields_in_order_and_carries_no_secret() {
        let detail = detail_of(&login_item(), true, false, false);
        let roles: Vec<FieldRole> = detail.fields.iter().map(|field| field.role).collect();
        assert_eq!(
            roles,
            [
                FieldRole::Username,
                FieldRole::Password,
                FieldRole::Totp,
                FieldRole::Uri,
                FieldRole::Uri,
                FieldRole::Custom,
                FieldRole::Custom,
                FieldRole::Notes,
            ]
        );
        assert_eq!(detail.fields[0].value.as_deref(), Some("octocat"));
        assert_eq!(detail.fields[5].label, "Plan");
        assert_eq!(detail.fields[5].value.as_deref(), Some("free"));
        // Password, TOTP secret, and hidden custom fields are concealed and omitted.
        for index in [1, 2, 6] {
            assert!(detail.fields[index].concealed);
            assert_eq!(detail.fields[index].value, None);
        }
        let everything = format!("{detail:?}");
        for secret in ["hunter2", "GEZDGNBV", "1234"] {
            assert!(!everything.contains(secret), "the view leaks {secret}");
        }
        // Copy commands map to the corresponding field index.
        use crate::app::Command;
        assert_eq!(detail.field_of(Command::CopyUsername), Some(0));
        assert_eq!(detail.field_of(Command::CopyPassword), Some(1));
        assert_eq!(detail.field_of(Command::CopyCode), Some(2));
        assert_eq!(detail.field_of(Command::CopySendLink), None);
        assert_eq!(detail.field_of(Command::Sync), None);
        // Character-sensitive and concealed fields (including hidden custom fields) use monospace.
        let fixed: Vec<bool> = detail.fields.iter().map(DetailField::fixed_width).collect();
        assert_eq!(fixed, [false, true, true, false, false, false, true, false]);
    }

    #[test]
    fn a_shown_field_says_what_its_value_is_and_what_is_done_with_it() {
        let mut item = login_item();
        item.fields.push(FieldView {
            name: "Remember me".into(),
            value: Some("true".into()),
            kind: FieldKind::Boolean,
            linked_id: None,
        });
        item.fields.push(FieldView {
            name: "Login name".into(),
            value: None,
            kind: FieldKind::Linked,
            linked_id: Some(100),
        });
        let login = item.login.as_mut().unwrap();
        login.uris = vec![
            "https://github.com/login".into(),
            "github.com".into(),
            "androidapp://com.github.android".into(),
        ];
        login.uri_matches = vec![UriMatch::Default; 3];
        let detail = detail_of(&item, true, false, false);
        let field = |role: FieldRole| {
            detail
                .fields
                .iter()
                .find(|field| field.role == role)
                .unwrap_or_else(|| panic!("no {role:?}"))
        };

        // Text fields are copyable.
        let username = field(FieldRole::Username);
        assert_eq!(username.kind, ValueKind::Text);
        assert!(username.copies && username.opens.is_none());
        assert!(field(FieldRole::Password).copies);
        assert!(field(FieldRole::Totp).copies);

        // Boolean and linked fields preserve their labels and are not copyable.
        let checkbox = field(FieldRole::CustomBoolean);
        assert_eq!(checkbox.kind, ValueKind::YesOrNo);
        assert_eq!(checkbox.label, "Remember me");
        assert_eq!(checkbox.value.as_deref(), Some("true"));
        assert!(!checkbox.copies);
        let stand_in = field(FieldRole::CustomLinked);
        assert_eq!(stand_in.kind, ValueKind::StandsFor);
        assert_eq!(stand_in.label, "Login name");
        assert_eq!(stand_in.value.as_deref(), Some("100"));
        assert_eq!(linked_role(100), Some(FieldRole::Username));
        assert!(!stand_in.copies);

        // Web URIs expose a browser-openable URL; non-web URIs do not.
        let opens: Vec<Option<&str>> = detail
            .fields
            .iter()
            .filter(|field| field.role == FieldRole::Uri)
            .map(|field| field.opens.as_deref())
            .collect();
        assert_eq!(
            opens,
            [
                Some("https://github.com/login"),
                Some("https://github.com"),
                None
            ]
        );
    }

    #[test]
    fn empty_fields_are_left_out() {
        let mut item = login_item();
        item.notes = None;
        item.fields.clear();
        let login = item.login.as_mut().unwrap();
        login.password = Some(String::new());
        login.totp = None;
        login.uris.clear();
        let detail = detail_of(&item, true, false, false);
        assert_eq!(detail.fields.len(), 1);
        assert_eq!(detail.fields[0].role, FieldRole::Username);
    }
}
