//! Editable item draft representation and field metadata for the item editor.

use super::{FieldGroup, FieldRole, detail::linkable};
use crate::{
    crypto::read_ssh_key,
    model::{FieldKind, Item, ItemKind, UriMatch},
    send::SendKind,
    write::{FieldInput, Property, SshKeyInput, UriInput},
};

#[cfg(doc)]
use super::{App, View};

/// Input control type for editing a [`DraftField`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Control {
    /// Single-line text input.
    Text,
    /// Single-line masked password/secret input.
    Secret,
    /// Multi-line text input.
    Lines,
    /// Multi-line secret input, concealed until revealed.
    SecretLines,
    /// Picker choosing from [`DraftField::choices`] (or empty unless [`DraftField::required`]).
    Choice,
    /// Boolean toggle (`"true"` or `"false"`).
    YesOrNo,
    /// Local file picker (value stores the selected file path).
    File,
    /// Read-only derived display value.
    Shown,
}

/// Group of consecutive [`DraftField`] entries displayed under a single [`FieldGroup`] heading.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DraftGroup {
    /// Section heading.
    pub group: FieldGroup,
    /// Indices into [`Draft::fields`] in display order (may be empty if the group only provides
    /// add actions).
    pub fields: Vec<usize>,
    /// Field roles that can be added to this group (e.g., URIs for Websites, or text/boolean/linked
    /// fields for Custom). Empty if fields cannot be added or removed in this group.
    pub adds: Vec<FieldRole>,
}

/// Generator action available for a [`DraftField`] (see [`DraftField::makes`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Makes {
    /// Generate a password using current generator settings ([`App::generate_draft_password`]).
    Password,
    /// Generate an SSH key pair and derive its public key and fingerprint
    /// ([`App::generate_draft_ssh_key`]).
    SshKey,
}

/// Optional item metadata sections that apply to vault items but not to Sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DraftPart {
    /// Folder assignment.
    Folder,
    /// Favorite flag.
    Favorite,
    /// Master password reprompt setting.
    Reprompt,
}

/// A single editable field in a [`Draft`].
#[derive(Clone, PartialEq, Eq)]
pub struct DraftField {
    /// Semantic role of the field. For [`FieldRole::Totp`], the value is the TOTP secret/URI, not
    /// a generated code.
    pub role: FieldRole,
    /// User-defined name for custom fields; empty for built-in fields.
    pub label: String,
    /// Current field value (including secrets).
    pub value: String,
    /// Whether the value should be masked while editing.
    pub concealed: bool,
    /// URI match rule for [`FieldRole::Uri`] fields.
    pub matching: UriMatch,
    /// Allowed values for choice fields (such as card brand, expiration month, or title). Empty
    /// for freeform text fields. When non-empty, `value` is either empty or one of these options.
    pub choices: Vec<String>,
    /// Whether the field is read-only and derived from another field (e.g., SSH public key and
    /// fingerprint derived from the private key).
    pub fixed: bool,
    /// For choice fields, whether a non-empty option must be selected (e.g., Send deletion date
    /// when creating a new Send).
    pub required: bool,
}

impl DraftField {
    fn new(role: FieldRole, value: Option<&str>, concealed: bool) -> Self {
        let value = value.unwrap_or_default().to_owned();
        Self {
            role,
            label: String::new(),
            choices: choices(role, &value),
            value,
            concealed,
            matching: UriMatch::Default,
            fixed: matches!(
                role,
                FieldRole::SshPublicKey | FieldRole::SshFingerprint | FieldRole::Passkey
            ),
            required: false,
        }
    }

    /// Returns the UI [`Control`] type to render for this field.
    pub fn control(&self) -> Control {
        match self.role {
            FieldRole::Notes | FieldRole::SendText => Control::Lines,
            FieldRole::SshPrivateKey => Control::SecretLines,
            FieldRole::SendFile if !self.fixed => Control::File,
            FieldRole::SendHideEmail | FieldRole::SendDisabled | FieldRole::CustomBoolean => {
                Control::YesOrNo
            }
            _ if self.fixed => Control::Shown,
            _ if !self.choices.is_empty() => Control::Choice,
            _ if self.concealed => Control::Secret,
            _ => Control::Text,
        }
    }

    /// Returns the generator action available for this field, if any (`Password` for login passwords,
    /// `SshKey` for SSH private keys).
    pub fn makes(&self) -> Option<Makes> {
        match self.role {
            FieldRole::Password => Some(Makes::Password),
            FieldRole::SshPrivateKey => Some(Makes::SshKey),
            _ => None,
        }
    }

    /// Whether this field's value can be read from a QR code on the screen
    /// ([`App::scan_draft_totp`]), which is how websites usually give out an authenticator key.
    pub fn scans(&self) -> bool {
        self.role == FieldRole::Totp
    }

    /// Whether this field has an editable URI match rule ([`App::set_draft_matching`]).
    pub fn chooses_matching(&self) -> bool {
        self.role == FieldRole::Uri
    }

    /// Whether this field has an editable custom label (all custom fields).
    pub fn named(&self) -> bool {
        self.role.group() == FieldGroup::Custom
    }

    /// Whether the user can toggle concealment on this field (custom text fields and Send text).
    pub fn conceals(&self) -> bool {
        matches!(self.role, FieldRole::Custom | FieldRole::SendText)
    }
}

/// Standard payment card brands supported by Bitwarden clients.
const CARD_BRANDS: [&str; 10] = [
    "Visa",
    "Mastercard",
    "Amex",
    "Discover",
    "Diners Club",
    "JCB",
    "Maestro",
    "UnionPay",
    "RuPay",
    "Other",
];

/// Standard identity titles offered by Bitwarden clients.
pub(super) const TITLES: [&str; 5] = ["Mr", "Mrs", "Ms", "Mx", "Dr"];

/// Returns the valid options for a choice field, preserving any non-standard `current` value so
/// opening an existing item never silently alters it.
fn choices(role: FieldRole, current: &str) -> Vec<String> {
    let mut choices: Vec<String> = match role {
        FieldRole::CardBrand => CARD_BRANDS
            .iter()
            .map(|brand| (*brand).to_owned())
            .collect(),
        FieldRole::CardExpiryMonth => (1..=12).map(|month| month.to_string()).collect(),
        FieldRole::IdentityTitle => TITLES.iter().map(|title| (*title).to_owned()).collect(),
        _ => return Vec::new(),
    };
    if !current.is_empty() && !choices.iter().any(|choice| choice == current) {
        choices.push(current.to_owned());
    }
    choices
}

/// Card and identity text fields in display order: `(role, property, concealed)`.
pub(super) const PROPERTIES: [(FieldRole, Property, bool); 24] = [
    (FieldRole::CardholderName, Property::CardholderName, false),
    (FieldRole::CardBrand, Property::CardBrand, false),
    (FieldRole::CardNumber, Property::CardNumber, true),
    (FieldRole::CardExpiryMonth, Property::CardExpiryMonth, false),
    (FieldRole::CardExpiryYear, Property::CardExpiryYear, false),
    (
        FieldRole::CardSecurityCode,
        Property::CardSecurityCode,
        true,
    ),
    (FieldRole::IdentityTitle, Property::IdentityTitle, false),
    (
        FieldRole::IdentityFirstName,
        Property::IdentityFirstName,
        false,
    ),
    (
        FieldRole::IdentityMiddleName,
        Property::IdentityMiddleName,
        false,
    ),
    (
        FieldRole::IdentityLastName,
        Property::IdentityLastName,
        false,
    ),
    (
        FieldRole::IdentityUsername,
        Property::IdentityUsername,
        false,
    ),
    (FieldRole::IdentityCompany, Property::IdentityCompany, false),
    (FieldRole::IdentitySsn, Property::IdentitySsn, true),
    (
        FieldRole::IdentityPassportNumber,
        Property::IdentityPassportNumber,
        true,
    ),
    (
        FieldRole::IdentityLicenseNumber,
        Property::IdentityLicenseNumber,
        true,
    ),
    (FieldRole::IdentityEmail, Property::IdentityEmail, false),
    (FieldRole::IdentityPhone, Property::IdentityPhone, false),
    (
        FieldRole::IdentityAddress1,
        Property::IdentityAddress1,
        false,
    ),
    (
        FieldRole::IdentityAddress2,
        Property::IdentityAddress2,
        false,
    ),
    (
        FieldRole::IdentityAddress3,
        Property::IdentityAddress3,
        false,
    ),
    (FieldRole::IdentityCity, Property::IdentityCity, false),
    (FieldRole::IdentityState, Property::IdentityState, false),
    (
        FieldRole::IdentityPostalCode,
        Property::IdentityPostalCode,
        false,
    ),
    (FieldRole::IdentityCountry, Property::IdentityCountry, false),
];

/// Editable state of an item or Send currently open in the editor.
///
/// Because it contains item secrets, `Draft` intentionally does not implement `Debug` and is not
/// embedded in [`View`]. Shells fetch it with [`App::draft`] when the editor opens and whenever
/// [`View::draft_revision`] increments, and discard it once rendered.
#[derive(Clone, PartialEq, Eq)]
pub struct Draft {
    /// Item type.
    pub kind: ItemKind,
    /// Item or Send name.
    pub name: String,
    /// Folder name, if assigned to a folder.
    pub folder: Option<String>,
    /// Whether the item is marked as a favorite.
    pub favorite: bool,
    /// All editable fields in display order (including empty fields ready to be filled in).
    pub fields: Vec<DraftField>,
    /// Available folder names to choose from.
    pub folders: Vec<String>,
    /// Validation error for the SSH private key, if invalid or missing.
    pub(super) ssh_problem: Option<String>,
    /// Send type if editing a Send; `None` for vault items.
    pub send: Option<SendKind>,
    /// Whether the item requires master password reprompt before revealing secrets.
    pub reprompt: bool,
}

impl Draft {
    /// Whether this draft supports `part`. Vault items support folders, favorites, and master
    /// password reprompt; Sends do not.
    pub fn has(&self, _part: DraftPart) -> bool {
        self.send.is_none()
    }

    /// Groups [`Draft::fields`] into sections in display order, including empty `Websites` and
    /// `Custom` groups whenever fields of those types can be added.
    pub fn groups(&self) -> Vec<DraftGroup> {
        let mut groups: Vec<DraftGroup> = Vec::new();
        for (index, field) in self.fields.iter().enumerate() {
            let group = field.role.group();
            match groups.last_mut() {
                Some(last) if last.group == group => last.fields.push(index),
                _ => groups.push(DraftGroup {
                    group,
                    fields: vec![index],
                    adds: Vec::new(),
                }),
            }
        }
        let mut addable =
            |group: FieldGroup, role: FieldRole, place: fn(&[DraftGroup]) -> usize| {
                if !self.can_add(role) {
                    return;
                }
                match groups.iter_mut().find(|found| found.group == group) {
                    Some(found) => found.adds.push(role),
                    None => {
                        let position = place(&groups).min(groups.len());
                        groups.insert(
                            position,
                            DraftGroup {
                                group,
                                fields: Vec::new(),
                                adds: vec![role],
                            },
                        );
                    }
                }
            };
        // Place Websites immediately after Main.
        addable(FieldGroup::Websites, FieldRole::Uri, |groups| {
            usize::from(
                groups
                    .first()
                    .is_some_and(|first| first.group == FieldGroup::Main),
            )
        });
        // Place Custom fields right before Notes.
        for role in [
            FieldRole::Custom,
            FieldRole::CustomBoolean,
            FieldRole::CustomLinked,
        ] {
            addable(FieldGroup::Custom, role, |groups| {
                groups
                    .iter()
                    .position(|found| found.group == FieldGroup::Notes)
                    .unwrap_or(groups.len())
            });
        }
        groups
    }

    /// Whether a new field of `role` can be added (URIs for logins; custom fields for vault
    /// items).
    pub fn can_add(&self, role: FieldRole) -> bool {
        match role {
            FieldRole::Uri => self.kind == ItemKind::Login,
            FieldRole::Custom | FieldRole::CustomBoolean => self.send.is_none(),
            // Only offer linked custom fields if this item type has linkable built-in fields.
            FieldRole::CustomLinked => self.send.is_none() && !linkable(self.kind).is_empty(),
            _ => false,
        }
    }

    /// Whether the field at `index` can be removed (URIs, custom fields, and a login's passkey;
    /// other built-in fields can only be cleared).
    pub fn can_remove(&self, index: usize) -> bool {
        self.fields.get(index).is_some_and(|field| {
            matches!(field.role, FieldRole::Uri | FieldRole::Passkey) || is_custom(field.role)
        })
    }

    /// Builds a draft from an existing item. Unsupported item types expose only name, custom
    /// fields, and notes.
    pub(super) fn of(item: &Item, folders: Vec<String>) -> Self {
        let mut fields = Vec::new();
        match item.kind {
            ItemKind::Login => {
                let login = item.login.as_ref();
                let part = |part: fn(&crate::model::LoginView) -> &Option<String>| {
                    login.and_then(|login| part(login).as_deref())
                };
                fields.extend([
                    DraftField::new(FieldRole::Username, part(|login| &login.username), false),
                    DraftField::new(FieldRole::Password, part(|login| &login.password), true),
                    DraftField::new(FieldRole::Totp, part(|login| &login.totp), true),
                ]);
                // A passkey is shown by the website it signs in to, and can only be removed.
                if let Some(passkey) = login.and_then(|login| login.passkeys.first()) {
                    fields.push(DraftField::new(
                        FieldRole::Passkey,
                        Some(&passkey.rp_id),
                        false,
                    ));
                }
                let uris = login.map(|login| login.uris.as_slice()).unwrap_or_default();
                for (index, uri) in uris.iter().enumerate() {
                    let matching = login.and_then(|login| login.uri_matches.get(index));
                    fields.push(DraftField {
                        matching: matching.copied().unwrap_or_default(),
                        ..DraftField::new(FieldRole::Uri, Some(uri), false)
                    });
                }
                if uris.is_empty() {
                    // Provide an initial empty URI field.
                    fields.push(DraftField::new(FieldRole::Uri, None, false));
                }
            }
            ItemKind::Card | ItemKind::Identity => {
                for (role, property, concealed) in PROPERTIES {
                    if property.kind() == item.kind {
                        fields.push(DraftField::new(role, item.part(property), concealed));
                    }
                }
            }
            ItemKind::SshKey => {
                let key = item.ssh_key.as_ref();
                fields.extend([
                    DraftField::new(
                        FieldRole::SshPrivateKey,
                        key.and_then(|key| key.private_key.as_deref()),
                        true,
                    ),
                    DraftField::new(
                        FieldRole::SshPublicKey,
                        key.and_then(|key| key.public_key.as_deref()),
                        false,
                    ),
                    DraftField::new(
                        FieldRole::SshFingerprint,
                        key.and_then(|key| key.fingerprint.as_deref()),
                        false,
                    ),
                ]);
            }
            ItemKind::SecureNote | ItemKind::Other => {}
        }
        for field in &item.fields {
            let made = match field.kind {
                FieldKind::Text | FieldKind::Hidden => DraftField::new(
                    FieldRole::Custom,
                    field.value.as_deref(),
                    field.kind == FieldKind::Hidden,
                ),
                FieldKind::Boolean => {
                    custom_field(FieldRole::CustomBoolean, item.kind, field.value.as_deref())
                }
                FieldKind::Linked => {
                    let stands_for = field.linked_id.map(|id| id.to_string());
                    custom_field(FieldRole::CustomLinked, item.kind, stands_for.as_deref())
                }
            };
            fields.push(DraftField {
                label: field.name.clone(),
                ..made
            });
        }
        fields.push(DraftField::new(
            FieldRole::Notes,
            item.notes.as_deref(),
            false,
        ));
        Self {
            kind: item.kind,
            name: item.name.clone(),
            folder: item.folder.clone(),
            favorite: item.favorite,
            fields,
            folders,
            ssh_problem: None,
            send: None,
            reprompt: item.reprompt,
        }
    }

    /// Builds a blank draft for creating a new item of `kind`. SSH key items can be pre-populated
    /// with a freshly generated `ssh_key`.
    pub(super) fn new(kind: ItemKind, folders: Vec<String>, ssh_key: Option<SshKeyInput>) -> Self {
        let blank = Item {
            id: String::new(),
            name: String::new(),
            kind,
            folder: None,
            organization: None,
            favorite: false,
            trashed: false,
            notes: None,
            login: None,
            card: None,
            identity: None,
            ssh_key: ssh_key.map(|key| crate::model::SshKeyView {
                private_key: Some(key.private_key),
                public_key: Some(key.public_key),
                fingerprint: Some(key.fingerprint),
            }),
            fields: Vec::new(),
            attachments: Vec::new(),
            created: None,
            revised: None,
            reprompt: false,
            password_history: Vec::new(),
            collections: Vec::new(),
        };
        Self::of(&blank, folders)
    }

    /// Appends an empty field after the last field of its kind. Returns whether one was added.
    pub(super) fn add(&mut self, role: FieldRole) -> bool {
        if !self.can_add(role) {
            return false;
        }
        let position = match role {
            // Insert URIs immediately after login fields.
            FieldRole::Uri => self
                .fields
                .iter()
                .rposition(|field| {
                    matches!(
                        field.role,
                        FieldRole::Username
                            | FieldRole::Password
                            | FieldRole::Totp
                            | FieldRole::Uri
                    )
                })
                .map_or(0, |last| last + 1),
            // Insert custom fields right before Notes.
            _ => self
                .fields
                .iter()
                .position(|field| field.role == FieldRole::Notes)
                .unwrap_or(self.fields.len()),
        };
        let added = match role {
            FieldRole::CustomBoolean | FieldRole::CustomLinked => {
                custom_field(role, self.kind, None)
            }
            _ => DraftField::new(role, None, false),
        };
        self.fields.insert(position, added);
        true
    }

    /// Returns the non-empty value of the single built-in field with `role`, if present.
    pub(super) fn value(&self, role: FieldRole) -> Option<String> {
        self.fields
            .iter()
            .find(|field| field.role == role)
            .map(|field| field.value.clone())
            .filter(|value| !value.is_empty())
    }

    /// Returns all non-empty URIs (deduplicated) with their match rules.
    pub(super) fn uris(&self) -> Vec<UriInput> {
        let mut uris: Vec<UriInput> = Vec::new();
        for field in &self.fields {
            let uri = field.value.trim();
            if field.role == FieldRole::Uri && !uri.is_empty() && !uris.iter().any(|u| u.uri == uri)
            {
                uris.push(UriInput {
                    uri: uri.to_owned(),
                    matching: field.matching,
                });
            }
        }
        uris
    }

    /// Returns custom fields ready to be saved. Completely empty text rows are ignored; boolean
    /// and linked fields always have a value, so they are ignored until given a name.
    pub(super) fn custom_fields(&self) -> Vec<FieldInput> {
        self.fields
            .iter()
            .filter(|field| is_custom(field.role))
            .filter(|field| {
                let is_text = field.role == FieldRole::Custom;
                !(field.label.trim().is_empty() && (field.value.is_empty() || !is_text))
            })
            .map(|field| match field.role {
                FieldRole::CustomBoolean => FieldInput {
                    name: field.label.clone(),
                    value: field.value.clone(),
                    kind: Some(FieldKind::Boolean),
                    ..FieldInput::default()
                },
                FieldRole::CustomLinked => FieldInput {
                    name: field.label.clone(),
                    kind: Some(FieldKind::Linked),
                    linked_id: field.value.parse().ok(),
                    ..FieldInput::default()
                },
                _ => FieldInput {
                    name: field.label.clone(),
                    value: field.value.clone(),
                    hidden: Some(field.concealed),
                    ..FieldInput::default()
                },
            })
            .collect()
    }

    /// Returns all non-empty card or identity properties for this draft's item kind.
    pub(super) fn properties(&self) -> Vec<(Property, String)> {
        PROPERTIES
            .iter()
            .filter(|(_, property, _)| property.kind() == self.kind)
            .filter_map(|(role, property, _)| Some((*property, self.value(*role)?)))
            .collect()
    }

    /// Returns the assembled [`SshKeyInput`] if the SSH key fields are valid and populated.
    pub(super) fn ssh_key(&self) -> Option<SshKeyInput> {
        let private_key = self.value(FieldRole::SshPrivateKey)?;
        Some(SshKeyInput {
            // Ensure a trailing newline as OpenSSH key parsers expect.
            private_key: format!("{}\n", private_key.trim()),
            public_key: self.value(FieldRole::SshPublicKey)?,
            fingerprint: self.value(FieldRole::SshFingerprint)?,
        })
    }

    /// Replaces the private key, public key, and fingerprint fields with `key`.
    pub(super) fn set_ssh_key(&mut self, key: SshKeyInput) {
        for (role, value) in [
            (FieldRole::SshPrivateKey, key.private_key),
            (FieldRole::SshPublicKey, key.public_key),
            (FieldRole::SshFingerprint, key.fingerprint),
        ] {
            if let Some(field) = self.fields.iter_mut().find(|field| field.role == role) {
                field.value = value;
            }
        }
        self.ssh_problem = None;
    }

    /// Recomputes the public key and fingerprint from the current private key field, updating
    /// `ssh_problem` if parsing fails. Returns whether any displayed field value changed.
    pub(super) fn follow_private_key(&mut self) -> bool {
        let private_key = self.value(FieldRole::SshPrivateKey).unwrap_or_default();
        let (public_key, fingerprint, problem) = if private_key.trim().is_empty() {
            let problem = "SSH key items require a private key".to_owned();
            (String::new(), String::new(), Some(problem))
        } else {
            match read_ssh_key(&private_key) {
                Ok(key) => (key.public_key, key.fingerprint, None),
                Err(error) => (String::new(), String::new(), Some(error.to_string())),
            }
        };
        let mut changed = false;
        for (role, value) in [
            (FieldRole::SshPublicKey, public_key),
            (FieldRole::SshFingerprint, fingerprint),
        ] {
            if let Some(field) = self.fields.iter_mut().find(|field| field.role == role)
                && field.value != value
            {
                field.value = value;
                changed = true;
            }
        }
        self.ssh_problem = problem;
        changed
    }

    /// Returns a validation error message if the draft cannot be saved yet.
    pub(super) fn problem(&self) -> Option<String> {
        if self.name.trim().is_empty() {
            Some("item name is required".into())
        } else if self
            .custom_fields()
            .iter()
            .any(|field| field.name.trim().is_empty())
        {
            Some("custom field name is required".into())
        } else if self
            .custom_fields()
            .iter()
            .any(|field| field.kind == Some(FieldKind::Linked) && field.linked_id.is_none())
        {
            Some("a linked field must select a target field".into())
        } else {
            self.ssh_problem.clone()
        }
    }
}

/// Returns whether `role` represents any kind of custom field.
pub(super) fn is_custom(role: FieldRole) -> bool {
    matches!(
        role,
        FieldRole::Custom | FieldRole::CustomBoolean | FieldRole::CustomLinked
    )
}

/// Constructs a choice-based custom field (boolean or linked), preserving any existing value in
/// the options list.
fn custom_field(role: FieldRole, kind: ItemKind, value: Option<&str>) -> DraftField {
    let (mut choices, fallback) = match role {
        FieldRole::CustomBoolean => (vec!["false".to_owned(), "true".to_owned()], "false"),
        _ => (linkable(kind), ""),
    };
    let value = value.filter(|value| !value.is_empty()).unwrap_or(fallback);
    if !value.is_empty() && !choices.iter().any(|choice| choice == value) {
        choices.push(value.to_owned());
    }
    DraftField {
        choices,
        ..DraftField::new(role, Some(value), false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::tests::{login_item, rows};

    #[test]
    fn a_draft_says_which_groups_its_fields_are_edited_in() {
        let shape = |draft: &Draft| -> Vec<(FieldGroup, usize, bool)> {
            draft
                .groups()
                .into_iter()
                .map(|group| (group.group, group.fields.len(), !group.adds.is_empty()))
                .collect()
        };
        use FieldGroup::{Custom, Main, Notes, Websites};

        // A new login has Main, an initial Websites field, an empty Custom group, and Notes.
        let login = Draft::new(ItemKind::Login, Vec::new(), None);
        // Addable roles per group: URIs under Websites; text, boolean, and linked under Custom.
        let adds: Vec<Vec<FieldRole>> =
            login.groups().into_iter().map(|group| group.adds).collect();
        assert_eq!(
            adds,
            [
                vec![],
                vec![FieldRole::Uri],
                vec![
                    FieldRole::Custom,
                    FieldRole::CustomBoolean,
                    FieldRole::CustomLinked
                ],
                vec![],
            ]
        );
        // Secure notes have no linkable built-in fields.
        let note = Draft::new(ItemKind::SecureNote, Vec::new(), None);
        assert!(
            note.groups()
                .iter()
                .any(|group| group.adds == [FieldRole::Custom, FieldRole::CustomBoolean])
        );
        // Generator actions and URI match-rule support per field.
        let made: Vec<Option<Makes>> = login.fields.iter().map(DraftField::makes).collect();
        assert_eq!(made[..3], [None, Some(Makes::Password), None]);
        let matched: Vec<bool> = login
            .fields
            .iter()
            .map(DraftField::chooses_matching)
            .collect();
        assert_eq!(matched, [false, false, false, true, false]);
        // Only the authenticator key can be scanned from a QR code.
        let scanned: Vec<bool> = login.fields.iter().map(DraftField::scans).collect();
        assert_eq!(scanned, [false, false, true, false, false]);
        assert!(!note.fields.iter().any(DraftField::scans));
        let key = Draft::new(ItemKind::SshKey, Vec::new(), None);
        assert_eq!(
            key.fields
                .iter()
                .filter_map(DraftField::makes)
                .collect::<Vec<_>>(),
            [Makes::SshKey]
        );
        assert_eq!(
            shape(&login),
            [
                (Main, 3, false),
                (Websites, 1, true),
                (Custom, 0, true),
                (Notes, 1, false)
            ]
        );
        // Every field appears in exactly one group in original order.
        let placed: Vec<usize> = login
            .groups()
            .into_iter()
            .flat_map(|group| group.fields)
            .collect();
        assert_eq!(placed, (0..login.fields.len()).collect::<Vec<_>>());

        // Secure notes have no Main or Websites groups.
        let note = Draft::new(ItemKind::SecureNote, Vec::new(), None);
        assert_eq!(shape(&note), [(Custom, 0, true), (Notes, 1, false)]);

        // Removing the last URI keeps an empty Websites group after Main so new URIs can be added.
        let mut bare = login.clone();
        bare.fields.retain(|field| field.role != FieldRole::Uri);
        assert_eq!(
            shape(&bare),
            [
                (Main, 3, false),
                (Websites, 0, true),
                (Custom, 0, true),
                (Notes, 1, false)
            ]
        );
    }

    #[test]
    fn a_draft_has_every_field_that_can_be_edited_whether_or_not_it_has_a_value() {
        let draft = Draft::of(&login_item(), vec!["Work".into()]);
        assert_eq!(draft.name, "GitHub");
        assert_eq!(draft.folder.as_deref(), Some("Work"));
        assert!(draft.favorite);
        assert_eq!(
            rows(&draft),
            [
                (FieldRole::Username, "", "octocat", false),
                (FieldRole::Password, "", "hunter2", true),
                // TOTP secret, not a generated code.
                (
                    FieldRole::Totp,
                    "",
                    "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
                    true
                ),
                (FieldRole::Uri, "", "https://github.com", false),
                (FieldRole::Uri, "", "https://gist.github.com", false),
                (FieldRole::Custom, "Plan", "free", false),
                (FieldRole::Custom, "PIN", "1234", true),
                (FieldRole::Notes, "", "a note", false),
            ]
        );

        // An empty login still exposes all login fields plus one blank URI row.
        let mut bare = login_item();
        bare.notes = None;
        bare.fields.clear();
        bare.login = None;
        assert_eq!(
            rows(&Draft::of(&bare, Vec::new())),
            [
                (FieldRole::Username, "", "", false),
                (FieldRole::Password, "", "", true),
                (FieldRole::Totp, "", "", true),
                (FieldRole::Uri, "", "", false),
                (FieldRole::Notes, "", "", false),
            ]
        );
        assert_eq!(
            rows(&Draft::new(ItemKind::Login, Vec::new(), None)),
            rows(&Draft::of(&bare, Vec::new()))
        );

        // Secure notes expose only custom fields and notes.
        let mut note = login_item();
        note.kind = ItemKind::SecureNote;
        note.login = None;
        let draft = Draft::of(&note, Vec::new());
        assert_eq!(
            rows(&draft),
            [
                (FieldRole::Custom, "Plan", "free", false),
                (FieldRole::Custom, "PIN", "1234", true),
                (FieldRole::Notes, "", "a note", false),
            ]
        );
        assert!(!draft.can_add(FieldRole::Uri));
        assert!(draft.can_add(FieldRole::Custom));
        assert!(draft.can_add(FieldRole::CustomBoolean));
        // Secure notes have no built-in fields to link to.
        assert!(!draft.can_add(FieldRole::CustomLinked));
        assert!(!draft.can_add(FieldRole::Password));
    }

    #[test]
    fn fields_are_added_after_the_last_of_their_kind_and_only_those_can_go_again() {
        let mut draft = Draft::of(&login_item(), Vec::new());
        assert!(draft.add(FieldRole::Uri));
        assert!(draft.add(FieldRole::Custom));
        assert!(!draft.add(FieldRole::Username));
        assert!(!draft.add(FieldRole::Notes));
        let roles: Vec<FieldRole> = draft.fields.iter().map(|field| field.role).collect();
        assert_eq!(
            roles,
            [
                FieldRole::Username,
                FieldRole::Password,
                FieldRole::Totp,
                FieldRole::Uri,
                FieldRole::Uri,
                FieldRole::Uri,
                FieldRole::Custom,
                FieldRole::Custom,
                FieldRole::Custom,
                FieldRole::Notes,
            ]
        );
        assert_eq!(draft.fields[5].value, "", "new URI should be appended last");
        assert_eq!(
            draft.fields[8].label, "",
            "new custom field should be appended last"
        );
        let removable: Vec<usize> = (0..draft.fields.len() + 1)
            .filter(|&index| draft.can_remove(index))
            .collect();
        assert_eq!(removable, [3, 4, 5, 6, 7, 8]);

        // When no custom fields exist yet, the first one is inserted before Notes.
        let mut note = login_item();
        note.kind = ItemKind::SecureNote;
        note.login = None;
        note.fields.clear();
        let mut draft = Draft::of(&note, Vec::new());
        assert!(draft.add(FieldRole::Custom));
        let roles: Vec<FieldRole> = draft.fields.iter().map(|field| field.role).collect();
        assert_eq!(roles, [FieldRole::Custom, FieldRole::Notes]);
    }
}
