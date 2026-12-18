//! Server wire types, decrypted client views, and item lookup.

use std::{borrow::Cow, collections::HashMap};

use data_encoding::BASE64;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    crypto::{ItemCrypto, KeyRing, PasskeyKey},
    error::{Error, Result},
    passkey::{self, PasskeyFacts, PasskeyView},
    store::unix_seconds,
    totp,
    write::Property,
};

// ---------------------------------------------------------------------------------------------
// Wire format: the parts of a sync response that this client reads. Text fields are still
// encrypted here. Unknown fields are ignored, and the raw response is what gets cached on disk,
// so nothing the server sent is lost.
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SyncData {
    pub profile: Profile,
    #[serde(default, deserialize_with = "null_as_default")]
    pub folders: Vec<Folder>,
    /// Kept as raw JSON so one unparseable item does not hide the rest of the vault.
    #[serde(default, deserialize_with = "null_as_default")]
    pub ciphers: Vec<serde_json::Value>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub collections: Vec<Collection>,
    /// The account's Sends, kept as raw JSON for the same reason. See [`crate::send`].
    #[serde(default, deserialize_with = "null_as_default")]
    pub sends: Vec<serde_json::Value>,
    /// User and global equivalent domain groups used for autofill matching.
    /// Kept as raw JSON; see [`crate::autofill::Equivalents`].
    #[serde(default)]
    pub domains: Option<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Profile {
    pub id: Option<String>,
    pub key: Option<String>,
    pub private_key: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub organizations: Vec<ProfileOrganization>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProfileOrganization {
    pub id: String,
    pub name: Option<String>,
    pub key: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Folder {
    pub id: String,
    pub name: Option<String>,
}

/// An organization collection. Its name is encrypted with the organization's key.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Collection {
    pub id: String,
    pub organization_id: Option<String>,
    pub name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Cipher {
    pub id: String,
    pub organization_id: Option<String>,
    pub folder_id: Option<String>,
    #[serde(rename = "type")]
    pub kind: u32,
    /// Per-item key wrapped with the user or organization key. Newer clients create one per
    /// item; older items omit it and encrypt fields directly with the user or organization key.
    pub key: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub favorite: bool,
    /// Non-zero when the item requires master password reprompt before revealing secrets.
    #[serde(default, deserialize_with = "null_as_default")]
    pub reprompt: u32,
    /// Collection IDs for organization-owned items.
    #[serde(default, deserialize_with = "null_as_default")]
    pub collection_ids: Vec<String>,
    pub deleted_date: Option<String>,
    pub creation_date: Option<String>,
    pub revision_date: Option<String>,
    /// In the newer format, the sealed item payload stored as a JSON string. Some servers also
    /// populate this with a legacy object copy of the item fields, which is ignored.
    pub data: Option<serde_json::Value>,
    /// Files attached to the item. Filenames are encrypted with the item key in both formats;
    /// file contents are downloaded separately.
    #[serde(default, deserialize_with = "null_as_default")]
    pub attachments: Vec<Attachment>,
    /// Legacy format item fields, each individually encrypted.
    #[serde(flatten)]
    pub contents: Contents,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Attachment {
    pub id: Option<String>,
    pub file_name: Option<String>,
    /// Attachment key wrapped with the item key; absent on older attachments.
    pub key: Option<String>,
    /// Size in bytes (servers may serialize this as a string or number).
    pub size: Option<serde_json::Value>,
}

/// Additional non-secret login metadata used for autofill matching.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct FillFacts {
    /// URI match mode for each URI in the item summary, in order.
    pub matches: Vec<UriMatch>,
    pub has_password: bool,
    /// Whether the login has a TOTP authenticator key.
    pub has_code: bool,
    /// Whether the item requires master password reprompt.
    pub reprompt: bool,
    /// Whether the login holds a passkey, of any kind. A login keeps one.
    pub holds_passkey: bool,
    /// The login's passkeys that this client can sign in with.
    pub passkeys: Vec<PasskeyFacts>,
}

/// Decrypted or per-field encrypted item payload. In the legacy format every string field is
/// encrypted; in the newer sealed-blob format fields are already plaintext.
#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Contents {
    pub name: Option<String>,
    pub notes: Option<String>,
    pub login: Option<Login>,
    pub card: Option<Card>,
    pub identity: Option<Identity>,
    pub ssh_key: Option<SshKey>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub fields: Vec<Field>,
    /// Previous passwords for this item, newest first.
    #[serde(default, deserialize_with = "null_as_default")]
    pub password_history: Vec<PastPassword>,
}

/// A historical password entry on an item.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PastPassword {
    pub password: Option<String>,
    /// Timestamp when this password was replaced.
    pub last_used_date: Option<String>,
}

/// Envelope stored in a newer-format item's `data` field.
#[derive(Deserialize)]
struct SealedBlob {
    format_version: u32,
    wrapped_cek: String,
    envelope: String,
}

/// The contents of a version 1 blob. The type-specific part is a map tagged with the item type,
/// for example `{"type": "login", "username": ...}`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BlobV1 {
    name: Option<String>,
    notes: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    type_data: serde_json::Map<String, serde_json::Value>,
    #[serde(default, deserialize_with = "null_as_default")]
    fields: Vec<Field>,
    #[serde(default, deserialize_with = "null_as_default")]
    password_history: Vec<PastPassword>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Login {
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub uris: Vec<LoginUri>,
    /// The login's passkeys. Official clients keep at most one, and use only the first.
    #[serde(default, deserialize_with = "null_as_default")]
    pub fido2_credentials: Vec<Fido2Credential>,
}

/// A passkey (a WebAuthn credential) kept in a login. Every text field is encrypted in the
/// legacy format; see [`crate::passkey`] for what each holds.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Fido2Credential {
    pub credential_id: Option<String>,
    pub key_type: Option<String>,
    pub key_algorithm: Option<String>,
    pub key_curve: Option<String>,
    /// The private key. Read only to sign with; see [`Cipher::passkey_key`].
    pub key_value: Option<String>,
    pub rp_id: Option<String>,
    pub rp_name: Option<String>,
    pub user_handle: Option<String>,
    pub user_name: Option<String>,
    pub user_display_name: Option<String>,
    /// The signature counter and whether the passkey is discoverable are text like the rest,
    /// but a sealed item could hold a number or a boolean, so either is taken.
    #[serde(default, deserialize_with = "text_of_any")]
    pub counter: Option<String>,
    #[serde(default, deserialize_with = "text_of_any")]
    pub discoverable: Option<String>,
    /// When the passkey was created. Never encrypted.
    pub creation_date: Option<String>,
}

/// Reads text that may have been written as a number or a boolean.
fn text_of_any<'de, D>(deserializer: D) -> std::result::Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(match serde_json::Value::deserialize(deserializer)? {
        serde_json::Value::String(text) => Some(text),
        serde_json::Value::Number(number) => Some(number.to_string()),
        serde_json::Value::Bool(yes) => Some(yes.to_string()),
        _ => None,
    })
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LoginUri {
    pub uri: Option<String>,
    /// Encrypted SHA-256 checksum of the URI. See [`Cipher::keeps_address`].
    pub uri_checksum: Option<String>,
    /// URI match rule as sent by the server; see [`UriMatch::from_wire`].
    #[serde(rename = "match", default)]
    pub matching: Option<serde_json::Value>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Card {
    pub cardholder_name: Option<String>,
    pub brand: Option<String>,
    pub number: Option<String>,
    pub exp_month: Option<String>,
    pub exp_year: Option<String>,
    pub code: Option<String>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Identity {
    pub title: Option<String>,
    pub first_name: Option<String>,
    pub middle_name: Option<String>,
    pub last_name: Option<String>,
    pub address1: Option<String>,
    pub address2: Option<String>,
    pub address3: Option<String>,
    pub city: Option<String>,
    pub state: Option<String>,
    pub postal_code: Option<String>,
    pub country: Option<String>,
    pub company: Option<String>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub ssn: Option<String>,
    pub username: Option<String>,
    pub passport_number: Option<String>,
    pub license_number: Option<String>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SshKey {
    pub private_key: Option<String>,
    pub public_key: Option<String>,
    // Legacy items use `keyFingerprint`; sealed blobs use `fingerprint`. Accept both in case a
    // server sends both fields.
    key_fingerprint: Option<String>,
    fingerprint: Option<String>,
}

impl SshKey {
    /// Returns the key fingerprint from whichever wire field was populated.
    fn fingerprint(&self) -> Option<&str> {
        self.key_fingerprint
            .as_deref()
            .or(self.fingerprint.as_deref())
    }
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Field {
    pub name: Option<String>,
    pub value: Option<String>,
    #[serde(rename = "type", default, deserialize_with = "null_as_default")]
    pub kind: u32,
    /// Target built-in field ID for linked custom fields (parsed as a number when present).
    #[serde(default)]
    pub linked_id: Option<serde_json::Value>,
}

/// Treats an explicit JSON `null` the same as a missing field.
pub(crate) fn null_as_default<'de, D, T>(deserializer: D) -> std::result::Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

// ---------------------------------------------------------------------------------------------
// Views: decrypted plain data returned to clients and sent as JSON over the agent socket.
// ---------------------------------------------------------------------------------------------

/// Kind of vault item.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    /// A username and password, typically for a website or app.
    Login,
    /// Free-form encrypted text.
    SecureNote,
    /// A payment card.
    Card,
    /// Personal information.
    Identity,
    /// An SSH key pair.
    SshKey,
    /// An item type not recognized by this client.
    Other,
}

impl ItemKind {
    fn from_wire(kind: u32) -> Self {
        match kind {
            1 => ItemKind::Login,
            2 => ItemKind::SecureNote,
            3 => ItemKind::Card,
            4 => ItemKind::Identity,
            5 => ItemKind::SshKey,
            _ => ItemKind::Other,
        }
    }

    /// Returns the Bitwarden protocol numeric ID for supported item types.
    pub(crate) fn wire(self) -> Option<u32> {
        match self {
            ItemKind::Login => Some(1),
            ItemKind::SecureNote => Some(2),
            ItemKind::Card => Some(3),
            ItemKind::Identity => Some(4),
            ItemKind::SshKey => Some(5),
            ItemKind::Other => None,
        }
    }
}

/// How a login URI is matched against a page URL during autofill (see [`crate::autofill`]).
/// Preserved when displaying, editing, and updating items.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UriMatch {
    /// Use the default matching strategy (base domain).
    #[default]
    Default,
    /// Match the registrable base domain (e.g. `example.com` matches `login.example.com`).
    Domain,
    /// Match the exact hostname and port.
    Host,
    /// Match when the page URL starts with this URI.
    StartsWith,
    /// Match only when the full URLs are identical.
    Exact,
    /// Match the page URL against this regular expression.
    RegularExpression,
    /// Never match automatically (keep URI for reference only).
    Never,
}

impl UriMatch {
    /// Returns the Bitwarden protocol numeric ID (`None` for [`UriMatch::Default`]).
    pub fn wire(self) -> Option<u32> {
        match self {
            UriMatch::Default => None,
            UriMatch::Domain => Some(0),
            UriMatch::Host => Some(1),
            UriMatch::StartsWith => Some(2),
            UriMatch::Exact => Some(3),
            UriMatch::RegularExpression => Some(4),
            UriMatch::Never => Some(5),
        }
    }

    /// Converts a Bitwarden protocol match ID into a [`UriMatch`].
    pub fn from_wire_id(id: u32) -> Option<Self> {
        [
            UriMatch::Domain,
            UriMatch::Host,
            UriMatch::StartsWith,
            UriMatch::Exact,
            UriMatch::RegularExpression,
            UriMatch::Never,
        ]
        .into_iter()
        .find(|matching| matching.wire() == Some(id))
    }

    /// Parses a wire JSON value into a [`UriMatch`], falling back to [`UriMatch::Default`] for
    /// missing or unrecognized values.
    pub(crate) fn from_wire(value: Option<&serde_json::Value>) -> Self {
        value
            .and_then(serde_json::Value::as_u64)
            .and_then(|id| u32::try_from(id).ok())
            .and_then(Self::from_wire_id)
            .unwrap_or_default()
    }
}

/// Non-secret summary of a vault item, used for listing and search.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemSummary {
    /// Server-assigned item ID.
    pub id: String,
    /// Item name.
    pub name: String,
    /// Item type.
    #[serde(rename = "type")]
    pub kind: ItemKind,
    /// Login username, if present.
    pub username: Option<String>,
    /// Folder name, if assigned to a folder.
    pub folder: Option<String>,
    /// Owning organization name, if shared.
    pub organization: Option<String>,
    /// Login URIs.
    pub uris: Vec<String>,
    /// Whether the item is marked as a favorite.
    pub favorite: bool,
    /// Whether the item is in the trash.
    pub trashed: bool,
    /// IDs of organization collections containing this item.
    #[serde(default)]
    pub collection_ids: Vec<String>,
}

impl ItemSummary {
    /// Returns whether the lowercased `needle` appears in the item's name, username, or URIs.
    /// An empty `needle` matches all items.
    pub(crate) fn mentions(&self, needle: &str) -> bool {
        needle.is_empty()
            || self.name.to_lowercase().contains(needle)
            || self
                .username
                .as_ref()
                .is_some_and(|username| username.to_lowercase().contains(needle))
            || self
                .uris
                .iter()
                .any(|uri| uri.to_lowercase().contains(needle))
    }
}

/// A fully decrypted vault item. Deliberately omits `Debug` so secrets cannot be logged.
#[derive(Clone, Serialize, Deserialize)]
pub struct Item {
    /// Server-assigned item ID.
    pub id: String,
    /// Item name.
    pub name: String,
    /// Item type.
    #[serde(rename = "type")]
    pub kind: ItemKind,
    /// Folder name, if assigned.
    pub folder: Option<String>,
    /// Owning organization name, if shared.
    pub organization: Option<String>,
    /// Whether the item is marked as a favorite.
    pub favorite: bool,
    /// Whether the item is in the trash.
    pub trashed: bool,
    /// Item notes.
    pub notes: Option<String>,
    /// Login fields (present for logins).
    pub login: Option<LoginView>,
    /// Payment card fields (present for cards).
    pub card: Option<CardView>,
    /// Identity fields (present for identities).
    pub identity: Option<IdentityView>,
    /// SSH key fields (present for SSH keys).
    pub ssh_key: Option<SshKeyView>,
    /// Custom fields, in order.
    pub fields: Vec<FieldView>,
    /// File attachments.
    #[serde(default)]
    pub attachments: Vec<AttachmentView>,
    /// Creation timestamp in seconds since the Unix epoch, if provided by the server.
    #[serde(default)]
    pub created: Option<u64>,
    /// Last modification timestamp in seconds since the Unix epoch, if provided by the server.
    #[serde(default)]
    pub revised: Option<u64>,
    /// Whether the item requires master password reprompt before revealing secrets.
    /// The CLI does not enforce reprompt; see `cli/README.md`.
    #[serde(default)]
    pub reprompt: bool,
    /// Previous passwords for this item, newest first.
    #[serde(default)]
    pub password_history: Vec<PastPasswordView>,
    /// Names of organization collections containing this item.
    #[serde(default)]
    pub collections: Vec<String>,
}

/// A previous password recorded in an item's password history.
#[derive(Clone, Serialize, Deserialize)]
pub struct PastPasswordView {
    /// Historical password value.
    pub password: String,
    /// Timestamp when this password was replaced, in seconds since the Unix epoch.
    pub last_used: Option<u64>,
}

/// An organization collection displayed in client navigation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionView {
    /// Server-assigned collection ID.
    pub id: String,
    /// Collection name (`/` denotes nested collections by convention).
    pub name: String,
    /// Name of the owning organization.
    pub organization: Option<String>,
}

/// Metadata for a file attached to an item.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentView {
    /// Server-assigned attachment ID.
    pub id: String,
    /// Decrypted filename.
    pub file_name: String,
    /// Size of the encrypted file in bytes, if reported by the server.
    pub size: Option<u64>,
}

/// Decrypted login fields.
#[derive(Clone, Serialize, Deserialize)]
pub struct LoginView {
    /// Username.
    pub username: Option<String>,
    /// Password.
    pub password: Option<String>,
    /// Stored authenticator secret (base32 key, `otpauth://` URI, or `steam://` URI).
    pub totp: Option<String>,
    /// Associated URIs.
    pub uris: Vec<String>,
    /// URI match rule for each URI in `uris`, in the same order.
    #[serde(default)]
    pub uri_matches: Vec<UriMatch>,
    /// The login's passkeys, without their private keys, which never leave the core.
    #[serde(default)]
    pub passkeys: Vec<PasskeyView>,
}

/// The card part of an item.
#[derive(Clone, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct CardView {
    pub cardholder_name: Option<String>,
    pub brand: Option<String>,
    pub number: Option<String>,
    pub exp_month: Option<String>,
    pub exp_year: Option<String>,
    pub code: Option<String>,
}

/// The identity part of an item.
#[derive(Clone, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct IdentityView {
    pub title: Option<String>,
    pub first_name: Option<String>,
    pub middle_name: Option<String>,
    pub last_name: Option<String>,
    pub address1: Option<String>,
    pub address2: Option<String>,
    pub address3: Option<String>,
    pub city: Option<String>,
    pub state: Option<String>,
    pub postal_code: Option<String>,
    pub country: Option<String>,
    pub company: Option<String>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub ssn: Option<String>,
    pub username: Option<String>,
    pub passport_number: Option<String>,
    pub license_number: Option<String>,
}

/// The SSH key part of an item.
#[derive(Clone, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct SshKeyView {
    pub private_key: Option<String>,
    pub public_key: Option<String>,
    pub fingerprint: Option<String>,
}

/// One custom field.
#[derive(Clone, Serialize, Deserialize)]
pub struct FieldView {
    /// The field's label.
    pub name: String,
    /// The field's value.
    pub value: Option<String>,
    /// How the field is meant to be shown.
    #[serde(rename = "type")]
    pub kind: FieldKind,
    /// Protocol ID of the target built-in field for linked custom fields.
    #[serde(default)]
    pub linked_id: Option<u32>,
}

/// How a custom field is meant to be shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldKind {
    /// Plain text.
    Text,
    /// Text that should be concealed.
    Hidden,
    /// `true` or `false`.
    Boolean,
    /// A reference to one of the item's built-in fields.
    Linked,
}

/// A second factor that an account can require at login.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TwoFactorProvider {
    /// A code from an authenticator app.
    Authenticator,
    /// A code sent by email.
    Email,
    /// Duo.
    Duo,
    /// A YubiKey one-time password.
    Yubikey,
    /// Duo, configured by an organization.
    OrganizationDuo,
    /// A passkey or security key.
    WebAuthn,
    /// An unrecognized provider, identified by its Bitwarden protocol ID.
    Other(u32),
}

impl TwoFactorProvider {
    /// Returns the provider's numeric ID in the Bitwarden protocol.
    pub fn wire_id(self) -> u32 {
        match self {
            TwoFactorProvider::Authenticator => 0,
            TwoFactorProvider::Email => 1,
            TwoFactorProvider::Duo => 2,
            TwoFactorProvider::Yubikey => 3,
            TwoFactorProvider::OrganizationDuo => 6,
            TwoFactorProvider::WebAuthn => 7,
            TwoFactorProvider::Other(id) => id,
        }
    }

    /// Converts a Bitwarden protocol numeric ID into a [`TwoFactorProvider`].
    pub fn from_wire_id(id: u32) -> Self {
        match id {
            0 => TwoFactorProvider::Authenticator,
            1 => TwoFactorProvider::Email,
            2 => TwoFactorProvider::Duo,
            3 => TwoFactorProvider::Yubikey,
            6 => TwoFactorProvider::OrganizationDuo,
            7 => TwoFactorProvider::WebAuthn,
            other => TwoFactorProvider::Other(other),
        }
    }

    /// Returns whether this client supports completing login with this provider.
    /// Supported providers accept a typed code; others require a browser or hardware protocol.
    pub fn is_supported(self) -> bool {
        matches!(
            self,
            TwoFactorProvider::Authenticator
                | TwoFactorProvider::Email
                | TwoFactorProvider::Yubikey
        )
    }

    /// Selects which providers to show in the two-step login UI, preserving server order:
    /// returns supported providers if any exist, otherwise all providers so the user can see
    /// why login cannot proceed.
    pub fn offered(account_has: &[TwoFactorProvider]) -> Vec<TwoFactorProvider> {
        let usable: Vec<_> = account_has
            .iter()
            .copied()
            .filter(|provider| provider.is_supported())
            .collect();
        if usable.is_empty() {
            account_has.to_vec()
        } else {
            usable
        }
    }

    /// Returns supported providers for clients that cannot display unsupported options, or an
    /// [`Error::Unsupported`] explaining why login cannot continue.
    pub fn usable(account_has: &[TwoFactorProvider]) -> Result<Vec<TwoFactorProvider>> {
        let offered = Self::offered(account_has);
        if offered.iter().any(|provider| provider.is_supported()) {
            Ok(offered)
        } else {
            Err(Error::Unsupported(
                "this account's two-step login methods all require a browser or security key, \
                 which this client does not support yet"
                    .into(),
            ))
        }
    }
}

/// The user's answer to a two-step login challenge.
#[derive(Clone, Serialize, Deserialize)]
pub struct TwoFactorAnswer {
    /// Which provider the code is for.
    pub provider: TwoFactorProvider,
    /// The code the user entered.
    pub code: String,
}

// ---------------------------------------------------------------------------------------------
// Decryption
// ---------------------------------------------------------------------------------------------

/// Decrypted folder, organization, and collection names indexed by ID.
#[derive(Default)]
pub(crate) struct Directory {
    pub folders: HashMap<String, String>,
    pub organizations: HashMap<String, String>,
    /// Collections indexed by ID.
    pub collections: HashMap<String, CollectionView>,
}

impl Directory {
    /// Returns the ID of the unique folder with the exact name `name`.
    pub(crate) fn folder_id(&self, name: &str) -> Result<String> {
        let mut matching = self
            .folders
            .iter()
            .filter(|(_, folder)| folder.as_str() == name);
        match (matching.next(), matching.next()) {
            (Some((id, _)), None) => Ok(id.clone()),
            (None, _) => Err(Error::NotFound(format!("folder {name}"))),
            (Some(_), Some(_)) => Err(Error::InvalidInput(format!(
                "multiple folders are named \"{name}\""
            ))),
        }
    }

    /// Decrypts folder and collection names and collects organization names.
    /// Undecryptable folders or collections are skipped so the rest of the vault stays usable.
    pub(crate) fn build(data: &SyncData, keys: &KeyRing) -> Self {
        let mut directory = Directory::default();
        for folder in &data.folders {
            let name = keys
                .for_item(None, None)
                .and_then(|decryptor| decryptor.optional(folder.name.as_deref()));
            if let Ok(Some(name)) = name {
                directory.folders.insert(folder.id.clone(), name);
            }
        }
        for organization in &data.profile.organizations {
            if let Some(name) = &organization.name {
                directory
                    .organizations
                    .insert(organization.id.clone(), name.clone());
            }
        }
        // Collection names are encrypted with their organization's key; skip any that fail
        // to decrypt rather than failing the whole directory build.
        for collection in &data.collections {
            let organization = collection.organization_id.as_deref();
            let name = organization
                .and_then(|id| Uuid::parse_str(id).ok())
                .and_then(|id| keys.for_item(Some(id), None).ok())
                .and_then(|crypto| crypto.optional(collection.name.as_deref()).ok().flatten());
            if let Some(name) = name {
                directory.collections.insert(
                    collection.id.clone(),
                    CollectionView {
                        id: collection.id.clone(),
                        name,
                        organization: organization
                            .and_then(|id| directory.organizations.get(id).cloned()),
                    },
                );
            }
        }
        directory
    }
}

impl Cipher {
    fn organization(&self) -> Result<Option<Uuid>> {
        self.organization_id
            .as_deref()
            .map(|id| {
                Uuid::parse_str(id)
                    .map_err(|_| Error::Crypto("item has a malformed organization ID".into()))
            })
            .transpose()
    }

    fn base_summary(&self, name: String, directory: &Directory) -> ItemSummary {
        ItemSummary {
            id: self.id.clone(),
            name,
            kind: ItemKind::from_wire(self.kind),
            username: None,
            folder: self
                .folder_id
                .as_ref()
                .and_then(|id| directory.folders.get(id).cloned()),
            organization: self
                .organization_id
                .as_ref()
                .and_then(|id| directory.organizations.get(id).cloned()),
            uris: Vec::new(),
            favorite: self.favorite,
            trashed: self.deleted_date.is_some(),
            // Keep only collections that decrypted successfully.
            collection_ids: self
                .collection_ids
                .iter()
                .filter(|id| directory.collections.contains_key(*id))
                .cloned()
                .collect(),
        }
    }

    /// The key context for this item's fields: the owner's key, or the item's own key if it
    /// has one.
    pub(crate) fn crypto<'a>(&self, keys: &'a KeyRing) -> Result<ItemCrypto<'a>> {
        keys.for_item(self.organization()?, self.key.as_deref())
    }

    /// Verifies that a freshly fetched copy `fresh` uses the same encryption keys as this
    /// previously synced copy.
    ///
    /// Edits encrypt new values under the keys declared on `fresh`. Without this check, a
    /// malicious server could return an item claiming an organization key it generated and
    /// decrypt newly written fields. Legitimate re-keying or moves from another client are
    /// resolved by syncing first.
    pub(crate) fn check_same_keys(&self, fresh: &Cipher) -> Result<()> {
        let same_owner = match (&self.organization_id, &fresh.organization_id) {
            (None, None) => true,
            (Some(one), Some(other)) => one.eq_ignore_ascii_case(other),
            _ => false,
        };
        if self.id.eq_ignore_ascii_case(&fresh.id) && same_owner && self.key == fresh.key {
            Ok(())
        } else {
            Err(Error::Server(
                "the server returned the item under different encryption keys, so nothing was \
                 changed; sync, inspect the item again, and retry"
                    .into(),
            ))
        }
    }

    /// Returns whether this item uses the newer sealed-blob format.
    pub(crate) fn is_sealed(&self) -> bool {
        self.sealed_blob().is_some()
    }

    /// Parses the sealed-blob envelope if this item uses the newer format.
    ///
    /// Bitwarden's hosted service also populates `data` with a JSON string on legacy items
    /// (a legacy copy of the item fields), so only strings matching [`SealedBlob`] count.
    fn sealed_blob(&self) -> Option<SealedBlob> {
        let text = self.data.as_ref()?.as_str()?;
        serde_json::from_str(text).ok()
    }

    /// Returns the item's contents and a field reader for either format.
    ///
    /// Legacy items return encrypted contents and a decrypting reader so fields can be
    /// decrypted lazily. Sealed-blob items are decrypted upfront and returned as plaintext.
    fn open<'a>(&'a self, keys: &'a KeyRing) -> Result<(Cow<'a, Contents>, Reader<'a>)> {
        let decryptor = keys.for_item(self.organization()?, self.key.as_deref())?;
        let Some(sealed) = self.sealed_blob() else {
            return Ok((Cow::Borrowed(&self.contents), Reader::Encrypted(decryptor)));
        };
        if sealed.format_version != 1 {
            return Err(Error::Unsupported(format!(
                "item uses unsupported blob format {}",
                sealed.format_version
            )));
        }
        let unreadable =
            |_| Error::Crypto("item's sealed contents have an unexpected format".into());
        let blob: BlobV1 =
            serde_json::from_value(decryptor.open_blob(&sealed.wrapped_cek, &sealed.envelope)?)
                .map_err(unreadable)?;

        let mut contents = Contents {
            name: blob.name,
            notes: blob.notes,
            fields: blob.fields,
            password_history: blob.password_history,
            ..Contents::default()
        };
        let kind = blob
            .type_data
            .get("type")
            .and_then(|kind| kind.as_str())
            .unwrap_or_default()
            .to_owned();
        let data = serde_json::Value::Object(blob.type_data);
        match kind.as_str() {
            "login" => contents.login = Some(serde_json::from_value(data).map_err(unreadable)?),
            "card" => contents.card = Some(serde_json::from_value(data).map_err(unreadable)?),
            "identity" => {
                contents.identity = Some(serde_json::from_value(data).map_err(unreadable)?);
            }
            "sshKey" => contents.ssh_key = Some(serde_json::from_value(data).map_err(unreadable)?),
            // Notes have no type-specific fields, and newer types are shown by name and notes.
            _ => {}
        }
        Ok((Cow::Owned(contents), Reader::Plain))
    }

    /// Decrypts only what is needed to list and find the item.
    ///
    /// For an item in the older format, no secret is decrypted. An item in the newer format is
    /// sealed as a whole, so it is opened and everything but the outline is dropped again.
    #[cfg(test)]
    pub(crate) fn summary(&self, keys: &KeyRing, directory: &Directory) -> Result<ItemSummary> {
        Ok(self.outline(keys, directory)?.0)
    }

    /// Decrypts the item summary and, for logins, non-secret autofill metadata.
    /// Only inspects URI match rules, whether password/TOTP fields are non-empty, and what
    /// identifies each passkey (its website, credential ID, and account), without decrypting
    /// secrets on legacy items: a passkey's private key is read only to sign with.
    pub(crate) fn outline(
        &self,
        keys: &KeyRing,
        directory: &Directory,
    ) -> Result<(ItemSummary, Option<FillFacts>)> {
        let (contents, mut reader) = self.open(keys)?;
        let mut matches = Vec::new();
        let summary = self.summarize(&contents, &mut reader, directory, &mut matches)?;
        let facts = contents.login.as_ref().map(|login| FillFacts {
            matches,
            has_password: login.password.as_deref().is_some_and(|it| !it.is_empty()),
            has_code: login.totp.as_deref().is_some_and(|it| !it.is_empty()),
            reprompt: self.reprompt != 0,
            holds_passkey: !login.fido2_credentials.is_empty(),
            passkeys: passkeys_of(login, &mut reader)
                .into_iter()
                .filter_map(|(view, usable)| usable.then(|| view.facts()).flatten())
                .collect(),
        });
        Ok((summary, facts))
    }

    /// Reads the private key of the login's passkey with this credential ID, to sign with.
    ///
    /// Nothing else reads it: it is in no view of the item, so it never leaves the core.
    pub(crate) fn passkey_key(&self, keys: &KeyRing, credential_id: &[u8]) -> Result<PasskeyKey> {
        let (contents, mut reader) = self.open(keys)?;
        let missing = || Error::NoSuchField("passkey".into());
        let login = contents.login.as_ref().ok_or_else(missing)?;
        for stored in &login.fido2_credentials {
            let is_it = reader
                .optional(stored.credential_id.as_deref())
                .ok()
                .flatten()
                .and_then(|id| passkey::credential_id_bytes(&id))
                .is_some_and(|id| id == credential_id);
            if is_it {
                let key = reader
                    .optional(stored.key_value.as_deref())?
                    .map(zeroize::Zeroizing::new)
                    .ok_or_else(missing)?;
                return PasskeyKey::from_stored(&key);
            }
        }
        Err(missing())
    }

    /// Populates `matches` with the [`UriMatch`] for each non-empty URI added to the summary.
    fn summarize(
        &self,
        contents: &Contents,
        reader: &mut Reader<'_>,
        directory: &Directory,
        matches: &mut Vec<UriMatch>,
    ) -> Result<ItemSummary> {
        let name = reader
            .optional(contents.name.as_deref())?
            .unwrap_or_default();
        let mut summary = self.base_summary(name, directory);
        if let Some(login) = &contents.login {
            summary.username = reader.optional(login.username.as_deref())?;
            for uri in &login.uris {
                if let Some(address) = reader.optional(uri.uri.as_deref())?
                    && self.keeps_address(&address, uri, reader)
                {
                    summary.uris.push(address);
                    matches.push(UriMatch::from_wire(uri.matching.as_ref()));
                }
            }
        }
        Ok(summary)
    }

    /// Verifies that a decrypted URI matches its encrypted SHA-256 checksum.
    ///
    /// Legacy fields are individually encrypted without field tags, so a malicious server could
    /// copy a password ciphertext into a URI field and trick a client into displaying it or
    /// leaking it via favicon lookups. Bitwarden clients store an encrypted SHA-256 checksum
    /// alongside each URI on items with a per-item key and discard URIs whose checksum is
    /// missing or invalid. Legacy items without a per-item key predate URI checksums and are
    /// accepted as-is; sealed-blob items authenticate all fields together.
    fn keeps_address(&self, address: &str, uri: &LoginUri, reader: &mut Reader<'_>) -> bool {
        if self.key.is_none() || matches!(reader, Reader::Plain) {
            return true;
        }
        // Treat an undecryptable checksum as invalid rather than failing the whole item.
        let Ok(Some(kept)) = reader.optional(uri.uri_checksum.as_deref()) else {
            return false;
        };
        BASE64
            .decode(kept.as_bytes())
            .is_ok_and(|kept| kept == Sha256::digest(address.as_bytes()).as_slice())
    }

    /// Decrypts the full item.
    pub(crate) fn item(&self, keys: &KeyRing, directory: &Directory) -> Result<Item> {
        let (contents, mut reader) = self.open(keys)?;
        // One match rule per non-empty URI included in the summary.
        let mut uri_matches = Vec::new();
        let summary = self.summarize(&contents, &mut reader, directory, &mut uri_matches)?;
        let d = &mut reader;

        let login = match &contents.login {
            Some(login) => Some(LoginView {
                username: summary.username.clone(),
                password: d.optional(login.password.as_deref())?,
                totp: d.optional(login.totp.as_deref())?,
                uris: summary.uris.clone(),
                uri_matches,
                passkeys: passkeys_of(login, d)
                    .into_iter()
                    .map(|(view, _)| view)
                    .collect(),
            }),
            None => None,
        };
        let card = match &contents.card {
            Some(card) => Some(CardView {
                cardholder_name: d.optional(card.cardholder_name.as_deref())?,
                brand: d.optional(card.brand.as_deref())?,
                number: d.optional(card.number.as_deref())?,
                exp_month: d.optional(card.exp_month.as_deref())?,
                exp_year: d.optional(card.exp_year.as_deref())?,
                code: d.optional(card.code.as_deref())?,
            }),
            None => None,
        };
        let identity = match &contents.identity {
            Some(identity) => Some(IdentityView {
                title: d.optional(identity.title.as_deref())?,
                first_name: d.optional(identity.first_name.as_deref())?,
                middle_name: d.optional(identity.middle_name.as_deref())?,
                last_name: d.optional(identity.last_name.as_deref())?,
                address1: d.optional(identity.address1.as_deref())?,
                address2: d.optional(identity.address2.as_deref())?,
                address3: d.optional(identity.address3.as_deref())?,
                city: d.optional(identity.city.as_deref())?,
                state: d.optional(identity.state.as_deref())?,
                postal_code: d.optional(identity.postal_code.as_deref())?,
                country: d.optional(identity.country.as_deref())?,
                company: d.optional(identity.company.as_deref())?,
                email: d.optional(identity.email.as_deref())?,
                phone: d.optional(identity.phone.as_deref())?,
                ssn: d.optional(identity.ssn.as_deref())?,
                username: d.optional(identity.username.as_deref())?,
                passport_number: d.optional(identity.passport_number.as_deref())?,
                license_number: d.optional(identity.license_number.as_deref())?,
            }),
            None => None,
        };
        let ssh_key = match &contents.ssh_key {
            Some(key) => Some(SshKeyView {
                private_key: d.optional(key.private_key.as_deref())?,
                public_key: d.optional(key.public_key.as_deref())?,
                fingerprint: d.optional(key.fingerprint())?,
            }),
            None => None,
        };
        let mut fields = Vec::with_capacity(contents.fields.len());
        for field in &contents.fields {
            fields.push(FieldView {
                name: d.optional(field.name.as_deref())?.unwrap_or_default(),
                value: d.optional(field.value.as_deref())?,
                kind: match field.kind {
                    1 => FieldKind::Hidden,
                    2 => FieldKind::Boolean,
                    3 => FieldKind::Linked,
                    _ => FieldKind::Text,
                },
                linked_id: field
                    .linked_id
                    .as_ref()
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|id| u32::try_from(id).ok()),
            });
        }
        // Skip undecryptable history entries rather than hiding the whole item.
        let mut password_history = Vec::with_capacity(contents.password_history.len());
        for past in &contents.password_history {
            if let Ok(Some(password)) = d.optional(past.password.as_deref()) {
                password_history.push(PastPasswordView {
                    password,
                    last_used: past.last_used_date.as_deref().and_then(unix_seconds),
                });
            }
        }
        let collections = summary
            .collection_ids
            .iter()
            .filter_map(|id| directory.collections.get(id))
            .map(|collection| collection.name.clone())
            .collect();

        Ok(Item {
            id: summary.id,
            name: summary.name,
            kind: summary.kind,
            folder: summary.folder,
            organization: summary.organization,
            favorite: summary.favorite,
            trashed: summary.trashed,
            notes: d.optional(contents.notes.as_deref())?,
            login,
            card,
            identity,
            ssh_key,
            fields,
            attachments: self.attachment_views(keys)?,
            created: self.creation_date.as_deref().and_then(unix_seconds),
            revised: self.revision_date.as_deref().and_then(unix_seconds),
            reprompt: self.reprompt != 0,
            password_history,
            collections,
        })
    }

    /// The item's attachments with their names decrypted.
    pub(crate) fn attachment_views(&self, keys: &KeyRing) -> Result<Vec<AttachmentView>> {
        if self.attachments.is_empty() {
            return Ok(Vec::new());
        }
        let crypto = self.crypto(keys)?;
        let mut views = Vec::with_capacity(self.attachments.len());
        for attachment in &self.attachments {
            views.push(AttachmentView {
                id: attachment.id.clone().unwrap_or_default(),
                file_name: crypto
                    .optional(attachment.file_name.as_deref())?
                    .unwrap_or_default(),
                size: attachment.size.as_ref().and_then(|size| match size {
                    serde_json::Value::String(text) => text.parse().ok(),
                    other => other.as_u64(),
                }),
            });
        }
        Ok(views)
    }

    /// Finds an attachment by ID or exact filename.
    pub(crate) fn attachment(
        &self,
        which: &str,
        keys: &KeyRing,
    ) -> Result<(&Attachment, AttachmentView)> {
        let views = self.attachment_views(keys)?;
        let by_id = views.iter().position(|view| view.id == which);
        let named: Vec<usize> = views
            .iter()
            .enumerate()
            .filter(|(_, view)| view.file_name == which)
            .map(|(index, _)| index)
            .collect();
        let index = match (by_id, named.as_slice()) {
            (Some(index), _) => index,
            (None, [index]) => *index,
            (None, []) => return Err(Error::NoSuchField(format!("attachment named \"{which}\""))),
            (None, _) => {
                return Err(Error::InvalidInput(format!(
                    "multiple attachments are named \"{which}\"; specify one by ID"
                )));
            }
        };
        Ok((&self.attachments[index], views[index].clone()))
    }
}

/// Describes each passkey of `login`, and whether this client can sign in with it: its key must
/// be an ECDSA key on P-256, the only kind Bitwarden's clients create.
///
/// A passkey that does not decrypt, or that lacks a credential ID or a relying party, is left
/// out so that it does not hide the rest of the item.
fn passkeys_of(login: &Login, reader: &mut Reader<'_>) -> Vec<(PasskeyView, bool)> {
    let mut passkeys = Vec::with_capacity(login.fido2_credentials.len());
    for stored in &login.fido2_credentials {
        let mut read = |value: &Option<String>| reader.optional(value.as_deref()).ok().flatten();
        let credential_id = read(&stored.credential_id)
            .and_then(|id| passkey::credential_id_bytes(&id))
            .filter(|id| !id.is_empty());
        let (Some(credential_id), Some(rp_id)) = (credential_id, read(&stored.rp_id)) else {
            continue;
        };
        let is = |text: Option<String>, wanted: &str| {
            text.is_some_and(|text| text.eq_ignore_ascii_case(wanted))
        };
        let usable = is(read(&stored.key_type), "public-key")
            && is(read(&stored.key_algorithm), "ECDSA")
            && is(read(&stored.key_curve), "P-256");
        let view = PasskeyView {
            credential_id: passkey::encode(&credential_id),
            rp_id,
            rp_name: read(&stored.rp_name),
            // Kept as base64url, as stored; anything else is not a user handle.
            user_handle: read(&stored.user_handle)
                .and_then(|handle| passkey::decode(&handle))
                .map(|handle| passkey::encode(&handle)),
            user_name: read(&stored.user_name),
            user_display_name: read(&stored.user_display_name),
            discoverable: is(read(&stored.discoverable), "true"),
            counter: read(&stored.counter)
                .and_then(|counter| counter.trim().parse().ok())
                .unwrap_or(0),
            created: stored.creation_date.as_deref().and_then(unix_seconds),
        };
        passkeys.push((view, usable));
    }
    passkeys
}

/// Reads item text fields, decrypting each field for legacy items or passing plaintext through
/// for sealed-blob items.
enum Reader<'a> {
    Encrypted(ItemCrypto<'a>),
    Plain,
}

impl Reader<'_> {
    /// Reads an optional field, treating empty strings as absent.
    fn optional(&mut self, value: Option<&str>) -> Result<Option<String>> {
        match self {
            Reader::Encrypted(decryptor) => decryptor.optional(value),
            Reader::Plain => Ok(value.filter(|text| !text.is_empty()).map(str::to_owned)),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Lookup
// ---------------------------------------------------------------------------------------------

/// Query parameters for resolving a single vault item.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemQuery {
    /// An item ID, exact/case-insensitive item name, or login URI host.
    pub text: String,
    /// Restrict matches to logins with this exact username.
    pub username: Option<String>,
    /// Restrict matches to items in this exact folder.
    pub folder: Option<String>,
    /// Search trashed items instead of active items.
    #[serde(default)]
    pub in_trash: bool,
}

/// Resolves `query` to a single index in `summaries`.
///
/// Designed to be safe for scripting, so it never guesses: anything other than a unique match
/// returns an error. Tiers are checked in priority order and the first tier with matches wins:
/// item ID, exact name, case-insensitive name, and login URI host. Trashed items are excluded
/// unless `query.in_trash` is true (in which case only trashed items are considered).
pub(crate) fn resolve(query: &ItemQuery, summaries: &[ItemSummary]) -> Result<usize> {
    let text = query.text.trim();
    if text.is_empty() {
        return Err(Error::InvalidInput("item query cannot be empty".into()));
    }

    let candidates: Vec<usize> = summaries
        .iter()
        .enumerate()
        .filter(|(_, item)| item.trashed == query.in_trash)
        .filter(|(_, item)| {
            query
                .username
                .as_ref()
                .is_none_or(|username| item.username.as_ref() == Some(username))
        })
        .filter(|(_, item)| {
            query
                .folder
                .as_ref()
                .is_none_or(|folder| item.folder.as_ref() == Some(folder))
        })
        .map(|(index, _)| index)
        .collect();

    let lowered = text.to_lowercase();
    let wanted_host = host_of(text);
    let tiers: [&dyn Fn(&ItemSummary) -> bool; 4] = [
        &|item| item.id.eq_ignore_ascii_case(text),
        &|item| item.name == text,
        &|item| item.name.to_lowercase() == lowered,
        &|item| {
            wanted_host.as_ref().is_some_and(|wanted| {
                item.uris
                    .iter()
                    .any(|uri| host_of(uri).as_ref() == Some(wanted))
            })
        },
    ];

    for tier in tiers {
        let matches: Vec<usize> = candidates
            .iter()
            .copied()
            .filter(|&index| tier(&summaries[index]))
            .collect();
        match matches.as_slice() {
            [] => continue,
            [only] => return Ok(*only),
            many => {
                return Err(Error::Ambiguous {
                    query: text.to_owned(),
                    candidates: many.iter().map(|&index| summaries[index].clone()).collect(),
                });
            }
        }
    }
    Err(Error::NotFound(text.to_owned()))
}

/// Extracts a lowercased hostname from a URL or dotted domain string.
pub(crate) fn host_of(text: &str) -> Option<String> {
    let text = text.trim();
    if text.is_empty() || text.contains(char::is_whitespace) {
        return None;
    }
    let with_scheme = if text.contains("://") {
        text.to_owned()
    } else {
        format!("https://{text}")
    };
    let url = reqwest::Url::parse(&with_scheme).ok()?;
    let host = url.host_str()?.to_lowercase();
    // Require a dot or explicit scheme so bare item names aren't mistaken for hostnames.
    (host.contains('.') || text.contains("://")).then_some(host)
}

/// Identifies a single field to extract from an item.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldSelector {
    /// Login password.
    Password,
    /// Login or identity username.
    Username,
    /// Current TOTP code generated from the login's authenticator key.
    Totp,
    /// Context-dependent code: security code for cards, or current TOTP code for logins.
    Code,
    /// First URI on a login.
    Uri,
    /// Item notes.
    Notes,
    /// A custom field or a built-in card, identity, or SSH key field by name.
    Named(String),
}

impl FieldSelector {
    /// Parses a user-entered field name into a [`FieldSelector`].
    pub fn parse(name: &str) -> Self {
        match normalize(name).as_str() {
            "password" => FieldSelector::Password,
            "username" => FieldSelector::Username,
            "totp" => FieldSelector::Totp,
            "code" => FieldSelector::Code,
            "uri" | "url" => FieldSelector::Uri,
            "notes" | "note" => FieldSelector::Notes,
            _ => FieldSelector::Named(name.to_owned()),
        }
    }
}

impl Item {
    /// Returns the value of a built-in card or identity property, if present.
    pub(crate) fn part(&self, property: Property) -> Option<&str> {
        let (card, identity) = (self.card.as_ref(), self.identity.as_ref());
        match property {
            Property::CardholderName => card?.cardholder_name.as_deref(),
            Property::CardBrand => card?.brand.as_deref(),
            Property::CardNumber => card?.number.as_deref(),
            Property::CardExpiryMonth => card?.exp_month.as_deref(),
            Property::CardExpiryYear => card?.exp_year.as_deref(),
            Property::CardSecurityCode => card?.code.as_deref(),
            Property::IdentityTitle => identity?.title.as_deref(),
            Property::IdentityFirstName => identity?.first_name.as_deref(),
            Property::IdentityMiddleName => identity?.middle_name.as_deref(),
            Property::IdentityLastName => identity?.last_name.as_deref(),
            Property::IdentityUsername => identity?.username.as_deref(),
            Property::IdentityCompany => identity?.company.as_deref(),
            Property::IdentitySsn => identity?.ssn.as_deref(),
            Property::IdentityPassportNumber => identity?.passport_number.as_deref(),
            Property::IdentityLicenseNumber => identity?.license_number.as_deref(),
            Property::IdentityEmail => identity?.email.as_deref(),
            Property::IdentityPhone => identity?.phone.as_deref(),
            Property::IdentityAddress1 => identity?.address1.as_deref(),
            Property::IdentityAddress2 => identity?.address2.as_deref(),
            Property::IdentityAddress3 => identity?.address3.as_deref(),
            Property::IdentityCity => identity?.city.as_deref(),
            Property::IdentityState => identity?.state.as_deref(),
            Property::IdentityPostalCode => identity?.postal_code.as_deref(),
            Property::IdentityCountry => identity?.country.as_deref(),
        }
    }

    /// Extracts a single field value. `unix_time` is used to compute TOTP codes.
    pub fn field(&self, selector: &FieldSelector, unix_time: u64) -> Result<String> {
        let missing = |what: &str| Error::NoSuchField(what.to_owned());
        let login = self.login.as_ref();
        match selector {
            FieldSelector::Password => login
                .and_then(|login| login.password.clone())
                .ok_or_else(|| missing("password")),
            // Return the login username or, for identities, the identity username.
            FieldSelector::Username => login
                .and_then(|login| login.username.clone())
                .or_else(|| self.part(Property::IdentityUsername).map(str::to_owned))
                .ok_or_else(|| missing("username")),
            FieldSelector::Uri => login
                .and_then(|login| login.uris.first().cloned())
                .ok_or_else(|| missing("address")),
            FieldSelector::Notes => self.notes.clone().ok_or_else(|| missing("notes")),
            FieldSelector::Totp => {
                let key = login
                    .and_then(|login| login.totp.as_deref())
                    .ok_or_else(|| missing("authenticator key"))?;
                totp::code(key, unix_time)
            }
            // Return the security code for cards, or fall back to TOTP for logins.
            FieldSelector::Code => match self.part(Property::CardSecurityCode) {
                Some(code) => Ok(code.to_owned()),
                None => self.field(&FieldSelector::Totp, unix_time),
            },
            FieldSelector::Named(name) => self
                .named_field(name)
                .ok_or_else(|| Error::NoSuchField(format!("field named \"{name}\""))),
        }
    }

    /// Looks up a field by name: custom fields take precedence over built-in fields, and exact
    /// matches take precedence over case-insensitive matches.
    fn named_field(&self, name: &str) -> Option<String> {
        let custom = |matches: &dyn Fn(&str) -> bool| {
            self.fields
                .iter()
                .find(|field| matches(&field.name))
                .map(|field| field.value.clone().unwrap_or_default())
        };
        if let Some(value) = custom(&|candidate| candidate == name) {
            return Some(value);
        }
        let lowered = name.to_lowercase();
        if let Some(value) = custom(&|candidate| candidate.to_lowercase() == lowered) {
            return Some(value);
        }

        // Check built-in card and identity properties by any of their aliases.
        if let Some(value) = Property::named(name).and_then(|property| self.part(property)) {
            return Some(value.to_owned());
        }
        let key = normalize(name);
        if let Some(ssh_key) = &self.ssh_key {
            let value = match key.as_str() {
                "privatekey" => &ssh_key.private_key,
                "publickey" => &ssh_key.public_key,
                "fingerprint" => &ssh_key.fingerprint,
                _ => &None,
            };
            if value.is_some() {
                return value.clone();
            }
        }
        None
    }
}

/// Lowercases a field name and strips common separators: `exp-month`, `Exp Month`, and
/// `exp_month` all normalize to `expmonth`.
pub(crate) fn normalize(name: &str) -> String {
    name.chars()
        .filter(|c| !matches!(c, '-' | '_' | ' '))
        .flat_map(char::to_lowercase)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(id: &str, name: &str) -> ItemSummary {
        ItemSummary {
            id: id.into(),
            name: name.into(),
            kind: ItemKind::Login,
            username: None,
            folder: None,
            organization: None,
            uris: Vec::new(),
            favorite: false,
            trashed: false,
            collection_ids: Vec::new(),
        }
    }

    fn query(text: &str) -> ItemQuery {
        ItemQuery {
            text: text.into(),
            ..ItemQuery::default()
        }
    }

    #[test]
    fn an_ssh_key_is_read_whichever_names_its_fingerprint_is_sent_by() {
        for sent in [
            serde_json::json!({ "privateKey": "p", "publicKey": "k", "keyFingerprint": "f" }),
            serde_json::json!({ "privateKey": "p", "publicKey": "k", "fingerprint": "f" }),
            serde_json::json!({ "privateKey": "p", "publicKey": "k", "keyFingerprint": "f", "fingerprint": "f" }),
        ] {
            let key: SshKey = serde_json::from_value(sent.clone()).unwrap();
            assert_eq!(key.fingerprint(), Some("f"), "{sent}");
        }
        let key: SshKey = serde_json::from_value(serde_json::json!({ "privateKey": "p" })).unwrap();
        assert_eq!(key.fingerprint(), None);
    }

    #[test]
    fn an_exact_name_beats_a_case_insensitive_one() {
        let items = [summary("1", "GitHub"), summary("2", "github")];
        assert_eq!(resolve(&query("github"), &items).unwrap(), 1);
        assert_eq!(resolve(&query("GitHub"), &items).unwrap(), 0);
        // Neither is an exact match for this spelling, so both match ignoring case.
        assert!(matches!(
            resolve(&query("GITHUB"), &items),
            Err(Error::Ambiguous { candidates, .. }) if candidates.len() == 2
        ));
    }

    #[test]
    fn it_never_matches_part_of_a_name() {
        let items = [summary("1", "GitHub work")];
        assert!(matches!(
            resolve(&query("GitHub"), &items),
            Err(Error::NotFound(_))
        ));
    }

    #[test]
    fn filters_narrow_an_ambiguous_name() {
        let mut work = summary("1", "GitHub");
        work.username = Some("work@example.com".into());
        work.folder = Some("Work".into());
        let mut home = summary("2", "GitHub");
        home.username = Some("me@example.com".into());
        let items = [work, home];

        assert!(matches!(
            resolve(&query("GitHub"), &items),
            Err(Error::Ambiguous { .. })
        ));
        let by_user = ItemQuery {
            username: Some("me@example.com".into()),
            ..query("GitHub")
        };
        assert_eq!(resolve(&by_user, &items).unwrap(), 1);
        let by_folder = ItemQuery {
            folder: Some("Work".into()),
            ..query("GitHub")
        };
        assert_eq!(resolve(&by_folder, &items).unwrap(), 0);
    }

    #[test]
    fn an_id_matches_and_trashed_items_do_not() {
        let mut trashed = summary("aaaa", "Old");
        trashed.trashed = true;
        let items = [trashed, summary("bbbb", "New")];
        assert_eq!(resolve(&query("BBBB"), &items).unwrap(), 1);
        assert!(matches!(
            resolve(&query("Old"), &items),
            Err(Error::NotFound(_))
        ));
        assert!(matches!(
            resolve(&query("aaaa"), &items),
            Err(Error::NotFound(_))
        ));
    }

    #[test]
    fn a_host_matches_a_login_address_when_no_name_does() {
        let mut item = summary("1", "Code hosting");
        item.uris = vec!["https://GitHub.com/login".into(), "example.org".into()];
        let items = [item, summary("2", "Other")];
        assert_eq!(resolve(&query("github.com"), &items).unwrap(), 0);
        assert_eq!(resolve(&query("https://github.com/"), &items).unwrap(), 0);
        assert_eq!(resolve(&query("example.org"), &items).unwrap(), 0);
        // A subdomain is a different host.
        assert!(resolve(&query("gist.github.com"), &items).is_err());
    }

    #[test]
    fn field_names_are_forgiving_about_case_and_separators() {
        assert_eq!(FieldSelector::parse("Password"), FieldSelector::Password);
        assert_eq!(FieldSelector::parse("TOTP"), FieldSelector::Totp);
        assert_eq!(FieldSelector::parse("url"), FieldSelector::Uri);
        assert_eq!(
            FieldSelector::parse("API key"),
            FieldSelector::Named("API key".into())
        );
    }

    #[test]
    fn a_change_is_only_made_to_a_copy_under_the_keys_the_item_was_read_with() {
        let cipher = |owner: Option<&str>, key: Option<&str>, id: &str| -> Cipher {
            serde_json::from_value(serde_json::json!({
                "id": id, "type": 1, "organizationId": owner, "key": key,
            }))
            .unwrap()
        };
        const ORGANIZATION: &str = "0e8f7a8c-5c0b-4d4e-9a44-b1a700c2a1f0";
        let own = cipher(None, Some("2.one|two|three"), "a1");
        let shared = cipher(Some(ORGANIZATION), None, "a1");

        // Same item and keys (IDs are compared case-insensitively).
        own.check_same_keys(&cipher(None, Some("2.one|two|three"), "A1"))
            .unwrap();
        shared
            .check_same_keys(&cipher(Some(&ORGANIZATION.to_uppercase()), None, "a1"))
            .unwrap();

        // Reject copies with a different organization, item key, or item ID.
        let refused = |read: &Cipher, fresh: Cipher| match read.check_same_keys(&fresh) {
            Err(Error::Server(why)) => assert!(why.contains("nothing was changed"), "{why}"),
            _ => panic!("accepted a copy with mismatched encryption keys"),
        };
        refused(
            &own,
            cipher(Some(ORGANIZATION), Some("2.one|two|three"), "a1"),
        );
        refused(&shared, cipher(None, None, "a1"));
        refused(
            &shared,
            cipher(Some("11111111-2222-4333-8444-555555555555"), None, "a1"),
        );
        // Different, added, or removed per-item key.
        refused(&own, cipher(None, Some("2.other|two|three"), "a1"));
        refused(
            &shared,
            cipher(Some(ORGANIZATION), Some("2.one|two|three"), "a1"),
        );
        refused(&own, cipher(None, None, "a1"));
        // Different item ID altogether.
        refused(&own, cipher(None, Some("2.one|two|three"), "b2"));
    }

    #[test]
    fn the_methods_offered_for_the_second_step_are_the_ones_that_can_be_used() {
        use TwoFactorProvider::*;
        assert_eq!(
            TwoFactorProvider::offered(&[Authenticator, Email, WebAuthn, Duo]),
            [Authenticator, Email]
        );
        assert_eq!(TwoFactorProvider::offered(&[Yubikey]), [Yubikey]);
        // When no providers are supported, return them all so the UI can explain why.
        assert_eq!(
            TwoFactorProvider::offered(&[WebAuthn, Duo]),
            [WebAuthn, Duo]
        );
        assert_eq!(TwoFactorProvider::offered(&[]), []);
        // Clients that cannot render unsupported providers receive an error instead.
        assert_eq!(
            TwoFactorProvider::usable(&[WebAuthn, Email]).unwrap(),
            [Email]
        );
        for none in [&[WebAuthn, Duo][..], &[]] {
            assert!(matches!(
                TwoFactorProvider::usable(none),
                Err(Error::Unsupported(_))
            ));
        }
    }
}
