//! Building API request payloads for creating and updating vault items.
//!
//! Updating an item replaces the entire record on the server, so omitting fields would silently
//! erase them (such as passkeys, password history, or fields added by newer clients). Rather
//! than rebuilding items from this client's model, edits patch the raw JSON fetched from the
//! server in place, preserving all untouched and unrecognized fields.

use data_encoding::BASE64;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{
    crypto::{ItemCrypto, PasskeyKey},
    error::{Error, Result},
    model::{FieldKind, ItemKind, UriMatch},
    passkey,
};

/// Maximum number of previous passwords retained per item (matching official Bitwarden clients).
const MAX_PASSWORD_HISTORY: usize = 5;

/// Server-managed fields stripped from an item before sending an update request.
/// `data` is a legacy copy of the item fields (sent as a JSON string by Bitwarden and an object
/// by Vaultwarden); `attachments` are managed through dedicated endpoints.
const NOT_PART_OF_AN_UPDATE: &[&str] = &[
    "id",
    "object",
    "revisionDate",
    "creationDate",
    "deletedDate",
    "edit",
    "viewPassword",
    "permissions",
    "organizationUseTotp",
    "collectionIds",
    "attachments",
    "data",
    "localData",
];

/// A custom field to add or update on an item.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldInput {
    /// Field label. Updates the existing field with this exact label if present.
    pub name: String,
    /// New field value (`true` or `false` for boolean fields).
    pub value: String,
    /// Whether the value should be concealed. `None` preserves an existing field's visibility
    /// and defaults new fields to plain text.
    pub hidden: Option<bool>,
    /// Explicit field type (such as boolean or linked). `None` infers text vs. hidden from
    /// `hidden`.
    #[serde(default)]
    pub kind: Option<FieldKind>,
    /// Protocol ID of the target built-in field for linked custom fields.
    #[serde(default)]
    pub linked_id: Option<u32>,
}

impl FieldInput {
    /// Returns the protocol field-type ID if this input specifies a type.
    fn wire_kind(&self) -> Option<u8> {
        match (self.kind, self.hidden) {
            (Some(FieldKind::Text), _) => Some(0),
            (Some(FieldKind::Hidden), _) => Some(1),
            (Some(FieldKind::Boolean), _) => Some(2),
            (Some(FieldKind::Linked), _) => Some(3),
            (None, Some(hidden)) => Some(u8::from(hidden)),
            (None, None) => None,
        }
    }

    /// Writes this input into a raw protocol field object. Linked fields store `null` for `value`.
    fn write_into(&self, stored: &mut Map<String, Value>, crypto: &ItemCrypto<'_>) -> Result<()> {
        let kind = self.wire_kind();
        if let Some(kind) = kind {
            stored.insert("type".into(), json!(kind));
        }
        let is_linked = stored.get("type").and_then(Value::as_u64) == Some(3);
        if is_linked {
            stored.insert("value".into(), Value::Null);
            if kind.is_some() {
                stored.insert("linkedId".into(), json!(self.linked_id));
            }
            return Ok(());
        }
        // Keep the existing ciphertext unchanged if the plaintext value did not change.
        let current = stored.get("value").and_then(Value::as_str);
        if crypto.optional(current)?.unwrap_or_default() != self.value
            || !stored.contains_key("value")
        {
            stored.insert("value".into(), json!(crypto.encrypt(&self.value)?));
        }
        if kind.is_some() {
            stored.insert("linkedId".into(), Value::Null);
        }
        Ok(())
    }
}

/// A login URI and its match rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UriInput {
    /// The URI string.
    pub uri: String,
    /// How this URI is matched against page URLs.
    #[serde(default)]
    pub matching: UriMatch,
}

impl From<&str> for UriInput {
    /// Creates a [`UriInput`] using [`UriMatch::Default`].
    fn from(uri: &str) -> Self {
        Self {
            uri: uri.to_owned(),
            matching: UriMatch::Default,
        }
    }
}

/// A built-in text field on a card or identity item.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum Property {
    CardholderName,
    CardBrand,
    CardNumber,
    /// Month as a number from 1 to 12 without a leading zero.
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
}

impl Property {
    /// All card properties followed by all identity properties.
    pub const ALL: [Property; 24] = [
        Property::CardholderName,
        Property::CardBrand,
        Property::CardNumber,
        Property::CardExpiryMonth,
        Property::CardExpiryYear,
        Property::CardSecurityCode,
        Property::IdentityTitle,
        Property::IdentityFirstName,
        Property::IdentityMiddleName,
        Property::IdentityLastName,
        Property::IdentityUsername,
        Property::IdentityCompany,
        Property::IdentitySsn,
        Property::IdentityPassportNumber,
        Property::IdentityLicenseNumber,
        Property::IdentityEmail,
        Property::IdentityPhone,
        Property::IdentityAddress1,
        Property::IdentityAddress2,
        Property::IdentityAddress3,
        Property::IdentityCity,
        Property::IdentityState,
        Property::IdentityPostalCode,
        Property::IdentityCountry,
    ];

    /// Returns the item type that owns this property.
    pub fn kind(self) -> ItemKind {
        if (self as usize) < Property::IdentityTitle as usize {
            ItemKind::Card
        } else {
            ItemKind::Identity
        }
    }

    /// Returns the JSON property key within the item's type-specific object.
    fn key(self) -> &'static str {
        self.entry().1
    }

    /// Returns the primary CLI/display name for this property.
    pub fn name(self) -> &'static str {
        self.names()[0]
    }

    /// Returns all accepted input names for this property, with the primary name first.
    pub fn names(self) -> &'static [&'static str] {
        self.entry().2
    }

    /// Resolves a user-entered name (ignoring case, hyphens, underscores, and spaces) to a
    /// [`Property`].
    pub fn named(name: &str) -> Option<Property> {
        let wanted = crate::model::normalize(name);
        PARTS
            .iter()
            .find(|(_, _, names)| {
                names
                    .iter()
                    .any(|known| crate::model::normalize(known) == wanted)
            })
            .map(|(property, _, _)| *property)
    }

    fn entry(self) -> &'static (Property, &'static str, &'static [&'static str]) {
        &PARTS[self as usize]
    }
}

/// Mapping from each [`Property`] to its wire JSON key and accepted user-facing names (primary
/// name first). Shared by both read and write paths so every field round-trips under the same
/// aliases.
///
/// Must stay in the exact declaration order of [`Property`], relied on by [`Property::entry`]
/// and verified by a unit test.
const PARTS: [(Property, &str, &[&str]); 24] = [
    (
        Property::CardholderName,
        "cardholderName",
        &["cardholder", "cardholder-name"],
    ),
    (Property::CardBrand, "brand", &["brand"]),
    (Property::CardNumber, "number", &["number"]),
    (Property::CardExpiryMonth, "expMonth", &["exp-month"]),
    (Property::CardExpiryYear, "expYear", &["exp-year"]),
    (
        Property::CardSecurityCode,
        "code",
        &["code", "cvv", "security-code"],
    ),
    (Property::IdentityTitle, "title", &["title"]),
    (Property::IdentityFirstName, "firstName", &["first-name"]),
    (Property::IdentityMiddleName, "middleName", &["middle-name"]),
    (Property::IdentityLastName, "lastName", &["last-name"]),
    (
        Property::IdentityUsername,
        "username",
        &["username", "identity-username"],
    ),
    (Property::IdentityCompany, "company", &["company"]),
    (Property::IdentitySsn, "ssn", &["ssn"]),
    (
        Property::IdentityPassportNumber,
        "passportNumber",
        &["passport", "passport-number"],
    ),
    (
        Property::IdentityLicenseNumber,
        "licenseNumber",
        &["license", "license-number"],
    ),
    (Property::IdentityEmail, "email", &["email"]),
    (Property::IdentityPhone, "phone", &["phone"]),
    (Property::IdentityAddress1, "address1", &["address1"]),
    (Property::IdentityAddress2, "address2", &["address2"]),
    (Property::IdentityAddress3, "address3", &["address3"]),
    (Property::IdentityCity, "city", &["city"]),
    (Property::IdentityState, "state", &["state"]),
    (Property::IdentityPostalCode, "postalCode", &["postal-code"]),
    (Property::IdentityCountry, "country", &["country"]),
];

/// SSH key material for creating or updating an SSH key item. See `nw_crypto::ssh`.
#[derive(Clone, Serialize, Deserialize)]
pub struct SshKeyInput {
    /// OpenSSH-formatted private key.
    pub private_key: String,
    /// OpenSSH public key line.
    pub public_key: String,
    /// SHA-256 public key fingerprint.
    pub fingerprint: String,
}

/// Specification for creating a new vault item of any supported type.
#[derive(Clone, Serialize, Deserialize)]
pub struct NewItem {
    /// Item type.
    pub kind: ItemKind,
    /// Item name.
    pub name: String,
    /// Item notes (also the body of a secure note).
    pub notes: Option<String>,
    /// Name of an existing folder to place the item in.
    pub folder: Option<String>,
    /// Whether to mark the item as a favorite.
    pub favorite: bool,
    /// Custom fields.
    pub fields: Vec<FieldInput>,
    /// Login username.
    pub username: Option<String>,
    /// Login password.
    pub password: Option<String>,
    /// Login TOTP authenticator secret (base32 key or `otpauth://` URI).
    pub totp: Option<String>,
    /// Whether to require master password reprompt before revealing secrets.
    #[serde(default)]
    pub reprompt: bool,
    /// Login URIs.
    pub uris: Vec<UriInput>,
    /// Built-in fields for a card or identity (each must match `kind`).
    pub properties: Vec<(Property, String)>,
    /// Key material for an SSH key item. If `None`, a new Ed25519 key pair is generated.
    pub ssh_key: Option<SshKeyInput>,
}

impl NewItem {
    /// Creates an empty [`NewItem`] of the given type and name.
    pub fn named(kind: ItemKind, name: &str) -> Self {
        Self {
            kind,
            name: name.to_owned(),
            notes: None,
            folder: None,
            favorite: false,
            fields: Vec::new(),
            username: None,
            password: None,
            totp: None,
            reprompt: false,
            uris: Vec::new(),
            properties: Vec::new(),
            ssh_key: None,
        }
    }
}

impl From<NewLogin> for NewItem {
    fn from(login: NewLogin) -> Self {
        Self {
            notes: login.notes,
            folder: login.folder,
            favorite: login.favorite,
            fields: login.fields,
            username: login.username,
            password: login.password,
            totp: login.totp,
            uris: login.uris.iter().map(|uri| uri.as_str().into()).collect(),
            ..Self::named(ItemKind::Login, &login.name)
        }
    }
}

/// Specification for creating a new login item.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct NewLogin {
    /// Item name.
    pub name: String,
    /// Username.
    pub username: Option<String>,
    /// Password.
    pub password: Option<String>,
    /// TOTP authenticator secret (base32 key or `otpauth://` URI).
    pub totp: Option<String>,
    /// Login URIs.
    pub uris: Vec<String>,
    /// Item notes.
    pub notes: Option<String>,
    /// Name of an existing folder to place the item in.
    pub folder: Option<String>,
    /// Whether to mark the item as a favorite.
    pub favorite: bool,
    /// Custom fields.
    pub fields: Vec<FieldInput>,
}

/// A single edit operation on an existing item. `None` clears the field.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    /// Rename the item.
    Name(String),
    /// Set or clear the login username.
    Username(Option<String>),
    /// Set or clear the login password. The previous password is added to password history.
    Password(Option<String>),
    /// Set or clear the login authenticator key.
    Totp(Option<String>),
    /// Set or clear the item notes.
    Notes(Option<String>),
    /// Append a URI to the login if it is not already present.
    AddUri(String),
    /// Remove a URI from the login.
    RemoveUri(String),
    /// Move the item to the named folder, or remove it from any folder.
    Folder(Option<String>),
    /// Mark or unmark the item as a favorite.
    Favorite(bool),
    /// Add a custom field or update an existing one with the same label.
    SetField(FieldInput),
    /// Remove the custom field with this label.
    RemoveField(String),
    /// Replace the login's URIs in order, preserving extra metadata on unchanged URIs.
    Uris(Vec<UriInput>),
    /// Replace the item's known custom fields in order, preserving extra metadata on unchanged
    /// fields and leaving unrecognized custom field types untouched in place.
    Fields(Vec<FieldInput>),
    /// Enable or disable master password reprompt.
    Reprompt(bool),
    /// Set or clear a card or identity property.
    Set(Property, Option<String>),
    /// Replace the SSH key on an SSH key item.
    SshKey(SshKeyInput),
    /// Remove the login's passkey. The website still has its public key, so signing in there
    /// with a passkey stops working until a new one is created.
    RemovePasskey,
}

/// A new passkey as a login stores it, before encryption. See [`crate::passkey`].
pub(crate) struct NewStoredPasskey<'a> {
    pub credential_id: &'a [u8],
    pub key: &'a PasskeyKey,
    pub rp_id: &'a str,
    pub rp_name: Option<&'a str>,
    pub user_handle: &'a [u8],
    pub user_name: Option<&'a str>,
    pub user_display_name: Option<&'a str>,
    /// ISO-8601 timestamp of its creation.
    pub created: &'a str,
}

/// Serializes a passkey with the fields and encodings Bitwarden's clients write: every value
/// encrypted text but the creation date, with the user handle and the PKCS#8 private key in
/// base64url, and the signature counter left at zero.
fn passkey_entry(new: &NewStoredPasskey<'_>, crypto: &ItemCrypto<'_>) -> Result<Value> {
    Ok(json!({
        "credentialId": crypto.encrypt(&passkey::credential_id_text(new.credential_id))?,
        "keyType": crypto.encrypt("public-key")?,
        "keyAlgorithm": crypto.encrypt("ECDSA")?,
        "keyCurve": crypto.encrypt("P-256")?,
        "keyValue": crypto.encrypt(&new.key.to_stored()?)?,
        "rpId": crypto.encrypt(new.rp_id)?,
        "rpName": optional(new.rp_name, crypto)?,
        "userHandle": crypto.encrypt(&passkey::encode(new.user_handle))?,
        "userName": optional(new.user_name, crypto)?,
        "userDisplayName": optional(new.user_display_name, crypto)?,
        "counter": crypto.encrypt("0")?,
        "discoverable": crypto.encrypt("true")?,
        "creationDate": new.created,
    }))
}

/// Puts a new passkey into a login that has none.
///
/// A login keeps one passkey, as in official clients, which use only the first. A login that
/// has one already is refused instead of losing it.
pub(crate) fn add_passkey(
    object: &mut Map<String, Value>,
    new: &NewStoredPasskey<'_>,
    crypto: &ItemCrypto<'_>,
) -> Result<()> {
    let entry = passkey_entry(new, crypto)?;
    let passkeys = list(login(object)?, "fido2Credentials")?;
    if !passkeys.is_empty() {
        return Err(Error::InvalidInput(
            "this login already has a passkey".into(),
        ));
    }
    passkeys.push(entry);
    Ok(())
}

/// Sets the signature counter of the login's passkey with this credential ID.
pub(crate) fn set_passkey_counter(
    object: &mut Map<String, Value>,
    credential_id: &[u8],
    counter: u32,
    crypto: &ItemCrypto<'_>,
) -> Result<()> {
    for entry in list(login(object)?, "fido2Credentials")? {
        let stored = entry.get("credentialId").and_then(Value::as_str);
        let is_it = crypto
            .optional(stored)?
            .and_then(|id| passkey::credential_id_bytes(&id))
            .is_some_and(|id| id == credential_id);
        if is_it {
            entry.as_object_mut().ok_or_else(unexpected_shape)?.insert(
                "counter".into(),
                json!(crypto.encrypt(&counter.to_string())?),
            );
            return Ok(());
        }
    }
    Err(Error::NoSuchField("passkey".into()))
}

/// Minimum server version known to store per-item encryption keys (matching official Bitwarden
/// clients).
const KEEPS_ITEM_KEYS_FROM: (u64, u64, u64) = (2024, 2, 0);

/// Returns whether the server supports storing per-item encryption keys based on its `/config`
/// response.
///
/// Older servers drop the `key` field on creation, which would leave fields encrypted under a
/// per-item key permanently unreadable. Only enable per-item keys when the server reports a
/// parseable version at or above [`KEEPS_ITEM_KEYS_FROM`].
pub(crate) fn keeps_item_keys(config: &Value) -> bool {
    let Some(version) = config.get("version").and_then(Value::as_str) else {
        return false;
    };
    // Parse the leading major.minor.patch numbers, ignoring any suffix.
    let mut numbers = version
        .split(|character: char| !character.is_ascii_digit())
        .map(str::parse::<u64>);
    match (numbers.next(), numbers.next(), numbers.next()) {
        (Some(Ok(year)), Some(Ok(month)), Some(Ok(patch))) => {
            (year, month, patch) >= KEEPS_ITEM_KEYS_FROM
        }
        _ => false,
    }
}

/// Builds a creation request for a personal vault item encrypted with a new per-item key
/// (see [`keeps_item_keys`]). `crypto` must use the user key.
///
/// Per-item keys bind fields to the item and enable URI checksum verification
/// (see `Cipher::keeps_address`).
#[cfg(test)]
pub(crate) fn new_item_with_its_own_key(
    new: &NewItem,
    crypto: &ItemCrypto<'_>,
    folder_id: Option<&str>,
    user_id: &str,
) -> Result<Value> {
    new_item_holding(new, None, crypto, folder_id, user_id, true)
}

/// Builds a creation request for a personal vault item, as [`new_item`] or
/// [`new_item_with_its_own_key`] does (`own_key`), with a new passkey in it when it is a login
/// made to hold one. The passkey is encrypted with the key the rest of the item is.
pub(crate) fn new_item_holding(
    new: &NewItem,
    passkey: Option<&NewStoredPasskey<'_>>,
    crypto: &ItemCrypto<'_>,
    folder_id: Option<&str>,
    user_id: &str,
    own_key: bool,
) -> Result<Value> {
    let own;
    let (wrapped_key, crypto) = if own_key {
        let (wrapped_key, made) = crypto.new_item_key()?;
        own = made;
        (Some(wrapped_key), &own)
    } else {
        (None, crypto)
    };
    let mut item = new_item(new, crypto, folder_id, user_id)?;
    let object = item.as_object_mut().ok_or_else(unexpected_shape)?;
    if let Some(wrapped_key) = wrapped_key {
        object.insert("key".into(), json!(wrapped_key));
    }
    if let Some(passkey) = passkey {
        add_passkey(object, passkey, crypto)?;
    }
    Ok(item)
}

/// Builds a creation request for a personal vault item encrypted directly with `crypto`'s key
/// (the user key), without a per-item key. Used for servers that do not support per-item keys
/// (see [`keeps_item_keys`]).
pub(crate) fn new_item(
    new: &NewItem,
    crypto: &ItemCrypto<'_>,
    folder_id: Option<&str>,
    user_id: &str,
) -> Result<Value> {
    let kind = new
        .kind
        .wire()
        .ok_or_else(|| Error::InvalidInput("unsupported item type".into()))?;
    let mut fields = Vec::with_capacity(new.fields.len());
    for field in &new.fields {
        fields.push(field_entry(field, crypto)?);
    }
    let mut item = json!({
        "type": kind,
        "name": crypto.encrypt(usable_name(&new.name)?)?,
        "notes": optional(new.notes.as_deref(), crypto)?,
        "favorite": new.favorite,
        "reprompt": u8::from(new.reprompt),
        "folderId": folder_id,
        "organizationId": null,
        "key": null,
        "encryptedFor": user_id,
        "fields": fields,
    });

    let is_login = new.kind == ItemKind::Login;
    let has_login_parts = new.username.is_some()
        || new.password.is_some()
        || new.totp.is_some()
        || !new.uris.is_empty();
    if !is_login && has_login_parts {
        return Err(only(ItemKind::Login));
    }
    if new.ssh_key.is_some() && new.kind != ItemKind::SshKey {
        return Err(only(ItemKind::SshKey));
    }
    let part = match new.kind {
        ItemKind::Login => {
            let mut uris = Vec::with_capacity(new.uris.len());
            for (index, uri) in new.uris.iter().enumerate() {
                // Deduplicate URIs while preserving first-seen order.
                if !new.uris[..index]
                    .iter()
                    .any(|earlier| earlier.uri == uri.uri)
                {
                    uris.push(uri_entry(uri, crypto)?);
                }
            }
            json!({
                "username": optional(new.username.as_deref(), crypto)?,
                "password": optional(new.password.as_deref(), crypto)?,
                "totp": optional(new.totp.as_deref(), crypto)?,
                "uris": uris,
            })
        }
        // Secure notes store content in `notes`; `type: 0` is the generic note subtype.
        ItemKind::SecureNote => json!({ "type": 0 }),
        ItemKind::Card | ItemKind::Identity => {
            let mut part = Map::new();
            for property in Property::ALL {
                if property.kind() == new.kind {
                    part.insert(property.key().into(), Value::Null);
                }
            }
            Value::Object(part)
        }
        // Generate an Ed25519 key pair automatically if none was supplied.
        ItemKind::SshKey => match &new.ssh_key {
            Some(key) => ssh_key_entry(key, crypto)?,
            None => ssh_key_entry(&crate::crypto::generate_ssh_key()?, crypto)?,
        },
        ItemKind::Other => return Err(unexpected_shape()),
    };
    let object = item.as_object_mut().ok_or_else(unexpected_shape)?;
    object.insert(section(new.kind).into(), part);
    for (property, value) in &new.properties {
        let value = optional(Some(value), crypto)?;
        section_of(object, property.kind())?.insert(property.key().into(), value);
    }
    Ok(item)
}

/// Builds an update request payload for an existing legacy-format item.
///
/// `item` is the raw JSON fetched from the server (callers reject sealed-blob items before
/// calling this). `crypto` uses the item's key, `folder_id` resolves folder names to IDs, and
/// `now` is an ISO-8601 timestamp string.
pub(crate) fn edited(
    item: Value,
    changes: &[Change],
    crypto: &ItemCrypto<'_>,
    folder_id: &dyn Fn(&str) -> Result<String>,
    user_id: &str,
    now: &str,
) -> Result<Value> {
    rewritten(item, user_id, |object| {
        for change in changes {
            apply(object, change, crypto, folder_id, now)?;
        }
        Ok(())
    })
}

/// Builds an update request payload for an existing legacy-format item out of whatever
/// `rewrite` does to the raw JSON fetched from the server. See [`edited`].
pub(crate) fn rewritten(
    mut item: Value,
    user_id: &str,
    rewrite: impl FnOnce(&mut Map<String, Value>) -> Result<()>,
) -> Result<Value> {
    let object = item.as_object_mut().ok_or_else(unexpected_shape)?;
    if object.get("edit") == Some(&Value::Bool(false)) {
        return Err(Error::InvalidInput(
            "you do not have permission to edit this item".into(),
        ));
    }

    rewrite(object)?;

    // Send the last known revision so the server rejects conflicting concurrent updates.
    let revision = object.get("revisionDate").cloned().unwrap_or(Value::Null);
    for name in NOT_PART_OF_AN_UPDATE {
        object.remove(*name);
    }
    object.insert("lastKnownRevisionDate".into(), revision);
    object.insert("encryptedFor".into(), json!(user_id));
    Ok(item)
}

fn apply(
    object: &mut Map<String, Value>,
    change: &Change,
    crypto: &ItemCrypto<'_>,
    folder_id: &dyn Fn(&str) -> Result<String>,
    now: &str,
) -> Result<()> {
    match change {
        Change::Name(name) => {
            object.insert("name".into(), json!(crypto.encrypt(usable_name(name)?)?));
        }
        Change::Notes(notes) => {
            object.insert("notes".into(), optional(notes.as_deref(), crypto)?);
        }
        Change::Favorite(favorite) => {
            object.insert("favorite".into(), json!(favorite));
        }
        Change::Reprompt(reprompt) => {
            object.insert("reprompt".into(), json!(u8::from(*reprompt)));
        }
        Change::Folder(folder) => {
            let id = match folder {
                Some(name) => json!(folder_id(name)?),
                None => Value::Null,
            };
            object.insert("folderId".into(), id);
        }
        Change::Username(username) => {
            let value = optional(username.as_deref(), crypto)?;
            login(object)?.insert("username".into(), value);
        }
        Change::Totp(totp) => {
            let value = optional(totp.as_deref(), crypto)?;
            login(object)?.insert("totp".into(), value);
        }
        Change::Set(property, value) => {
            let value = optional(value.as_deref(), crypto)?;
            section_of(object, property.kind())?.insert(property.key().into(), value);
        }
        Change::SshKey(key) => {
            let entry = ssh_key_entry(key, crypto)?;
            let stored = section_of(object, ItemKind::SshKey)?;
            // Preserve any unrecognized properties on `sshKey` while replacing the key fields.
            if let Value::Object(entry) = entry {
                stored.extend(entry);
            }
        }
        Change::Password(password) => change_password(object, password.as_deref(), crypto, now)?,
        Change::RemovePasskey => {
            let login = login(object)?;
            if list(login, "fido2Credentials")?.is_empty() {
                return Err(Error::NoSuchField("passkey".into()));
            }
            // What official clients write for a login without one.
            login.insert("fido2Credentials".into(), Value::Null);
        }
        Change::AddUri(uri) => {
            let uris = list(login(object)?, "uris")?;
            if position(uris, "uri", uri, crypto)?.is_none() {
                uris.push(uri_entry(&uri.as_str().into(), crypto)?);
            }
        }
        Change::RemoveUri(uri) => {
            let uris = list(login(object)?, "uris")?;
            match position(uris, "uri", uri, crypto)? {
                Some(index) => {
                    uris.remove(index);
                }
                None => return Err(Error::NoSuchField(format!("address \"{uri}\""))),
            }
        }
        Change::SetField(field) => {
            let fields = list(object, "fields")?;
            match position(fields, "name", &field.name, crypto)? {
                Some(index) => {
                    let existing = fields[index].as_object_mut().ok_or_else(unexpected_shape)?;
                    field.write_into(existing, crypto)?;
                }
                None => fields.push(field_entry(field, crypto)?),
            }
        }
        Change::RemoveField(name) => {
            let fields = list(object, "fields")?;
            match position(fields, "name", name, crypto)? {
                Some(index) => {
                    fields.remove(index);
                }
                None => return Err(Error::NoSuchField(format!("field named \"{name}\""))),
            }
        }
        Change::Uris(wanted) => {
            let uris = list(login(object)?, "uris")?;
            let mut existing = std::mem::take(uris);
            let mut replaced: Vec<Value> = Vec::with_capacity(wanted.len());
            for uri in wanted {
                // Deduplicate URIs while preserving order.
                if position(&replaced, "uri", &uri.uri, crypto)?.is_some() {
                    continue;
                }
                replaced.push(match position(&existing, "uri", &uri.uri, crypto)? {
                    Some(index) => {
                        let mut entry = existing.remove(index);
                        entry
                            .as_object_mut()
                            .ok_or_else(unexpected_shape)?
                            .insert("match".into(), json!(uri.matching.wire()));
                        entry
                    }
                    None => uri_entry(uri, crypto)?,
                });
            }
            *uris = replaced;
        }
        Change::Fields(wanted) => {
            let fields = list(object, "fields")?;
            let existing = std::mem::take(fields);
            // Pool of existing known-type custom fields available to reuse once each.
            let mut reusable: Vec<Option<Value>> = existing
                .iter()
                .filter(|entry| is_of_a_known_kind(entry))
                .cloned()
                .map(Some)
                .collect();
            let mut built = Vec::with_capacity(wanted.len());
            for field in wanted {
                let mut found = None;
                for slot in &mut reusable {
                    let name = slot
                        .as_ref()
                        .and_then(|entry| entry.get("name"))
                        .and_then(Value::as_str);
                    if slot.is_some() && crypto.optional(name)?.as_deref() == Some(&field.name) {
                        found = slot.take();
                        break;
                    }
                }
                built.push(match found {
                    Some(mut entry) => {
                        let stored = entry.as_object_mut().ok_or_else(unexpected_shape)?;
                        field.write_into(stored, crypto)?;
                        entry
                    }
                    None => field_entry(field, crypto)?,
                });
            }
            // Place updated fields into the original slots of known-type fields, leaving
            // unrecognized field types in place, and append any extras at the end.
            let mut built = built.into_iter();
            let mut replaced = Vec::with_capacity(existing.len());
            for entry in existing {
                if !is_of_a_known_kind(&entry) {
                    replaced.push(entry);
                } else if let Some(next) = built.next() {
                    replaced.push(next);
                }
            }
            replaced.extend(built);
            *fields = replaced;
        }
    }
    Ok(())
}

/// Returns whether a raw custom field uses a type supported by this client (text, hidden,
/// boolean, or linked).
fn is_of_a_known_kind(field: &Value) -> bool {
    matches!(field.get("type").and_then(Value::as_u64), Some(0..=3))
}

/// Updates a login password, pushing the previous password onto `passwordHistory` (capped at
/// [`MAX_PASSWORD_HISTORY`]) and recording `passwordRevisionDate`.
fn change_password(
    object: &mut Map<String, Value>,
    new: Option<&str>,
    crypto: &ItemCrypto<'_>,
    now: &str,
) -> Result<()> {
    let new = new.filter(|password| !password.is_empty());
    let stored = login(object)?
        .get("password")
        .cloned()
        .unwrap_or(Value::Null);
    let old = crypto.optional(stored.as_str())?;
    if old.as_deref() == new {
        return Ok(());
    }

    let replacement = optional(new, crypto)?;
    let login = login(object)?;
    login.insert("password".into(), replacement);
    login.insert("passwordRevisionDate".into(), json!(now));
    if old.is_some() {
        // Reuse the existing ciphertext directly since it is already under this item's key.
        let history = list(object, "passwordHistory")?;
        history.insert(0, json!({ "password": stored, "lastUsedDate": now }));
        history.truncate(MAX_PASSWORD_HISTORY);
    }
    Ok(())
}

/// Returns the `login` object of a login item, initializing it if null or absent.
fn login(object: &mut Map<String, Value>) -> Result<&mut Map<String, Value>> {
    section_of(object, ItemKind::Login)
}

/// Returns the JSON section key for a given item type.
fn section(kind: ItemKind) -> &'static str {
    match kind {
        ItemKind::Login => "login",
        ItemKind::SecureNote => "secureNote",
        ItemKind::Card => "card",
        ItemKind::Identity => "identity",
        ItemKind::SshKey => "sshKey",
        ItemKind::Other => "",
    }
}

/// Builds an error explaining that a field belongs only to items of type `kind`.
fn only(kind: ItemKind) -> Error {
    Error::InvalidInput(
        match kind {
            ItemKind::Login => {
                "only a login can have a username, password, authenticator key, or URIs"
            }
            ItemKind::Card => {
                "only a card can have cardholder, number, expiration, or security code fields"
            }
            ItemKind::Identity => "only an identity can have personal details or address fields",
            ItemKind::SshKey => "only an SSH key item can have an SSH key",
            ItemKind::SecureNote | ItemKind::Other => "this item type does not have that section",
        }
        .into(),
    )
}

/// Returns the type-specific JSON section for `kind`, verifying the item's type and
/// initializing an empty object if the section is null or absent.
fn section_of(object: &mut Map<String, Value>, kind: ItemKind) -> Result<&mut Map<String, Value>> {
    let is_of_kind = object
        .get("type")
        .and_then(Value::as_u64)
        .is_some_and(|wire| kind.wire().map(u64::from) == Some(wire));
    if !is_of_kind {
        return Err(only(kind));
    }
    let part = object.entry(section(kind)).or_insert(Value::Null);
    if part.is_null() {
        *part = json!({});
    }
    part.as_object_mut().ok_or_else(unexpected_shape)
}

/// Returns the JSON array at `name`, initializing an empty array if missing or null.
fn list<'a>(object: &'a mut Map<String, Value>, name: &str) -> Result<&'a mut Vec<Value>> {
    let list = object.entry(name).or_insert(Value::Null);
    if list.is_null() {
        *list = json!([]);
    }
    list.as_array_mut().ok_or_else(unexpected_shape)
}

/// Finds the first index in `list` whose encrypted `key` field decrypts to `wanted`.
fn position(
    list: &[Value],
    key: &str,
    wanted: &str,
    crypto: &ItemCrypto<'_>,
) -> Result<Option<usize>> {
    for (index, entry) in list.iter().enumerate() {
        let stored = entry.get(key).and_then(Value::as_str);
        if crypto.optional(stored)?.as_deref() == Some(wanted) {
            return Ok(Some(index));
        }
    }
    Ok(None)
}

/// Serializes a URI entry along with its encrypted SHA-256 checksum (`uriChecksum`) so
/// Bitwarden clients can detect field-swapping attacks (see `Cipher::keeps_address`).
fn uri_entry(uri: &UriInput, crypto: &ItemCrypto<'_>) -> Result<Value> {
    let UriInput { uri, matching } = uri;
    if uri.trim().is_empty() {
        return Err(Error::InvalidInput("URI cannot be empty".into()));
    }
    let checksum = BASE64.encode(&Sha256::digest(uri.as_bytes()));
    Ok(json!({
        "uri": crypto.encrypt(uri)?,
        "match": matching.wire(),
        "uriChecksum": crypto.encrypt(&checksum)?,
    }))
}

fn ssh_key_entry(key: &SshKeyInput, crypto: &ItemCrypto<'_>) -> Result<Value> {
    if key.private_key.trim().is_empty() || key.public_key.trim().is_empty() {
        return Err(Error::InvalidInput("SSH key item requires a key".into()));
    }
    Ok(json!({
        "privateKey": crypto.encrypt(&key.private_key)?,
        "publicKey": crypto.encrypt(&key.public_key)?,
        "keyFingerprint": crypto.encrypt(&key.fingerprint)?,
    }))
}

fn field_entry(field: &FieldInput, crypto: &ItemCrypto<'_>) -> Result<Value> {
    if field.name.is_empty() {
        return Err(Error::InvalidInput("custom field requires a name".into()));
    }
    let mut entry = Map::new();
    entry.insert("type".into(), json!(field.wire_kind().unwrap_or(0)));
    entry.insert("name".into(), json!(crypto.encrypt(&field.name)?));
    entry.insert("linkedId".into(), json!(field.linked_id));
    field.write_into(&mut entry, crypto)?;
    Ok(Value::Object(entry))
}

/// Encrypts a non-empty string, or returns `Value::Null` if absent or empty.
fn optional(value: Option<&str>, crypto: &ItemCrypto<'_>) -> Result<Value> {
    match value.filter(|value| !value.is_empty()) {
        Some(value) => Ok(json!(crypto.encrypt(value)?)),
        None => Ok(Value::Null),
    }
}

fn usable_name(name: &str) -> Result<&str> {
    if name.trim().is_empty() {
        return Err(Error::InvalidInput("item name is required".into()));
    }
    Ok(name)
}

fn unexpected_shape() -> Error {
    Error::Server("server returned the item in an unexpected format".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_item_gets_a_key_of_its_own_only_from_a_server_known_to_keep_one() {
        let says = |version: &str| keeps_item_keys(&json!({ "version": version }));
        // Supported versions (2024.2.0 and later, with or without suffixes).
        assert!(says("2024.2.0"));
        assert!(says("2024.2.1"));
        assert!(says("2024.10.0"));
        assert!(says("2026.6.0"));
        assert!(says("2025.1.3-beta"));
        // Earlier versions do not preserve per-item keys.
        assert!(!says("2024.1.9"));
        assert!(!says("2023.12.1"));
        // Missing or unparseable versions default to false so keys are never lost.
        for unclear in [
            "",
            "latest",
            "2024",
            "2024.2",
            "v2026.6.0x",
            "two.three.four",
        ] {
            assert!(!says(unclear), "{unclear}");
        }
        assert!(!keeps_item_keys(&json!({})));
        assert!(!keeps_item_keys(&json!({ "version": 2026 })));
        assert!(!keeps_item_keys(&json!(null)));
    }

    #[test]
    fn the_table_of_parts_is_in_the_order_of_the_parts() {
        for (index, property) in Property::ALL.into_iter().enumerate() {
            assert_eq!(property as usize, index);
            assert_eq!(PARTS[index].0, property);
            assert_eq!(property.name(), property.names()[0]);
        }
    }

    #[test]
    fn a_part_is_found_by_each_of_its_names_however_it_is_typed() {
        for property in Property::ALL {
            for name in property.names() {
                assert_eq!(Property::named(name), Some(property), "{name}");
                let shouted = name.to_uppercase().replace('-', "_");
                assert_eq!(Property::named(&shouted), Some(property), "{shouted}");
                let spaced = name.replace('-', " ");
                assert_eq!(Property::named(&spaced), Some(property), "{spaced}");
            }
        }
        assert_eq!(Property::named("colour"), None);
        assert_eq!(Property::named(""), None);
    }

    #[test]
    fn no_name_is_the_name_of_two_parts() {
        let mut names: Vec<String> = Property::ALL
            .iter()
            .flat_map(|property| property.names())
            .map(|name| crate::model::normalize(name))
            .collect();
        let all = names.len();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), all);
    }
}
