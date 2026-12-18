//! Key management and vault-level cryptography helpers.
//!
//! Low-level cryptographic primitives live in `nw-crypto`. This module handles per-item key
//! selection, error mapping, and vault-specific formats so the rest of `nw-core` works with
//! [`KdfParams`], [`MasterKey`], [`KeyRing`], and plaintext strings rather than raw key bytes.

use std::{
    collections::HashMap,
    marker::PhantomData,
    sync::{Arc, PoisonError, RwLock},
};

use nw_crypto::{Kdf, PrivateKey, SealedAs, SendSecret, SymmetricKey, cbor};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    error::{Error, Result},
    write::SshKeyInput,
};

/// Key derivation parameters chosen by the server for an account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum KdfParams {
    /// PBKDF2 with SHA-256.
    Pbkdf2 {
        /// Number of iterations.
        iterations: u32,
    },
    /// Argon2id.
    Argon2id {
        /// Number of passes.
        iterations: u32,
        /// Memory cost in mebibytes.
        memory_mib: u32,
        /// Degree of parallelism.
        parallelism: u32,
    },
}

impl KdfParams {
    fn to_kdf(&self) -> Kdf {
        match *self {
            KdfParams::Pbkdf2 { iterations } => Kdf::Pbkdf2 { iterations },
            KdfParams::Argon2id {
                iterations,
                memory_mib,
                parallelism,
            } => Kdf::Argon2id {
                iterations,
                memory_mib,
                parallelism,
            },
        }
    }
}

/// The key derived from the master password. Used to authenticate with the server and unwrap
/// the user key; it never encrypts vault data directly.
pub(crate) struct MasterKey(nw_crypto::MasterKey);

impl MasterKey {
    /// Runs the account's KDF. Intentionally slow; call off the async executor.
    pub(crate) fn derive(password: &str, email: &str, kdf: &KdfParams) -> Result<Self> {
        nw_crypto::MasterKey::derive(password, email, &kdf.to_kdf())
            .map(Self)
            .map_err(|error| match error {
                // KDF parameters come from the server; reject weak settings before sending a hash.
                nw_crypto::Error::Kdf(_) => Error::Server(format!(
                    "server specified unsupported or weak key derivation settings: {error}"
                )),
                other => Error::Crypto(format!("could not derive master key: {other}")),
            })
    }

    /// Computes the password hash sent to the server during login.
    pub(crate) fn server_hash(&self, password: &str) -> String {
        self.0.server_hash(password)
    }
}

/// The unlocked keys for an account: user key, RSA private key, and per-organization keys.
pub(crate) struct KeyRing {
    user: Arc<SymmetricKey>,
    private: RwLock<Option<PrivateKey>>,
    organizations: RwLock<HashMap<Uuid, Arc<SymmetricKey>>>,
}

impl KeyRing {
    /// Unwraps the user key with the master key. An incorrect master password fails with
    /// [`Error::WrongPassword`] because the wrapped key is authenticated.
    ///
    /// Supports both classic user keys and Bitwarden's newer encryption format.
    pub(crate) fn unlock(master_key: &MasterKey, protected_user_key: &str) -> Result<Self> {
        let user =
            master_key
                .0
                .unwrap_user_key(protected_user_key)
                .map_err(|error| match error {
                    nw_crypto::Error::NotAuthentic => Error::WrongPassword,
                    // Unauthenticated 32-byte key or legacy encryption type without a MAC.
                    nw_crypto::Error::KeyLength(32) | nw_crypto::Error::UnsupportedType(_) => {
                        Error::Unsupported(
                            "this account uses a legacy unauthenticated key format; log in to \
                             the Bitwarden web vault once to upgrade it"
                                .into(),
                        )
                    }
                    nw_crypto::Error::UnsupportedAlgorithm(_) => Error::Unsupported(format!(
                        "this account's key uses a cipher not supported by this client yet: {error}"
                    )),
                    other => Error::Crypto(format!("could not decrypt user key: {other}")),
                })?;
        Ok(Self {
            user: Arc::new(user),
            private: RwLock::default(),
            organizations: RwLock::default(),
        })
    }

    /// Returns whether `other` holds the same user key as this keyring.
    pub(crate) fn has_user_key_of(&self, other: &KeyRing) -> bool {
        self.user.is_same_as(&other.user)
    }

    /// Wraps the user key under a key derived from a device-bound secret for biometric/device
    /// unlock. `account` binds the derived key to a specific account.
    pub(crate) fn wrap_for_device(&self, secret: &[u8], account: &str) -> Result<String> {
        let device = nw_crypto::DeviceKey::derive(secret, account).map_err(device_error)?;
        device.wrap(&self.user).map_err(|error| {
            Error::Crypto(format!(
                "could not wrap user key for device unlock: {error}"
            ))
        })
    }

    /// Unlocks the keyring using a key previously wrapped by [`KeyRing::wrap_for_device`] and the
    /// regenerated device secret.
    pub(crate) fn unlock_with_device(secret: &[u8], account: &str, wrapped: &str) -> Result<Self> {
        let device = nw_crypto::DeviceKey::derive(secret, account).map_err(device_error)?;
        let user = device.unwrap(wrapped).map_err(|error| match error {
            nw_crypto::Error::NotAuthentic => Error::InvalidInput(
                "stored device unlock key is no longer valid; unlock with your master password \
                 and re-enable device unlock"
                    .into(),
            ),
            other => Error::Crypto(format!("could not decrypt user key: {other}")),
        })?;
        Ok(Self {
            user: Arc::new(user),
            private: RwLock::default(),
            organizations: RwLock::default(),
        })
    }

    /// Derives a purpose-scoped local key from the user key (e.g., for encrypting caches or
    /// signing settings), keeping local data inaccessible while the vault is locked.
    pub(crate) fn local_key(&self, purpose: &str) -> Result<LocalKey> {
        nw_crypto::LocalKey::derive(&self.user, purpose)
            .map(LocalKey)
            .map_err(|error| Error::Crypto(format!("could not derive local key: {error}")))
    }

    /// Rejects writes for accounts whose vault is read-only in this client.
    ///
    /// Accounts using Bitwarden's newer encryption format have read-only keys and sealed item
    /// blobs; modifying individual fields in the legacy format would leave items inconsistent.
    pub(crate) fn check_writable(&self) -> Result<()> {
        if self.user.can_encrypt() {
            Ok(())
        } else {
            Err(Error::Unsupported(
                "modifying vaults that use Bitwarden's newer encryption format is not supported yet"
                    .into(),
            ))
        }
    }

    /// Unwraps the account's RSA private key, needed to decrypt organization keys.
    pub(crate) fn add_private_key(&self, protected_private_key: &str) -> Result<()> {
        let private_key = self
            .user
            .unwrap_private_key(protected_private_key)
            .map_err(crypto_error("could not decrypt private key"))?;
        *self.private.write().unwrap_or_else(PoisonError::into_inner) = Some(private_key);
        Ok(())
    }

    /// Unwraps an organization key encrypted to this account's public key.
    pub(crate) fn add_organization_key(&self, organization: Uuid, shared_key: &str) -> Result<()> {
        let key = self
            .private
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .ok_or_else(|| Error::Crypto("account private key is missing".into()))?
            .unwrap_key(shared_key)
            .map_err(crypto_error("could not decrypt organization key"))?;
        self.organizations
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(organization, Arc::new(key));
        Ok(())
    }

    /// Returns whether the key for `organization` has been loaded.
    pub(crate) fn has_organization_key(&self, organization: Uuid) -> bool {
        self.organizations
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&organization)
    }

    /// Creates an [`ItemCrypto`] context for decrypting or encrypting one vault item.
    ///
    /// Uses the organization key when `organization` is `Some`, otherwise the user key. If
    /// `item_key` is present, unwraps it with that base key and uses it for the item's fields.
    pub(crate) fn for_item(
        &self,
        organization: Option<Uuid>,
        item_key: Option<&str>,
    ) -> Result<ItemCrypto<'_>> {
        let mut key = match organization {
            Some(id) => self
                .organizations
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&id)
                .cloned()
                .ok_or_else(|| {
                    Error::Crypto("missing encryption key for the item's organization".into())
                })?,
            None => self.user.clone(),
        };
        if let Some(item_key) = item_key {
            key = Arc::new(
                key.unwrap_key(item_key)
                    .map_err(crypto_error("could not decrypt item key"))?,
            );
        }
        Ok(ItemCrypto {
            key,
            ring: PhantomData,
        })
    }
}

/// Encrypts and decrypts fields for a single item or symmetric key context.
pub(crate) struct ItemCrypto<'a> {
    key: Arc<SymmetricKey>,
    /// Ensures the item key context cannot outlive its parent [`KeyRing`].
    ring: PhantomData<&'a KeyRing>,
}

impl ItemCrypto<'_> {
    /// Decrypts a text field.
    pub(crate) fn text(&self, encrypted: &str) -> Result<String> {
        self.key
            .decrypt_text(encrypted)
            .map_err(crypto_error("could not decrypt field"))
    }

    /// Unseals a newer-format item whose contents are stored as a single CBOR-encoded blob.
    ///
    /// `wrapped_cek` is the content encryption key wrapped under this key, and `envelope` is the
    /// sealed payload. Decodes version 1 blobs into JSON for the model layer.
    pub(crate) fn open_blob(&self, wrapped_cek: &str, envelope: &str) -> Result<serde_json::Value> {
        let sealed = self
            .key
            .unseal(wrapped_cek, envelope, SealedAs::VaultItem)
            .map_err(crypto_error("could not open sealed item contents"))?;
        let sealed = cbor::decode(&sealed).map_err(|_| unreadable_contents())?;
        item_contents(&sealed)
    }

    /// Decrypts a file attached to this item.
    ///
    /// Modern attachments carry their own key wrapped with the item key; legacy attachments omit
    /// it and are encrypted directly with the item key.
    pub(crate) fn decrypt_file(
        &self,
        attachment_key: Option<&str>,
        contents: &[u8],
    ) -> Result<Vec<u8>> {
        let own_key;
        let key = match attachment_key {
            Some(wrapped) => {
                own_key = self
                    .key
                    .unwrap_key(wrapped)
                    .map_err(crypto_error("could not decrypt attachment key"))?;
                &own_key
            }
            None => &*self.key,
        };
        key.decrypt_file(contents)
            .map(|contents| contents.to_vec())
            .map_err(crypto_error("could not decrypt attachment"))
    }

    /// Generates a fresh per-item key wrapped under this key, returning both the wrapped key
    /// string for the server and an [`ItemCrypto`] bound to the new key.
    pub(crate) fn new_item_key(&self) -> Result<(String, Self)> {
        let key = SymmetricKey::generate().map_err(crypto_error("could not generate item key"))?;
        let wrapped = self
            .key
            .wrap_key(&key)
            .map_err(crypto_error("could not wrap item key"))?;
        Ok((
            wrapped,
            Self {
                key: Arc::new(key),
                ring: PhantomData,
            },
        ))
    }

    /// Generates a fresh attachment key wrapped under this item's key, returning the wrapped key
    /// string and a [`FileSealer`] for encrypting the attachment bytes.
    pub(crate) fn new_attachment(&self) -> Result<(String, FileSealer)> {
        let key =
            SymmetricKey::generate().map_err(crypto_error("could not generate attachment key"))?;
        let wrapped = self
            .key
            .wrap_key(&key)
            .map_err(crypto_error("could not wrap attachment key"))?;
        Ok((wrapped, FileSealer(Arc::new(key))))
    }

    /// Encrypts a text field with this item's key.
    pub(crate) fn encrypt(&self, text: &str) -> Result<String> {
        self.key
            .encrypt(text.as_bytes())
            .map_err(|error| match error {
                nw_crypto::Error::ReadOnlyKey => Error::Unsupported(
                    "modifying items encrypted with Bitwarden's newer encryption format is not \
                     supported yet"
                        .into(),
                ),
                other => Error::Crypto(format!("could not encrypt field: {other}")),
            })
    }

    /// Decrypts an optional text field, treating empty strings as absent.
    pub(crate) fn optional(&self, encrypted: Option<&str>) -> Result<Option<String>> {
        match encrypted {
            Some(value) if !value.is_empty() => {
                Ok(Some(self.text(value)?).filter(|text| !text.is_empty()))
            }
            _ => Ok(None),
        }
    }
}

impl KeyRing {
    /// Opens a Send's encryption context by unwrapping its secret with the user key.
    pub(crate) fn for_send(&self, wrapped_secret: &str) -> Result<SendCrypto<'_>> {
        let secret = self
            .user
            .unwrap_send_secret(wrapped_secret)
            .map_err(crypto_error("could not decrypt Send key"))?;
        SendCrypto::new(secret)
    }

    /// Generates a new Send secret, returning its [`SendCrypto`] context and the copy wrapped
    /// with the user key for storage on the server.
    pub(crate) fn for_new_send(&self) -> Result<(SendCrypto<'_>, String)> {
        // Check writability first so read-only accounts get a clear error message.
        self.check_writable()?;
        let secret = SendSecret::generate().map_err(crypto_error("could not generate Send key"))?;
        let wrapped = self
            .user
            .wrap_send_secret(&secret)
            .map_err(crypto_error("could not wrap Send key"))?;
        Ok((SendCrypto::new(secret)?, wrapped))
    }
}

/// Encryption context for a single Send, derived from its link secret.
///
/// Sends are not encrypted with account keys because recipients do not have them. Instead, each
/// Send has its own random secret embedded in the share link's fragment, from which the field
/// and file encryption key is derived.
pub(crate) struct SendCrypto<'a> {
    secret: SendSecret,
    fields: ItemCrypto<'a>,
}

impl<'a> SendCrypto<'a> {
    fn new(secret: SendSecret) -> Result<Self> {
        let key = secret
            .key()
            .map_err(crypto_error("could not derive Send key"))?;
        Ok(Self {
            secret,
            fields: ItemCrypto {
                key: Arc::new(key),
                ring: PhantomData,
            },
        })
    }

    /// Returns the field encryptor/decryptor for this Send's text fields.
    pub(crate) fn fields(&self) -> &ItemCrypto<'a> {
        &self.fields
    }

    /// Encodes the Send secret for the fragment portion of the share link.
    pub(crate) fn link_secret(&self) -> String {
        self.secret.to_link_text()
    }

    /// Derives the server-verifiable password hash for a password-protected Send.
    /// Intentionally slow (100,000 PBKDF2 rounds).
    pub(crate) fn password_proof(&self, password: &str) -> String {
        self.secret.password_proof(password)
    }

    /// Returns an owned [`FileSealer`] that can be moved to a blocking thread to encrypt large
    /// files without holding the keyring lock. Use immediately and drop.
    pub(crate) fn file_sealer(&self) -> FileSealer {
        FileSealer(self.fields.key.clone())
    }
}

/// Encrypts a file payload for a Send or an item attachment. See
/// [`SendCrypto::file_sealer`] and [`ItemCrypto::new_attachment`].
pub(crate) struct FileSealer(Arc<SymmetricKey>);

impl FileSealer {
    /// Encrypts the file contents into the binary upload format.
    pub(crate) fn seal(&self, contents: &[u8]) -> Result<Vec<u8>> {
        self.0
            .encrypt_file(contents)
            .map_err(crypto_error("could not encrypt file"))
    }
}

fn crypto_error(context: &'static str) -> impl Fn(nw_crypto::Error) -> Error + 'static {
    move |error| Error::Crypto(format!("{context}: {error}"))
}

fn unreadable_contents() -> Error {
    Error::Crypto("sealed item contents have an unexpected format".into())
}

/// Extracts the JSON content payload from a decoded CBOR sealed item (`{"version": "1",
/// "content": ...}`). Rejects unknown versions instead of attempting to parse them as version 1.
fn item_contents(sealed: &cbor::Value) -> Result<serde_json::Value> {
    let Some(serde_json::Value::Object(mut sealed)) = json_from(sealed) else {
        return Err(unreadable_contents());
    };
    match sealed.get("version").and_then(|version| version.as_str()) {
        Some("1") => sealed.remove("content").ok_or_else(unreadable_contents),
        Some(other) => Err(Error::Unsupported(format!(
            "unsupported sealed item content version {other}"
        ))),
        None => Err(unreadable_contents()),
    }
}

/// Converts a decoded CBOR value into JSON for the model layer.
///
/// Byte strings become arrays of numbers and CBOR tags are unwrapped. Values with no clean JSON
/// representation return `None`: non-string map keys, duplicate map keys, integers outside
/// `i64`/`u64`, and non-finite floats (NaN/Infinity). Nesting depth is bounded by the CBOR
/// decoder.
fn json_from(value: &cbor::Value) -> Option<serde_json::Value> {
    use serde_json::Value as Json;
    Some(match value {
        cbor::Value::Null => Json::Null,
        cbor::Value::Bool(bool) => Json::Bool(*bool),
        cbor::Value::Integer(integer) => match u64::try_from(*integer) {
            Ok(positive) => Json::from(positive),
            Err(_) => Json::from(i64::try_from(*integer).ok()?),
        },
        cbor::Value::Float(float) => Json::Number(serde_json::Number::from_f64(*float)?),
        cbor::Value::Text(text) => Json::String(text.clone()),
        cbor::Value::Bytes(bytes) => bytes.iter().copied().map(Json::from).collect(),
        cbor::Value::Array(items) => {
            Json::Array(items.iter().map(json_from).collect::<Option<_>>()?)
        }
        cbor::Value::Map(pairs) => {
            let mut object = serde_json::Map::with_capacity(pairs.len());
            for (key, value) in pairs {
                let cbor::Value::Text(key) = key else {
                    return None;
                };
                if object.insert(key.clone(), json_from(value)?).is_some() {
                    return None;
                }
            }
            Json::Object(object)
        }
        cbor::Value::Tagged(_, value) => json_from(value)?,
    })
}

/// Returns 32 random bytes from the OS CSPRNG.
pub(crate) fn random_block() -> [u8; 32] {
    // There is no safe fallback if the OS CSPRNG fails.
    nw_crypto::random_bytes().expect("OS random number generator failed")
}

fn device_error(error: nw_crypto::Error) -> Error {
    match error {
        nw_crypto::Error::KeyLength(length) => Error::InvalidInput(format!(
            "device secret must be at least {} bytes (got {length})",
            nw_crypto::DeviceKey::SHORTEST_SECRET
        )),
        other => Error::Crypto(format!("could not derive key from device secret: {other}")),
    }
}

/// A local key derived from the user key for encrypting or authenticating local state.
/// See [`KeyRing::local_key`].
pub(crate) struct LocalKey(nw_crypto::LocalKey);

impl LocalKey {
    /// Returns a keyed hash filename for `what` that does not reveal the original name.
    pub(crate) fn name(&self, what: &str) -> String {
        self.0.name(what)
    }

    /// Computes a 32-byte MAC authenticating `contents` under this key.
    pub(crate) fn tag(&self, contents: &[u8]) -> [u8; 32] {
        self.0.tag(contents)
    }

    pub(crate) fn is_tag_of(&self, tag: &[u8], contents: &[u8]) -> bool {
        self.0.is_tag_of(tag, contents)
    }

    pub(crate) fn seal(&self, contents: &[u8]) -> Result<Vec<u8>> {
        self.0
            .seal(contents)
            .map_err(|error| Error::Crypto(error.to_string()))
    }

    pub(crate) fn open(&self, kept: &[u8]) -> Result<Vec<u8>> {
        self.0
            .open(kept)
            .map(|contents| contents.to_vec())
            .map_err(|error| Error::Crypto(error.to_string()))
    }
}

/// Generates a new Ed25519 SSH key pair and returns its private key, public key, and fingerprint.
pub fn generate_ssh_key() -> Result<SshKeyInput> {
    nw_crypto::ssh::SshKey::generate()
        .map(ssh_key_input)
        .map_err(|error| Error::Crypto(error.to_string()))
}

/// Parses an existing private SSH key and derives its public key and fingerprint.
pub fn read_ssh_key(private_key: &str) -> Result<SshKeyInput> {
    nw_crypto::ssh::SshKey::read(private_key)
        .map(ssh_key_input)
        .map_err(|error| Error::InvalidInput(error.to_string()))
}

/// Extracts the SSH wire-format public key blob from a private key.
pub(crate) fn ssh_public_blob(private_key: &str) -> Result<Vec<u8>> {
    nw_crypto::ssh::public_blob_of(private_key)
        .map_err(|error| Error::InvalidInput(error.to_string()))
}

/// Computes the `SHA256:...` fingerprint of an SSH public key blob (matching `ssh-keygen -l`).
pub(crate) fn ssh_fingerprint(blob: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!(
        "SHA256:{}",
        data_encoding::BASE64_NOPAD.encode(&Sha256::digest(blob))
    )
}

/// Signs `data` with `private_key` after verifying it matches `blob`, returning the SSH
/// wire-format signature.
pub(crate) fn ssh_sign(private_key: &str, blob: &[u8], data: &[u8], flags: u32) -> Result<Vec<u8>> {
    let refused = |error: nw_crypto::Error| Error::InvalidInput(error.to_string());
    let signer = nw_crypto::ssh::SshSigner::read(private_key).map_err(refused)?;
    if signer.public_blob() != blob {
        return Err(Error::NotFound("requested SSH key".into()));
    }
    signer.sign(data, flags).map_err(refused)
}

/// COSE algorithm identifier of the one kind of key a passkey has here: ECDSA on P-256 with
/// SHA-256.
pub(crate) const ES256: i64 = nw_crypto::passkey::ES256;

/// A passkey's private key. It is read from a login only to sign with and is in no view of the
/// item, so it never leaves the core.
pub(crate) struct PasskeyKey(nw_crypto::passkey::PasskeyKey);

impl PasskeyKey {
    /// Generates the key of a new passkey.
    pub(crate) fn generate() -> Result<Self> {
        nw_crypto::passkey::PasskeyKey::generate()
            .map(Self)
            .map_err(crypto_error("could not generate a passkey"))
    }

    /// Reads a key as a login stores it: its PKCS#8 document in base64url.
    pub(crate) fn from_stored(text: &str) -> Result<Self> {
        let unreadable = || Error::Crypto("the passkey's key has an unexpected format".into());
        let document = crate::passkey::decode(text)
            .map(zeroize::Zeroizing::new)
            .ok_or_else(unreadable)?;
        nw_crypto::passkey::PasskeyKey::from_pkcs8(&document)
            .map(Self)
            .map_err(|_| unreadable())
    }

    /// Writes the key as a login stores it.
    pub(crate) fn to_stored(&self) -> Result<zeroize::Zeroizing<String>> {
        let document = self
            .0
            .to_pkcs8()
            .map_err(crypto_error("could not encode the passkey's key"))?;
        Ok(zeroize::Zeroizing::new(crate::passkey::encode(&document)))
    }

    /// Signs `message`, returning the signature as WebAuthn carries it (ASN.1 DER).
    pub(crate) fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        self.0
            .sign(message)
            .map_err(crypto_error("could not sign with the passkey"))
    }

    /// The public key as a `SubjectPublicKeyInfo` document.
    pub(crate) fn public_key_der(&self) -> Result<Vec<u8>> {
        self.0
            .public_key_der()
            .map_err(crypto_error("could not encode the passkey's public key"))
    }

    /// The public key as a COSE key, as a new passkey's authenticator data carries it.
    pub(crate) fn cose_public_key(&self) -> Vec<u8> {
        self.0.cose_public_key()
    }
}

/// Checks a passkey's signature of `message` against its public key document.
#[cfg(any(test, feature = "testing"))]
pub(crate) fn passkey_signature_is_by(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    nw_crypto::passkey::verify(public_key, message, signature).is_ok()
}

fn ssh_key_input(key: nw_crypto::ssh::SshKey) -> SshKeyInput {
    SshKeyInput {
        private_key: key.private_key.to_string(),
        public_key: key.public_key,
        fingerprint: key.fingerprint,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn sealed_contents_are_read_in_the_version_that_is_known_and_no_other() {
        use nw_crypto::cbor::Value as Cbor;
        let text = |text: &str| Cbor::Text(text.to_owned());
        let contents = || Cbor::Map(vec![(text("name"), text("An item"))]);
        let sealed = |version: Cbor| {
            item_contents(&Cbor::Map(vec![
                (text("version"), version),
                (text("content"), contents()),
            ]))
        };

        assert_eq!(sealed(text("1")).unwrap(), json!({ "name": "An item" }));
        // Key order in the CBOR map does not matter.
        let reversed = Cbor::Map(vec![
            (text("content"), contents()),
            (text("version"), text("1")),
        ]);
        assert_eq!(
            item_contents(&reversed).unwrap(),
            json!({ "name": "An item" })
        );

        for version in ["2", "0", "1.0", "", " 1"] {
            match sealed(text(version)) {
                Err(Error::Unsupported(what)) => {
                    assert!(what.ends_with(&format!("version {version}")), "{what}");
                }
                other => panic!("unexpected result for version {version:?}: {other:?}"),
            }
        }
        // Version must be a string; missing or malformed structures fail with Crypto error.
        for unreadable in [
            sealed(Cbor::Integer(1)),
            sealed(Cbor::Null),
            item_contents(&Cbor::Map(vec![(text("content"), contents())])),
            item_contents(&Cbor::Map(vec![(text("version"), text("1"))])),
            item_contents(&contents()),
            item_contents(&Cbor::Array(vec![text("1"), contents()])),
            item_contents(&text("1")),
        ] {
            assert!(
                matches!(unreadable, Err(Error::Crypto(_))),
                "{unreadable:?}"
            );
        }
    }

    #[test]
    fn what_is_read_from_cbor_becomes_json_or_nothing() {
        use nw_crypto::cbor::Value as Cbor;
        let text = |text: &str| Cbor::Text(text.to_owned());

        let contents = Cbor::Map(vec![
            (text("name"), text("An item")),
            (text("notes"), Cbor::Null),
            (text("reprompt"), Cbor::Integer(0)),
            (text("favorite"), Cbor::Bool(true)),
            (text("score"), Cbor::Float(1.5)),
            (text("large"), Cbor::Integer(i128::from(u64::MAX))),
            (text("negative"), Cbor::Integer(i128::from(i64::MIN))),
            (text("raw"), Cbor::Bytes(vec![1, 2, 255])),
            (
                text("when"),
                Cbor::Tagged(0, Box::new(text("2024-01-08T00:00:00Z"))),
            ),
            (
                text("uris"),
                Cbor::Array(vec![Cbor::Map(vec![(
                    text("uri"),
                    text("https://a.example"),
                )])]),
            ),
        ]);
        assert_eq!(
            json_from(&contents),
            Some(json!({
                "name": "An item",
                "notes": null,
                "reprompt": 0,
                "favorite": true,
                "score": 1.5,
                "large": u64::MAX,
                "negative": i64::MIN,
                "raw": [1, 2, 255],
                "when": "2024-01-08T00:00:00Z",
                "uris": [{ "uri": "https://a.example" }],
            }))
        );

        // Values that cannot be represented cleanly in JSON return None.
        for unsayable in [
            Cbor::Map(vec![(Cbor::Integer(1), text("a numbered field"))]),
            Cbor::Map(vec![(text("twice"), text("a")), (text("twice"), text("b"))]),
            Cbor::Integer(i128::from(u64::MAX) + 1),
            Cbor::Integer(i128::from(i64::MIN) - 1),
            Cbor::Float(f64::NAN),
            Cbor::Float(f64::INFINITY),
            Cbor::Array(vec![text("fine"), Cbor::Float(f64::NAN)]),
        ] {
            assert_eq!(json_from(&unsayable), None, "{unsayable:?}");
        }
    }
}
