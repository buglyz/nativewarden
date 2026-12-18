//! Passkeys: WebAuthn credentials kept in logins, and the formats it takes to sign in with one
//! or to create one.
//!
//! A passkey is stored in a login exactly as Bitwarden's clients store it (`fido2Credentials`):
//! a credential ID, the relying party (the website's domain), the user's handle and names at
//! that website, and a P-256 private key as a PKCS#8 document. Official clients keep at most
//! one passkey in a login and use only the first, so this client never adds a second.
//!
//! NativeWarden plays two WebAuthn roles:
//!
//! - **The authenticator**, always: it holds the private key, writes the authenticator data,
//!   and signs. System AutoFill uses it directly: there the operating system is the WebAuthn
//!   client, and hands over the relying party ID and the hash of the client data.
//! - **The client**, for the browser extension: the extension only relays what a page asked of
//!   `navigator.credentials`, together with the page's address as the browser reports it. The
//!   core checks that a page at that address may name the relying party it names
//!   ([`relying_party`]), writes the client data ([`client_data`]), and hashes it.
//!
//! What is decided here and in [`Core`](crate::Core), whatever a shell asks:
//!
//! - A passkey signs only while the vault is unlocked, only for the relying party it was
//!   created for, and never from the trash. A login that asks for the master password again
//!   signs only with it.
//! - Every signature reports the user as present and verified: unlocking the vault verified
//!   them, with the master password or the device, and the shell asked them before it asked
//!   the core. It also reports the passkey as backed up, which it is, in the vault.
//! - The private key is in no view of an item, so it leaves the core in no reply: not to a
//!   shell, not to `nw`, and not to the browser extension.
//! - A new passkey is reported to the website only once the server has stored it.

use data_encoding::BASE64URL_NOPAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::{Host, Url};
use uuid::Uuid;

use crate::{
    crypto::ES256,
    error::{Error, Result},
};

/// Identifies NativeWarden as the kind of authenticator that made a passkey (its AAGUID), in
/// the authenticator data of every new passkey. Websites use it to name where a passkey is
/// kept. It is NativeWarden's own, not Bitwarden's: `900082d3-90b2-4022-b882-6eff1b7603e5`.
pub(crate) const AAGUID: [u8; 16] = [
    0x90, 0x00, 0x82, 0xd3, 0x90, 0xb2, 0x40, 0x22, 0xb8, 0x82, 0x6e, 0xff, 0x1b, 0x76, 0x03, 0xe5,
];

// Flags of the authenticator data (WebAuthn, section 6.1).
const USER_PRESENT: u8 = 0x01;
const USER_VERIFIED: u8 = 0x04;
const BACKUP_ELIGIBLE: u8 = 0x08;
const BACKED_UP: u8 = 0x10;
const ATTESTED_CREDENTIAL_DATA: u8 = 0x40;

/// Length of a SHA-256 hash, which is what the hash of the client data is.
pub(crate) const HASH_LENGTH: usize = 32;

/// Longest user handle a website may give (WebAuthn, section 5.4.3).
const LONGEST_USER_HANDLE: usize = 64;

/// Longest credential ID any authenticator may give (WebAuthn, section 4), and so the longest
/// a website can name.
const LONGEST_CREDENTIAL_ID: usize = 1023;

/// Encodes bytes as base64url without padding, the encoding of every binary value in a
/// passkey request and reply, and of the user handle and the private key in a login.
pub fn encode(bytes: &[u8]) -> String {
    BASE64URL_NOPAD.encode(bytes)
}

/// Decodes base64url, with or without padding, and the standard alphabet as well, since
/// official clients read both. Returns `None` for text that is neither.
pub fn decode(text: &str) -> Option<Vec<u8>> {
    let text: String = text
        .trim()
        .trim_end_matches('=')
        .chars()
        .map(|character| match character {
            '+' => '-',
            '/' => '_',
            other => other,
        })
        .collect();
    BASE64URL_NOPAD.decode(text.as_bytes()).ok()
}

/// Reads a credential ID as a login stores it: a UUID for the 16-byte IDs Bitwarden's clients
/// create, or `b64.` and base64url for any other.
pub(crate) fn credential_id_bytes(stored: &str) -> Option<Vec<u8>> {
    let stored = stored.trim();
    match stored.strip_prefix("b64.") {
        Some(encoded) => decode(encoded),
        None => Uuid::parse_str(stored)
            .ok()
            .map(|id| id.as_bytes().to_vec()),
    }
}

/// Writes a credential ID as a login stores it; see [`credential_id_bytes`].
pub(crate) fn credential_id_text(id: &[u8]) -> String {
    match <[u8; 16]>::try_from(id) {
        Ok(id) => Uuid::from_bytes(id).hyphenated().to_string(),
        Err(_) => format!("b64.{}", encode(id)),
    }
}

/// A login's passkey as clients see it: everything but its private key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyView {
    /// Credential ID, in base64url.
    pub credential_id: String,
    /// Relying party ID: the domain of the website the passkey signs in to.
    pub rp_id: String,
    /// The website's name for itself, if it gave one.
    pub rp_name: Option<String>,
    /// The website's identifier for the account (the user handle), in base64url.
    pub user_handle: Option<String>,
    /// The account's name at the website.
    pub user_name: Option<String>,
    /// The account's display name at the website.
    pub user_display_name: Option<String>,
    /// Whether the passkey can sign in without the website naming it first.
    pub discoverable: bool,
    /// Signature counter. Zero for passkeys made by Bitwarden's clients and this one, which do
    /// not count.
    pub counter: u32,
    /// Creation timestamp in seconds since the Unix epoch, if recorded.
    pub created: Option<u64>,
}

impl PasskeyView {
    /// What it takes to find this passkey for a request, or `None` if its credential ID is not
    /// one.
    pub(crate) fn facts(&self) -> Option<PasskeyFacts> {
        Some(PasskeyFacts {
            credential_id: decode(&self.credential_id)?,
            rp_id: self.rp_id.clone(),
            user_handle: self
                .user_handle
                .as_deref()
                .and_then(decode)
                .unwrap_or_default(),
            user_name: self
                .user_name
                .clone()
                .or_else(|| self.user_display_name.clone()),
            discoverable: self.discoverable,
        })
    }
}

/// What it takes to find a passkey for a request, kept for every login while unlocked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PasskeyFacts {
    pub credential_id: Vec<u8>,
    pub rp_id: String,
    pub user_handle: Vec<u8>,
    /// The account's name at the website, or its display name when it has no other.
    pub user_name: Option<String>,
    pub discoverable: bool,
}

/// Non-secret summary of a passkey that can answer a sign-in request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyCandidate {
    /// Vault item ID of the login holding the passkey.
    pub id: String,
    /// Item name.
    pub name: String,
    /// Credential ID, in base64url.
    pub credential_id: String,
    /// The account's name at the website, or the login's username when the passkey has none.
    pub user_name: Option<String>,
    /// Whether the item requires master password reprompt.
    pub reprompt: bool,
}

/// Non-secret passkey index entry exported to OS AutoFill providers (e.g., macOS
/// `ASCredentialIdentityStore`). See [`crate::Core::passkey_identities`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyIdentity {
    /// Vault item ID of the login holding the passkey.
    pub id: String,
    /// Relying party ID.
    pub rp_id: String,
    /// The account's name at the website, or the login's username when the passkey has none.
    pub user_name: String,
    /// Credential ID, in base64url.
    pub credential_id: String,
    /// User handle, in base64url.
    pub user_handle: String,
}

/// A request to sign in with a passkey, as an authenticator receives it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyAsked {
    /// Relying party ID the signature is for.
    pub rp_id: String,
    /// Credential ID of the passkey to sign with, in base64url.
    pub credential_id: String,
    /// SHA-256 hash of the client data, in base64url.
    pub client_data_hash: String,
}

/// A passkey's answer to a sign-in request. Every binary value is in base64url.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyAssertion {
    /// Vault item ID of the login whose passkey signed.
    pub id: String,
    /// Credential ID of the passkey.
    pub credential_id: String,
    /// The authenticator data that was signed.
    pub authenticator_data: String,
    /// ES256 signature over the authenticator data and the hash of the client data.
    pub signature: String,
    /// The website's identifier for the account, if the passkey has one.
    pub user_handle: Option<String>,
}

/// A request to create a passkey, as an authenticator receives it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewPasskey {
    /// Relying party ID the passkey is for.
    pub rp_id: String,
    /// The website's name for itself.
    #[serde(default)]
    pub rp_name: Option<String>,
    /// The website's identifier for the account, in base64url.
    pub user_handle: String,
    /// The account's name at the website.
    pub user_name: String,
    /// The account's display name at the website.
    #[serde(default)]
    pub user_display_name: Option<String>,
    /// SHA-256 hash of the client data, in base64url.
    pub client_data_hash: String,
    /// COSE algorithm identifiers the website accepts. Empty accepts any; otherwise ES256
    /// (-7), the only kind of key made here, must be among them.
    #[serde(default)]
    pub algorithms: Vec<i64>,
    /// Credential IDs (base64url) the website already has for the account. If the vault holds
    /// one of them, no second passkey is made.
    #[serde(default)]
    pub excluded: Vec<String>,
    /// Vault item ID of the login to keep the passkey in, one of
    /// [`Core::passkey_homes`](crate::Core::passkey_homes). `None` creates a login for it.
    #[serde(default)]
    pub home: Option<String>,
}

/// A newly created passkey, as the website is told of it. Every binary value is in base64url.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyCreated {
    /// Vault item ID of the login the passkey was saved in.
    pub id: String,
    /// Credential ID of the new passkey.
    pub credential_id: String,
    /// The authenticator data, carrying the credential ID and the public key.
    pub authenticator_data: String,
    /// The attestation object: the authenticator data with no attestation statement.
    pub attestation_object: String,
    /// The public key as a `SubjectPublicKeyInfo` document.
    pub public_key: String,
    /// COSE algorithm identifier of the key: always ES256 (-7).
    pub algorithm: i64,
}

/// What a page asked of `navigator.credentials.get`, as the browser extension relays it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PagePasskeyGet {
    /// Relying party ID the page named, if it named one.
    #[serde(default)]
    pub rp_id: Option<String>,
    /// The page's challenge, in base64url.
    pub challenge: String,
    /// Credential IDs (base64url) the page allows. Empty asks for any passkey that can sign in
    /// without being named.
    #[serde(default)]
    pub allowed: Vec<String>,
}

/// What a page asked of `navigator.credentials.create`, as the browser extension relays it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PagePasskeyCreate {
    /// Relying party ID the page named, if it named one.
    #[serde(default)]
    pub rp_id: Option<String>,
    /// The website's name for itself.
    #[serde(default)]
    pub rp_name: Option<String>,
    /// The website's identifier for the account, in base64url.
    pub user_handle: String,
    /// The account's name at the website.
    #[serde(default)]
    pub user_name: String,
    /// The account's display name at the website.
    #[serde(default)]
    pub user_display_name: Option<String>,
    /// The page's challenge, in base64url.
    pub challenge: String,
    /// COSE algorithm identifiers the page accepts; see [`NewPasskey::algorithms`].
    #[serde(default)]
    pub algorithms: Vec<i64>,
    /// Credential IDs (base64url) the website already has for the account.
    #[serde(default)]
    pub excluded: Vec<String>,
}

/// A passkey's answer to a page's sign-in request: a [`PasskeyAssertion`] and the client data
/// it signed, which the core wrote.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageAssertion {
    /// Credential ID of the passkey, in base64url.
    pub credential_id: String,
    /// The client data (JSON) in base64url.
    pub client_data: String,
    /// The authenticator data that was signed, in base64url.
    pub authenticator_data: String,
    /// The signature, in base64url.
    pub signature: String,
    /// The website's identifier for the account, in base64url, if the passkey has one.
    pub user_handle: Option<String>,
}

/// A new passkey as a page is told of it: a [`PasskeyCreated`] and the client data it was made
/// for, which the core wrote.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageRegistration {
    /// Credential ID of the new passkey, in base64url.
    pub credential_id: String,
    /// The client data (JSON) in base64url.
    pub client_data: String,
    /// The authenticator data, in base64url.
    pub authenticator_data: String,
    /// The attestation object, in base64url.
    pub attestation_object: String,
    /// The public key as a `SubjectPublicKeyInfo` document, in base64url.
    pub public_key: String,
    /// COSE algorithm identifier of the key: always ES256 (-7).
    pub algorithm: i64,
}

/// Which of the two WebAuthn ceremonies a request belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ceremony {
    /// Signing in with a passkey (`navigator.credentials.get`).
    Get,
    /// Creating a passkey (`navigator.credentials.create`).
    Create,
}

/// Reads a binary value of a request from base64url, naming it in the error.
pub(crate) fn bytes_of(encoded: &str, what: &str) -> Result<Vec<u8>> {
    decode(encoded).ok_or_else(|| Error::InvalidInput(format!("the {what} is not base64url")))
}

/// Reads the hash of the client data from a request.
pub(crate) fn client_data_hash(encoded: &str) -> Result<[u8; HASH_LENGTH]> {
    bytes_of(encoded, "client data hash")?
        .try_into()
        .map_err(|_| Error::InvalidInput("the client data hash is not a SHA-256 hash".into()))
}

/// Reads the credential IDs a request names, leaving out any that is not one.
pub(crate) fn credential_ids(named: &[String]) -> Vec<Vec<u8>> {
    named
        .iter()
        .filter_map(|id| decode(id))
        .filter(|id| !id.is_empty() && id.len() <= LONGEST_CREDENTIAL_ID)
        .collect()
}

/// Checks that a new passkey can be made as asked, and returns the user handle it is for.
pub(crate) fn check_new(new: &NewPasskey) -> Result<Vec<u8>> {
    if new.rp_id.trim().is_empty() {
        return Err(Error::InvalidInput(
            "a passkey needs the website it is for".into(),
        ));
    }
    if !new.algorithms.is_empty() && !new.algorithms.contains(&ES256) {
        return Err(Error::Unsupported(
            "this website does not accept the kind of passkey NativeWarden creates (ES256)".into(),
        ));
    }
    let user_handle = bytes_of(&new.user_handle, "user handle")?;
    if user_handle.is_empty() || user_handle.len() > LONGEST_USER_HANDLE {
        return Err(Error::InvalidInput(
            "the website's identifier for the account must be 1 to 64 bytes".into(),
        ));
    }
    client_data_hash(&new.client_data_hash)?;
    Ok(user_handle)
}

/// Writes the authenticator data (WebAuthn, section 6.1) for a signature by a passkey of
/// `rp_id` whose signature counter is now `counter`. A new passkey's data also carries what
/// the website keeps of it (`new`): its credential ID and its public key as a COSE key.
pub(crate) fn authenticator_data(
    rp_id: &str,
    counter: u32,
    new: Option<(&[u8], &[u8])>,
) -> Vec<u8> {
    let mut flags = USER_PRESENT | USER_VERIFIED | BACKUP_ELIGIBLE | BACKED_UP;
    if new.is_some() {
        flags |= ATTESTED_CREDENTIAL_DATA;
    }
    let mut data = Vec::with_capacity(HASH_LENGTH + 5);
    data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
    data.push(flags);
    data.extend_from_slice(&counter.to_be_bytes());
    if let Some((credential_id, public_key)) = new {
        data.extend_from_slice(&AAGUID);
        // A credential ID made here is 16 bytes; the length field has two.
        data.extend_from_slice(&(credential_id.len() as u16).to_be_bytes());
        data.extend_from_slice(credential_id);
        data.extend_from_slice(public_key);
    }
    data
}

/// Wraps a new passkey's authenticator data in an attestation object with no attestation
/// statement (WebAuthn, section 8.7), in CTAP2 canonical CBOR:
///
/// ```text
/// {"fmt": "none", "attStmt": {}, "authData": <bytes>}
/// ```
///
/// NativeWarden has nothing to attest with: a passkey in a vault is not bound to a device.
pub(crate) fn attestation_object(authenticator_data: &[u8]) -> Vec<u8> {
    let mut object = Vec::with_capacity(authenticator_data.len() + 32);
    // A map of three pairs; a text string of up to 23 bytes opens with 0x60 plus its length.
    object.push(0xa3);
    object.extend_from_slice(b"\x63fmt\x64none");
    object.extend_from_slice(b"\x67attStmt\xa0");
    object.extend_from_slice(b"\x68authData");
    // A byte string opens with its length, in as few bytes as hold it.
    match authenticator_data.len() {
        length @ 0..=23 => object.push(0x40 | length as u8),
        length @ 24..=0xff => object.extend_from_slice(&[0x58, length as u8]),
        length @ 0x100..=0xffff => {
            object.push(0x59);
            object.extend_from_slice(&(length as u16).to_be_bytes());
        }
        length => {
            object.push(0x5a);
            object.extend_from_slice(&(length as u32).to_be_bytes());
        }
    }
    object.extend_from_slice(authenticator_data);
    object
}

/// Returns the origin of `page` and the relying party ID a passkey request made there is for.
///
/// This is the check a browser makes before it lets a page use WebAuthn (WebAuthn, sections
/// 5.1.3 and 5.1.4.1), and it is what keeps a page from using another website's passkeys:
///
/// - The page must be served over HTTPS, or from `localhost`, and from a domain, not an IP
///   address.
/// - The relying party ID is the page's host when the page names none. One it names must be
///   that host or a parent domain of it that is not a public suffix, so `login.example.com`
///   may name `example.com`, but not `com`, `example.org`, or `other.example.com`.
///
/// A website may also list other origins that may use its relying party ID
/// (`/.well-known/webauthn`). That list is not fetched here, so such a page is refused, and
/// the extension leaves its request to the browser.
pub(crate) fn relying_party(page: &str, named: Option<&str>) -> Result<(String, String)> {
    let refused = |why: &str| Error::InvalidInput(why.to_owned());
    let url = Url::parse(page.trim()).map_err(|_| refused("this page has no address"))?;
    let host = match url.host() {
        Some(Host::Domain(name)) => name.trim_end_matches('.').to_lowercase(),
        Some(Host::Ipv4(_) | Host::Ipv6(_)) => {
            return Err(refused(
                "passkeys work only on pages with a domain name, not an IP address",
            ));
        }
        None => return Err(refused("this page has no address")),
    };
    let is_local = host == "localhost" || host.ends_with(".localhost");
    let is_secure = match url.scheme() {
        "https" => true,
        "http" => is_local,
        _ => false,
    };
    if host.is_empty() || !is_secure {
        return Err(refused("passkeys work only on pages served over HTTPS"));
    }
    let origin = url.origin().ascii_serialization();
    let Some(named) = named.map(|named| named.trim().to_lowercase()) else {
        return Ok((origin, host));
    };
    let is_parent = host
        .strip_suffix(named.as_str())
        .is_some_and(|rest| rest.ends_with('.'));
    // A parent domain must reach at least as far down as the host's registrable domain: one
    // label below its public suffix.
    let is_registrable = psl::domain_str(&host).is_some_and(|registrable| {
        named == registrable
            || named
                .strip_suffix(registrable)
                .is_some_and(|rest| rest.ends_with('.'))
    });
    if named == host || (is_parent && is_registrable && !is_local) {
        Ok((origin, named))
    } else {
        Err(refused(
            "this page may not use passkeys of the website it names",
        ))
    }
}

/// Writes the client data of a ceremony (WebAuthn, section 5.8.1): what the passkey's
/// signature binds to the page's `challenge` and to the `origin` it was made for. The website
/// checks both, which is what makes a signature made for one page useless to another.
///
/// The members are in the order the specification serializes them, which a website that
/// compares the text instead of parsing it relies on.
pub(crate) fn client_data(ceremony: Ceremony, challenge: &[u8], origin: &str) -> Vec<u8> {
    let kind = match ceremony {
        Ceremony::Get => "webauthn.get",
        Ceremony::Create => "webauthn.create",
    };
    // An origin is ASCII with nothing to escape, but it is written as JSON text all the same.
    let origin = serde_json::Value::from(origin).to_string();
    format!(
        r#"{{"type":"{kind}","challenge":"{}","origin":{origin},"crossOrigin":false}}"#,
        encode(challenge)
    )
    .into_bytes()
}

/// Hashes client data as an authenticator signs it.
pub(crate) fn hash_of(client_data: &[u8]) -> [u8; HASH_LENGTH] {
    Sha256::digest(client_data).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_are_written_as_base64url_and_read_from_either_alphabet() {
        assert_eq!(encode(&[0xfb, 0xff, 0xfe]), "-__-");
        assert_eq!(encode(b"ab"), "YWI");
        for written in ["-__-", "+//+", " -__- "] {
            assert_eq!(decode(written).unwrap(), [0xfb, 0xff, 0xfe], "{written}");
        }
        // With or without padding.
        assert_eq!(decode("YWI").unwrap(), b"ab");
        assert_eq!(decode("YWI=").unwrap(), b"ab");
        assert_eq!(decode("").unwrap(), b"");
        assert_eq!(decode("not base64!"), None);
        assert_eq!(decode("YWJ*"), None);
    }

    #[test]
    fn a_credential_id_is_a_uuid_when_it_is_sixteen_bytes_and_base64_otherwise() {
        let id: Vec<u8> = (0x10..0x20).collect();
        let text = credential_id_text(&id);
        assert_eq!(text, "10111213-1415-1617-1819-1a1b1c1d1e1f");
        assert_eq!(credential_id_bytes(&text).unwrap(), id);
        assert_eq!(
            credential_id_bytes("10111213-1415-1617-1819-1A1B1C1D1E1F").unwrap(),
            id
        );
        // Any other length, as a passkey brought in from elsewhere may have.
        let long: Vec<u8> = (0..32).collect();
        let text = credential_id_text(&long);
        assert_eq!(text, format!("b64.{}", encode(&long)));
        assert_eq!(credential_id_bytes(&text).unwrap(), long);
        for not_an_id in ["", "not an id", "b64.***", "1011121314"] {
            assert_eq!(credential_id_bytes(not_an_id), None, "{not_an_id}");
        }
    }

    #[test]
    fn the_authenticator_data_names_the_website_and_says_the_user_was_verified() {
        let data = authenticator_data("example.com", 0, None);
        assert_eq!(data.len(), 37);
        assert_eq!(
            data[..32],
            Sha256::digest(b"example.com")[..],
            "the hash of the relying party ID"
        );
        // Present, verified, and backed up, and no new passkey in it.
        assert_eq!(data[32], 0b0001_1101);
        assert_eq!(data[33..], [0, 0, 0, 0]);
        assert_eq!(
            authenticator_data("example.com", 0x0102_0304, None)[33..],
            [1, 2, 3, 4]
        );
    }

    #[test]
    fn a_new_passkeys_authenticator_data_carries_its_id_and_its_public_key() {
        let id: Vec<u8> = (1..=16).collect();
        let key = [0xa5_u8; 77];
        let data = authenticator_data("example.com", 0, Some((&id, &key)));
        assert_eq!(data.len(), 37 + 16 + 2 + 16 + 77);
        assert_eq!(data[32], 0b0101_1101);
        assert_eq!(data[37..53], AAGUID);
        assert_eq!(
            uuid::Uuid::from_bytes(AAGUID).to_string(),
            "900082d3-90b2-4022-b882-6eff1b7603e5"
        );
        assert_eq!(data[53..55], [0, 16]);
        assert_eq!(data[55..71], id[..]);
        assert_eq!(data[71..], key[..]);
    }

    #[test]
    fn an_attestation_object_is_the_authenticator_data_and_no_statement() {
        let data = vec![7_u8; 148];
        let object = attestation_object(&data);
        let mut expected = vec![0xa3];
        expected.extend_from_slice(b"\x63fmt\x64none\x67attStmt\xa0\x68authData\x58\x94");
        expected.extend_from_slice(&data);
        assert_eq!(object, expected);
        // The length of the data is written in as few bytes as hold it.
        let headed = |length: usize| {
            let object = attestation_object(&vec![0; length]);
            object[28..object.len() - length].to_vec()
        };
        assert_eq!(headed(0), [0x40]);
        assert_eq!(headed(23), [0x57]);
        assert_eq!(headed(24), [0x58, 24]);
        assert_eq!(headed(255), [0x58, 255]);
        assert_eq!(headed(256), [0x59, 1, 0]);
        assert_eq!(headed(65_536), [0x5a, 0, 1, 0, 0]);
    }

    #[test]
    fn a_page_may_name_its_own_host_or_a_parent_of_it_and_no_other_website() {
        let of = |page: &str, named: Option<&str>| relying_party(page, named).ok();
        let both = |origin: &str, rp_id: &str| Some((origin.to_owned(), rp_id.to_owned()));

        // Naming nothing is naming the page's host.
        assert_eq!(
            of("https://login.example.com/start?x=1#y", None),
            both("https://login.example.com", "login.example.com")
        );
        assert_eq!(
            of("https://Login.Example.com:8443/", None),
            both("https://login.example.com:8443", "login.example.com")
        );
        // Its own host, or a parent domain of it down to the registrable domain.
        for named in ["login.example.com", "example.com", " Example.COM "] {
            assert!(
                of("https://login.example.com/", Some(named)).is_some(),
                "{named}"
            );
        }
        assert_eq!(
            of("https://a.b.example.co.uk/", Some("example.co.uk")),
            both("https://a.b.example.co.uk", "example.co.uk")
        );
        assert_eq!(
            of("https://a.b.example.co.uk/", Some("b.example.co.uk")),
            both("https://a.b.example.co.uk", "b.example.co.uk")
        );
        // Not a public suffix, another website, a sibling, a child, or a lookalike.
        for (page, named) in [
            ("https://login.example.com/", "com"),
            ("https://a.example.co.uk/", "co.uk"),
            ("https://one.github.io/", "github.io"),
            ("https://login.example.com/", "example.org"),
            ("https://login.example.com/", "other.example.com"),
            ("https://example.com/", "login.example.com"),
            ("https://notexample.com/", "example.com"),
            ("https://example.com.evil.net/", "example.com"),
            ("https://login.example.com/", ""),
            ("https://login.example.com/", "."),
            ("https://login.example.com/", ".example.com"),
        ] {
            assert_eq!(of(page, Some(named)), None, "{named} at {page}");
        }
        // A website on a private suffix is its own, and may be named by its pages.
        assert_eq!(
            of("https://one.github.io/", Some("one.github.io")),
            both("https://one.github.io", "one.github.io")
        );
    }

    #[test]
    fn passkeys_are_for_secure_pages_with_a_domain_name() {
        let of = |page: &str| relying_party(page, None).ok().map(|(_, rp_id)| rp_id);
        assert_eq!(of("https://example.com").as_deref(), Some("example.com"));
        // A local page is as good as a secure one, and names only itself.
        assert_eq!(of("http://localhost:3000/").as_deref(), Some("localhost"));
        assert_eq!(
            relying_party("http://app.localhost:3000/", None).unwrap(),
            (
                "http://app.localhost:3000".to_owned(),
                "app.localhost".to_owned()
            )
        );
        assert!(relying_party("http://app.localhost/", Some("localhost")).is_err());
        for refused in [
            "http://example.com/",
            "https://192.168.1.1/",
            "https://[::1]/",
            "http://127.0.0.1/",
            "file:///Users/somebody/page.html",
            "chrome://settings/",
            "about:blank",
            "example.com",
            "",
        ] {
            assert_eq!(of(refused), None, "{refused}");
        }
    }

    #[test]
    fn the_client_data_binds_a_signature_to_the_challenge_and_the_origin() {
        let data = client_data(Ceremony::Get, &[0xfb, 0xff, 0xfe], "https://example.com");
        assert_eq!(
            String::from_utf8(data.clone()).unwrap(),
            r#"{"type":"webauthn.get","challenge":"-__-","origin":"https://example.com","crossOrigin":false}"#
        );
        let made = client_data(Ceremony::Create, b"ab", "https://example.com:8443");
        assert_eq!(
            String::from_utf8(made).unwrap(),
            r#"{"type":"webauthn.create","challenge":"YWI","origin":"https://example.com:8443","crossOrigin":false}"#
        );
        // It is JSON whatever the origin holds.
        let odd = client_data(Ceremony::Get, b"", "a\"b\\c");
        let read: serde_json::Value = serde_json::from_slice(&odd).unwrap();
        assert_eq!(read["origin"], "a\"b\\c");
        assert_eq!(hash_of(&data), <[u8; 32]>::from(Sha256::digest(&data)));
    }

    #[test]
    fn a_new_passkey_is_made_only_as_it_can_be() {
        let asked = || NewPasskey {
            rp_id: "example.com".into(),
            rp_name: None,
            user_handle: encode(b"user-1"),
            user_name: "me@example.com".into(),
            user_display_name: None,
            client_data_hash: encode(&[9; 32]),
            algorithms: vec![-257, -7],
            excluded: Vec::new(),
            home: None,
        };
        assert_eq!(check_new(&asked()).unwrap(), b"user-1");
        // Any algorithm, when the website names none.
        let any = NewPasskey {
            algorithms: Vec::new(),
            ..asked()
        };
        assert!(check_new(&any).is_ok());
        let other = NewPasskey {
            algorithms: vec![-257, -8],
            ..asked()
        };
        assert!(matches!(check_new(&other), Err(Error::Unsupported(_))));
        for (user_handle, hash) in [
            (String::new(), encode(&[9; 32])),
            (encode(&[1; 65]), encode(&[9; 32])),
            ("***".to_owned(), encode(&[9; 32])),
            (encode(b"user-1"), encode(&[9; 31])),
            (encode(b"user-1"), "***".to_owned()),
        ] {
            let wrong = NewPasskey {
                user_handle,
                client_data_hash: hash,
                ..asked()
            };
            assert!(matches!(check_new(&wrong), Err(Error::InvalidInput(_))));
        }
        let nowhere = NewPasskey {
            rp_id: " ".into(),
            ..asked()
        };
        assert!(matches!(check_new(&nowhere), Err(Error::InvalidInput(_))));
    }

    #[test]
    fn the_credential_ids_a_request_names_are_read_and_the_rest_left_out() {
        let named = vec![
            encode(b"one"),
            "***".to_owned(),
            String::new(),
            encode(&[1; 1024]),
            encode(b"two"),
        ];
        assert_eq!(credential_ids(&named), [b"one".to_vec(), b"two".to_vec()]);
    }
}
