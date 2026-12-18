//! A website's side of a passkey, for checking what NativeWarden hands to one.
//!
//! A website (a WebAuthn relying party) keeps a new passkey's credential ID and public key out
//! of its attestation object, and later checks each sign-in's signature against that key. These
//! helpers do the same with RustCrypto's `p256` directly, not through `nw-crypto`'s passkey
//! code, so that the code under test is not what judges it. They also make a passkey's key the
//! way another client would, for tests of passkeys NativeWarden did not create.

use data_encoding::BASE64URL_NOPAD;
use nw_crypto::cbor::{self, Value};
use p256::{
    ecdsa::{
        DerSignature, SigningKey, VerifyingKey,
        signature::{Signer, Verifier},
    },
    elliptic_curve::Generate,
    pkcs8::EncodePrivateKey,
};
use sha2::{Digest, Sha256};

/// What a website keeps of a passkey registered with it, read from the attestation object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisteredPasskey {
    /// SHA-256 of the relying party ID the passkey was made for.
    pub rp_id_hash: [u8; 32],
    /// Flags of the authenticator data: user present 0x01, user verified 0x04, backup eligible
    /// 0x08, backed up 0x10, attested credential data 0x40.
    pub flags: u8,
    /// Signature counter at registration.
    pub counter: u32,
    /// The kind of authenticator that made it.
    pub aaguid: [u8; 16],
    /// Credential ID.
    pub credential_id: Vec<u8>,
    /// COSE algorithm identifier of the key.
    pub algorithm: i128,
    /// The public key as an uncompressed SEC1 point: `0x04`, x, y.
    pub public_key: Vec<u8>,
    /// The attestation statement format (`"none"` for an authenticator that attests nothing).
    pub format: String,
    /// The authenticator data the object wraps.
    pub authenticator_data: Vec<u8>,
}

/// Reads an attestation object as a website does on registration. Panics on anything a website
/// would reject as malformed.
pub fn read_attestation(attestation_object: &[u8]) -> RegisteredPasskey {
    // A decoded value wipes itself when dropped, so its parts are copied out, not moved.
    fn member<Key: PartialEq<Value>>(map: &Value, key: Key, what: &str) -> Value {
        let Value::Map(pairs) = map else {
            panic!("{what} is in a map");
        };
        pairs
            .iter()
            .find(|(found, _)| key == *found)
            .map(|(_, value)| value.clone())
            .unwrap_or_else(|| panic!("there is no {what}"))
    }
    struct Named<'a>(&'a str);
    impl PartialEq<Value> for Named<'_> {
        fn eq(&self, other: &Value) -> bool {
            matches!(other, Value::Text(text) if text == self.0)
        }
    }
    struct Labelled(i128);
    impl PartialEq<Value> for Labelled {
        fn eq(&self, other: &Value) -> bool {
            matches!(other, Value::Integer(label) if *label == self.0)
        }
    }
    fn bytes(value: &Value, what: &str) -> Vec<u8> {
        match value {
            Value::Bytes(bytes) => bytes.clone(),
            _ => panic!("{what} is bytes"),
        }
    }

    let object = cbor::decode(attestation_object).expect("an attestation object");
    let format = match &member(&object, Named("fmt"), "fmt") {
        Value::Text(format) => format.clone(),
        _ => panic!("fmt is text"),
    };
    assert!(
        member(&object, Named("attStmt"), "attStmt") == Value::Map(Vec::new()),
        "an attestation statement where none is expected"
    );
    let data = bytes(&member(&object, Named("authData"), "authData"), "authData");
    assert!(data.len() > 55, "authenticator data with a passkey in it");
    let id_length = usize::from(u16::from_be_bytes([data[53], data[54]]));
    let credential_id = data[55..55 + id_length].to_vec();
    // What follows the credential ID is the public key as a COSE key, and nothing after it.
    let key = cbor::decode(&data[55 + id_length..]).expect("a COSE key");
    let integer = |label: i128, what: &str| match member(&key, Labelled(label), what) {
        Value::Integer(integer) => integer,
        _ => panic!("{what} is a number"),
    };
    assert_eq!(integer(1, "key type"), 2, "an elliptic curve key");
    assert_eq!(integer(-1, "curve"), 1, "on P-256");
    let x = bytes(&member(&key, Labelled(-2), "x"), "x");
    let y = bytes(&member(&key, Labelled(-3), "y"), "y");
    RegisteredPasskey {
        rp_id_hash: data[..32].try_into().unwrap(),
        flags: data[32],
        counter: u32::from_be_bytes(data[33..37].try_into().unwrap()),
        aaguid: data[37..53].try_into().unwrap(),
        credential_id,
        algorithm: integer(3, "algorithm"),
        public_key: [&[0x04][..], &x, &y].concat(),
        format,
        authenticator_data: data,
    }
}

/// Checks a sign-in as a website does: that `signature` is the passkey's (its public key an
/// uncompressed SEC1 point) over the authenticator data followed by the SHA-256 of the client
/// data.
pub fn passkey_signed(
    public_key: &[u8],
    authenticator_data: &[u8],
    client_data: &[u8],
    signature: &[u8],
) -> bool {
    passkey_signed_hash(
        public_key,
        authenticator_data,
        &Sha256::digest(client_data),
        signature,
    )
}

/// Like [`passkey_signed`], given the hash of the client data instead of the client data.
pub fn passkey_signed_hash(
    public_key: &[u8],
    authenticator_data: &[u8],
    client_data_hash: &[u8],
    signature: &[u8],
) -> bool {
    let Ok(key) = VerifyingKey::from_sec1_bytes(public_key) else {
        return false;
    };
    let Ok(signature) = DerSignature::from_bytes(signature) else {
        return false;
    };
    let message = [authenticator_data, client_data_hash].concat();
    key.verify(&message, &signature).is_ok()
}

/// A passkey's key made outside NativeWarden, as another client would make and store one.
pub struct ForeignPasskey {
    key: SigningKey,
}

impl ForeignPasskey {
    /// Makes a new key.
    pub fn generate() -> Self {
        Self {
            key: SigningKey::try_generate_from_rng(&mut getrandom::SysRng).expect("a key"),
        }
    }

    /// The private key as Bitwarden's clients store it (`keyValue`): its PKCS#8 document in
    /// base64url.
    pub fn stored(&self) -> String {
        let document = self.key.to_pkcs8_der().expect("PKCS#8");
        BASE64URL_NOPAD.encode(document.as_bytes())
    }

    /// The public key as an uncompressed SEC1 point, to check signatures against with
    /// [`passkey_signed`].
    pub fn public_key(&self) -> Vec<u8> {
        self.key
            .verifying_key()
            .to_sec1_point(false)
            .to_bytes()
            .to_vec()
    }

    /// Signs as a passkey does, for tests of the helpers themselves.
    pub fn sign(&self, authenticator_data: &[u8], client_data: &[u8]) -> Vec<u8> {
        let message = [authenticator_data, &Sha256::digest(client_data)[..]].concat();
        let signature: DerSignature = self.key.sign(&message);
        signature.as_bytes().to_vec()
    }
}

/// Returns the public key (an uncompressed SEC1 point) of a private key as Bitwarden's clients
/// store one (`keyValue`: its PKCS#8 document in base64url), to tell whose key a stored one is.
/// Panics if it is not such a key.
pub fn public_key_of_stored(key_value: &str) -> Vec<u8> {
    use p256::pkcs8::DecodePrivateKey;
    let key = SigningKey::from_pkcs8_der(&from_base64url(key_value)).expect("a P-256 key");
    key.verifying_key().to_sec1_point(false).to_bytes().to_vec()
}

/// Encodes bytes as base64url without padding, as passkey requests and replies carry them.
pub fn base64url(bytes: &[u8]) -> String {
    BASE64URL_NOPAD.encode(bytes)
}

/// Decodes base64url without padding. Panics on anything else.
pub fn from_base64url(text: &str) -> Vec<u8> {
    BASE64URL_NOPAD
        .decode(text.as_bytes())
        .unwrap_or_else(|_| panic!("{text:?} is not base64url"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signature_is_the_keys_over_the_data_and_the_hash_of_the_client_data() {
        let passkey = ForeignPasskey::generate();
        let signature = passkey.sign(b"authenticator data", b"client data");
        let public_key = passkey.public_key();
        assert_eq!(public_key.len(), 65);
        assert!(passkey_signed(
            &public_key,
            b"authenticator data",
            b"client data",
            &signature
        ));
        assert!(!passkey_signed(
            &public_key,
            b"authenticator data",
            b"other client data",
            &signature
        ));
        assert!(!passkey_signed(
            &ForeignPasskey::generate().public_key(),
            b"authenticator data",
            b"client data",
            &signature
        ));
        assert!(!passkey_signed(&public_key, b"", b"", b"not a signature"));
        assert_eq!(from_base64url(&base64url(&[0xfb, 0xff])), [0xfb, 0xff]);
        // What is stored is a PKCS#8 document: a DER sequence of 138 bytes for this curve.
        let stored = from_base64url(&passkey.stored());
        assert_eq!((stored[0], stored.len()), (0x30, 138));
        assert_eq!(public_key_of_stored(&passkey.stored()), public_key);
    }
}
