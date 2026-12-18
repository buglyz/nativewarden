//! ECDSA P-256 keys for passkeys.
//!
//! A passkey kept in a Bitwarden vault is a WebAuthn credential whose private key is an ECDSA
//! key on the NIST P-256 curve, signing with SHA-256 (COSE algorithm ES256). The vault stores
//! it as a PKCS#8 document. This module reads and writes that document, signs with the key, and
//! encodes its public half the two ways WebAuthn hands it to a website: as a COSE key inside
//! the authenticator data, and as a `SubjectPublicKeyInfo` document.
//!
//! The curve arithmetic and ECDSA come from RustCrypto's `p256`. Signatures are deterministic
//! (RFC 6979), so signing needs no random numbers.

use p256::{
    ecdsa::{
        DerSignature, SigningKey, VerifyingKey,
        signature::{Signer, Verifier},
    },
    elliptic_curve::Generate,
    pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey},
};
use zeroize::Zeroizing;

use crate::Error;

/// COSE algorithm identifier for ECDSA on P-256 with SHA-256, the one algorithm these keys use.
pub const ES256: i64 = -7;

/// Length in bytes of each coordinate of a P-256 public key.
const COORDINATE_LENGTH: usize = 32;

/// A passkey's private key. Zeroized on drop and redacted in `Debug` output.
pub struct PasskeyKey(SigningKey);

impl std::fmt::Debug for PasskeyKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PasskeyKey(..)")
    }
}

impl PasskeyKey {
    /// Generates a new random key using the OS CSPRNG.
    pub fn generate() -> Result<Self, Error> {
        SigningKey::try_generate_from_rng(&mut getrandom::SysRng)
            .map(Self)
            .map_err(|_| Error::Random)
    }

    /// Reads a key from its PKCS#8 document (DER), as the vault stores it.
    ///
    /// Returns [`Error::PasskeyKey`] for anything but a P-256 private key.
    pub fn from_pkcs8(der: &[u8]) -> Result<Self, Error> {
        SigningKey::from_pkcs8_der(der)
            .map(Self)
            .map_err(|_| Error::PasskeyKey("not a P-256 private key in PKCS#8"))
    }

    /// Writes the key as a PKCS#8 document (DER), as the vault stores it.
    pub fn to_pkcs8(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.0
            .to_pkcs8_der()
            .map(|document| Zeroizing::new(document.as_bytes().to_vec()))
            .map_err(|_| Error::PasskeyKey("could not encode the private key"))
    }

    /// Signs `message` (hashed with SHA-256) and returns the signature in ASN.1 DER, the
    /// encoding WebAuthn uses for ES256.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let signature: DerSignature = self
            .0
            .try_sign(message)
            .map_err(|_| Error::PasskeyKey("could not sign"))?;
        Ok(signature.as_bytes().to_vec())
    }

    /// The public key as a `SubjectPublicKeyInfo` document (DER).
    pub fn public_key_der(&self) -> Result<Vec<u8>, Error> {
        self.0
            .verifying_key()
            .to_public_key_der()
            .map(|document| document.as_bytes().to_vec())
            .map_err(|_| Error::PasskeyKey("could not encode the public key"))
    }

    /// The public key as a COSE key (RFC 9053) in CTAP2 canonical CBOR, as it appears in the
    /// attested credential data of a new passkey:
    ///
    /// ```text
    /// {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}
    /// ```
    pub fn cose_public_key(&self) -> Vec<u8> {
        let point = self.0.verifying_key().to_sec1_point(false);
        // An uncompressed point always has both coordinates.
        let x = point.x().map(|x| x.to_vec()).unwrap_or_default();
        let y = point.y().map(|y| y.to_vec()).unwrap_or_default();
        let mut key = Vec::with_capacity(13 + 2 * COORDINATE_LENGTH);
        // A map of five pairs; 0x26 is -7, 0x20 to 0x22 are -1 to -3, and 0x58 0x20 opens a
        // byte string of 32 bytes.
        key.extend_from_slice(&[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
        key.extend_from_slice(&x);
        key.extend_from_slice(&[0x22, 0x58, 0x20]);
        key.extend_from_slice(&y);
        key
    }
}

/// Verifies that `signature` (ASN.1 DER) is an ES256 signature of `message` by the key in
/// `public_key_der` (a `SubjectPublicKeyInfo` document, as [`PasskeyKey::public_key_der`]
/// returns).
///
/// Returns [`Error::PasskeyKey`] for a public key that is not a P-256 key,
/// [`Error::Malformed`] for a signature that is not DER, and [`Error::NotAuthentic`] when the
/// signature does not verify.
pub fn verify(public_key_der: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
    let key = VerifyingKey::from_public_key_der(public_key_der)
        .map_err(|_| Error::PasskeyKey("not a P-256 public key"))?;
    let signature = DerSignature::from_bytes(signature)
        .map_err(|_| Error::Malformed("ECDSA signature is not ASN.1 DER"))?;
    key.verify(message, &signature)
        .map_err(|_| Error::NotAuthentic)
}

#[cfg(test)]
mod tests {
    use data_encoding::HEXLOWER;

    use super::*;
    use crate::cbor::{self, Value};

    /// A P-256 private key in PKCS#8 made by OpenSSL 4.1 (`openssl genpkey`), its public key
    /// (`openssl pkey -pubout`), and OpenSSL's signature of `SIGNED` with it
    /// (`openssl dgst -sha256 -sign`). It guards nothing.
    const KEY: &str = "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b020101042027f5\
                       e126313be480fef92c32a2c5e708f7b98f0568e65db8cee01ad2399bf7b3a144034200046dcd\
                       23ff35eb239dc0bb7928bc5a8ed047cae2e29e9daf3a6343b06ef1095e87dfcc991e61b43a9e\
                       e113afc688a0e569706f4950284a53df49150c0231cad38e";
    const PUBLIC: &str = "3059301306072a8648ce3d020106082a8648ce3d030107034200046dcd23ff35eb239dc0bb\
                          7928bc5a8ed047cae2e29e9daf3a6343b06ef1095e87dfcc991e61b43a9ee113afc688a0e5\
                          69706f4950284a53df49150c0231cad38e";
    const SIGNED: &[u8] = b"a message signed outside this crate";
    const SIGNATURE: &str = "3046022100c32d7574699a9cadd6c493c2a52dc9146e019c16aa0ae1b62e9df3394937f\
                             b0f022100c2f21128cf120049625a8e9299c8ffe360cbcf6e2aff043d719cd845ebd8a5\
                             cb";

    fn hex(text: &str) -> Vec<u8> {
        HEXLOWER.decode(text.as_bytes()).unwrap()
    }

    #[test]
    fn a_key_made_by_openssl_is_read_and_written_back_as_it_was() {
        let key = PasskeyKey::from_pkcs8(&hex(KEY)).unwrap();
        assert_eq!(key.to_pkcs8().unwrap().as_slice(), hex(KEY));
        assert_eq!(key.public_key_der().unwrap(), hex(PUBLIC));
    }

    #[test]
    fn a_signature_by_openssl_verifies_and_so_does_our_own() {
        verify(&hex(PUBLIC), SIGNED, &hex(SIGNATURE)).unwrap();

        let key = PasskeyKey::from_pkcs8(&hex(KEY)).unwrap();
        let ours = key.sign(SIGNED).unwrap();
        verify(&hex(PUBLIC), SIGNED, &ours).unwrap();
        // Signing is deterministic, so the same message always has the same signature.
        assert_eq!(ours, key.sign(SIGNED).unwrap());
    }

    #[test]
    fn a_signature_is_the_one_rfc_6979_gives() {
        // RFC 6979, appendix A.2.5: the P-256 key and its signature of "sample" with SHA-256.
        let scalar = hex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
        let pkcs8 = p256::SecretKey::from_slice(&scalar)
            .unwrap()
            .to_pkcs8_der()
            .unwrap();
        let key = PasskeyKey::from_pkcs8(pkcs8.as_bytes()).unwrap();
        let r = hex("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716");
        let s = hex("f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8");
        // Both numbers have their top bit set, so DER puts a zero byte before each.
        let mut expected = vec![0x30, 0x46];
        for number in [r, s] {
            expected.extend_from_slice(&[0x02, 0x21, 0x00]);
            expected.extend_from_slice(&number);
        }
        assert_eq!(key.sign(b"sample").unwrap(), expected);
    }

    #[test]
    fn a_changed_message_or_signature_or_another_key_does_not_verify() {
        let key = PasskeyKey::from_pkcs8(&hex(KEY)).unwrap();
        let signature = key.sign(SIGNED).unwrap();
        assert_eq!(
            verify(&hex(PUBLIC), b"another message", &signature),
            Err(Error::NotAuthentic)
        );
        let mut changed = signature.clone();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        assert_eq!(
            verify(&hex(PUBLIC), SIGNED, &changed),
            Err(Error::NotAuthentic)
        );
        let other = PasskeyKey::generate().unwrap().public_key_der().unwrap();
        assert_eq!(verify(&other, SIGNED, &signature), Err(Error::NotAuthentic));
        // A signature that is not DER, and a key that is not a P-256 public key.
        assert!(matches!(
            verify(&hex(PUBLIC), SIGNED, &signature[..10]),
            Err(Error::Malformed(_))
        ));
        assert!(matches!(
            verify(&hex(KEY), SIGNED, &signature),
            Err(Error::PasskeyKey(_))
        ));
    }

    #[test]
    fn a_new_key_is_its_own_and_comes_back_from_what_is_stored() {
        let key = PasskeyKey::generate().unwrap();
        let other = PasskeyKey::generate().unwrap();
        assert_ne!(
            key.to_pkcs8().unwrap().as_slice(),
            other.to_pkcs8().unwrap().as_slice()
        );
        let stored = key.to_pkcs8().unwrap();
        let read = PasskeyKey::from_pkcs8(&stored).unwrap();
        assert_eq!(
            read.public_key_der().unwrap(),
            key.public_key_der().unwrap()
        );
        let signature = read.sign(b"hello").unwrap();
        verify(&key.public_key_der().unwrap(), b"hello", &signature).unwrap();
        assert_eq!(format!("{key:?}"), "PasskeyKey(..)");
    }

    #[test]
    fn what_is_not_a_p256_key_is_refused() {
        for not_a_key in [&b""[..], b"not a key", &hex(PUBLIC), &hex(KEY)[..100]] {
            assert!(matches!(
                PasskeyKey::from_pkcs8(not_a_key),
                Err(Error::PasskeyKey(_))
            ));
        }
        // An Ed25519 key in PKCS#8 (RFC 8410, section 10.3) is another kind of key.
        let ed25519 = hex(
            "302e020100300506032b657004220420d4ee72dbf913584ad5b6d8f1f769f8ad3afe7c28cbf1d4fbe097a88f44755842",
        );
        assert!(matches!(
            PasskeyKey::from_pkcs8(&ed25519),
            Err(Error::PasskeyKey(_))
        ));
    }

    #[test]
    fn the_public_key_as_a_cose_key_names_the_curve_and_carries_both_coordinates() {
        let key = PasskeyKey::from_pkcs8(&hex(KEY)).unwrap();
        let encoded = key.cose_public_key();
        assert_eq!(encoded.len(), 77);
        // The uncompressed point ends the public key document: 0x04, x, y.
        let public = hex(PUBLIC);
        let point = &public[public.len() - 65..];
        assert_eq!(point[0], 0x04);
        assert_eq!(
            cbor::decode(&encoded).unwrap(),
            Value::Map(vec![
                (Value::Integer(1), Value::Integer(2)),
                (Value::Integer(3), Value::Integer(ES256.into())),
                (Value::Integer(-1), Value::Integer(1)),
                (Value::Integer(-2), Value::Bytes(point[1..33].to_vec())),
                (Value::Integer(-3), Value::Bytes(point[33..].to_vec())),
            ])
        );
    }
}
