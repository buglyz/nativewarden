//! Ed25519 signature verification for detached messages.
//!
//! Used to authenticate signed documents that are not vault data, such as the update list the
//! release workflow publishes for apps that update themselves. Verification is strict: it
//! rejects non-canonical signatures and small-order public keys (see
//! [`ed25519_dalek::VerifyingKey::verify_strict`]).

use ed25519_dalek::{Signature, VerifyingKey};

use crate::Error;

/// Length of an Ed25519 public key in bytes.
pub const PUBLIC_KEY_LENGTH: usize = 32;
/// Length of an Ed25519 signature in bytes.
pub const SIGNATURE_LENGTH: usize = 64;

/// Verifies that `signature` is a valid Ed25519 signature of `message` by `public_key`.
///
/// Returns [`Error::KeyLength`] for a public key that is not 32 bytes,
/// [`Error::Malformed`] for a signature that is not 64 bytes or a public key that is not a valid
/// curve point, and [`Error::NotAuthentic`] when the signature does not verify.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
    let public_key: &[u8; PUBLIC_KEY_LENGTH] = public_key
        .try_into()
        .map_err(|_| Error::KeyLength(public_key.len()))?;
    let signature: &[u8; SIGNATURE_LENGTH] = signature
        .try_into()
        .map_err(|_| Error::Malformed("Ed25519 signature must be 64 bytes"))?;
    let key = VerifyingKey::from_bytes(public_key)
        .map_err(|_| Error::Malformed("invalid Ed25519 public key"))?;
    key.verify_strict(message, &Signature::from_bytes(signature))
        .map_err(|_| Error::NotAuthentic)
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};

    use super::*;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7; 32])
    }

    #[test]
    fn a_signature_by_the_key_verifies() {
        let key = key();
        let signature = key.sign(b"the message");
        verify(
            key.verifying_key().as_bytes(),
            b"the message",
            &signature.to_bytes(),
        )
        .unwrap();
    }

    #[test]
    fn a_changed_message_or_signature_or_another_key_does_not() {
        let key = key();
        let signature = key.sign(b"the message").to_bytes();
        let public = key.verifying_key().to_bytes();
        assert!(matches!(
            verify(&public, b"the messagE", &signature),
            Err(Error::NotAuthentic)
        ));
        let mut changed = signature;
        changed[10] ^= 1;
        assert!(matches!(
            verify(&public, b"the message", &changed),
            Err(Error::NotAuthentic)
        ));
        let other = SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes();
        assert!(matches!(
            verify(&other, b"the message", &signature),
            Err(Error::NotAuthentic)
        ));
    }

    #[test]
    fn wrong_lengths_are_refused() {
        let key = key();
        let signature = key.sign(b"m").to_bytes();
        let public = key.verifying_key().to_bytes();
        assert!(matches!(
            verify(&public[..31], b"m", &signature),
            Err(Error::KeyLength(31))
        ));
        assert!(matches!(
            verify(&public, b"m", &signature[..63]),
            Err(Error::Malformed(_))
        ));
    }
}
