//! Client-side Bitwarden cryptography: key derivation from the master password, vault
//! encryption and decryption, Sends, SSH keys, and the keys of passkeys.
//!
//! # Scope
//!
//! This crate does not implement cryptographic primitives. AES, HMAC, PBKDF2, Argon2, HKDF,
//! RSA, ECDSA, AES-GCM, and XChaCha20-Poly1305 all come from the RustCrypto crates — the same
//! libraries Bitwarden's official Rust SDK uses. This crate provides the protocol layer on
//! top: key hierarchy, wire serialization, and authentication checks.
//!
//! The one construction assembled here is XAES-256-GCM (AES-256-GCM with per-message key
//! derivation), which is about a dozen lines over AES and verified against the test vectors
//! in its specification.
//!
//! Classic encryption follows Bitwarden's documented formats and [rbw] (MIT-licensed). The
//! newer COSE-based format was implemented from Bitwarden's source and test vectors. Both
//! are cross-checked against Bitwarden's official implementation in
//! `tests/against_bitwarden.rs`. This crate has not been independently audited.
//!
//! # Key hierarchy
//!
//! - **Master key** ([`MasterKey`]): derived slowly from the master password using
//!   server-provided [`Kdf`] parameters. Used only to authenticate to the server and unwrap
//!   the user key.
//! - **User key**: a random [`SymmetricKey`] generated when the account is created. Encrypts
//!   vault data, the account's [`PrivateKey`], and per-item or per-attachment keys.
//! - **Organization key**: a [`SymmetricKey`] shared with each member by encrypting it to
//!   their [`PublicKey`].
//! - **Send secret** ([`SendSecret`]): a random 16-byte secret shared via the Send URL
//!   fragment so recipients without an account can derive the key to decrypt the Send.
//!
//! # Classic and newer encryption
//!
//! **Classic** encryption uses AES-256-CBC with HMAC-SHA256 under 64-byte keys. Most
//! Bitwarden accounts use this format, and this crate both reads and writes it.
//!
//! **Newer** encryption wraps keys and ciphertexts in COSE objects. Keys declare their
//! algorithm and key ID; ciphertexts declare the algorithm, key ID, and content type; and
//! vault items can be sealed as a single CBOR document ([`SymmetricKey::unseal`]). This
//! crate currently **reads** this format only: encrypting with a COSE key returns
//! [`Error::ReadOnlyKey`]. Account signatures are not verified, as they are not required to
//! decrypt a vault.
//!
//! # Security invariants
//!
//! - **Authenticate before decrypting.** Classic values include an HMAC-SHA256 over the IV
//!   and ciphertext, verified in constant time before decryption. Newer ciphers are AEADs
//!   that authenticate on decryption. Obsolete unauthenticated encryption types are rejected
//!   unconditionally to prevent downgrade attacks.
//! - **Strict domain separation.** Newer ciphertexts authenticate their key ID and content
//!   type. Key ID mismatches are rejected, keys are only unwrapped from payloads marked as
//!   keys, and sealed documents only open for their declared purpose.
//! - **Validate server-supplied KDF parameters.** Parameters outside safe bounds are
//!   rejected because the server supplies them before the client authenticates.
//! - **Zeroize secrets on drop.** Key material is wiped on drop and redacted in `Debug`
//!   output. Memory is not locked (`mlock`), so keys can still reach swap or a core dump
//!   unless disabled at the process level.
//!
//! [rbw]: https://github.com/doy/rbw

#![warn(missing_docs)]
// Keep this crate free of unsafe code.
#![forbid(unsafe_code)]

mod asymmetric;
pub mod cbor;
mod cose;
pub mod ed25519;
mod error;
mod format;
mod kdf;
mod local;
pub mod passkey;
mod send;
pub mod ssh;
mod symmetric;

pub use asymmetric::{PrivateKey, PublicKey};
pub use error::Error;
pub use kdf::{Kdf, MasterKey};
pub use local::{DeviceKey, LocalKey};
pub use send::SendSecret;
pub use symmetric::{SealedAs, SymmetricKey};

/// Generates `N` random bytes using the OS CSPRNG.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], Error> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| Error::Random)?;
    Ok(bytes)
}
