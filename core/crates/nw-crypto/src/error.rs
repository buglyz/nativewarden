/// Error returned by cryptographic operations. Never includes key material or plaintext.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The encrypted payload is structurally invalid.
    #[error("malformed encrypted value: {0}")]
    Malformed(&'static str),

    /// The payload or key specifies an unsupported COSE algorithm ID.
    #[error("unsupported COSE cipher algorithm {0}")]
    UnsupportedAlgorithm(i64),

    /// The payload uses an obsolete (unauthenticated) or unknown Bitwarden encryption type.
    #[error("unsupported or obsolete encryption type {0}")]
    UnsupportedType(u32),

    /// The ciphertext type, key type, or payload content type does not match this operation.
    #[error("ciphertext type does not match this key or operation")]
    WrongKind,

    /// The ciphertext's key ID does not match this key.
    #[error("value was encrypted with a different key")]
    WrongKey,

    /// Encryption was requested with a COSE key, which is currently read-only.
    #[error("encrypting with COSE keys is not supported")]
    ReadOnlyKey,

    /// Authentication failed: the ciphertext was tampered with or the key is wrong.
    #[error("authentication failed")]
    NotAuthentic,

    /// Decryption or unpadding failed.
    #[error("decryption failed")]
    Decrypt,

    /// Key material has an invalid byte length.
    #[error("invalid key length: {0} bytes")]
    KeyLength(usize),

    /// Key derivation parameters are out of acceptable bounds or rejected by the KDF.
    #[error("invalid key derivation settings: {0}")]
    Kdf(&'static str),

    /// An RSA private or public key failed to decode, failed validation, or is too short.
    #[error("invalid RSA {0} key")]
    RsaKey(&'static str),

    /// An SSH private key is unsupported, malformed, or internally inconsistent.
    #[error("invalid SSH key: {0}")]
    SshKey(&'static str),

    /// A passkey's key is not a P-256 key, or could not be encoded or used.
    #[error("invalid passkey key: {0}")]
    PasskeyKey(&'static str),

    /// Decrypted bytes expected to be UTF-8 text are not valid UTF-8.
    #[error("decrypted value is not valid UTF-8")]
    NotText,

    /// The OS random number generator failed.
    #[error("system random number generator failed")]
    Random,
}
