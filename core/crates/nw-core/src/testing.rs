//! Offline test fixtures for this crate and downstream crates.
//!
//! Writes an account and cached vault to disk from a Bitwarden test vector so tests can unlock
//! and exercise the vault without running a server. Enabled only in tests or with the `testing`
//! feature; never included in release builds.

use serde_json::{Value, json};

use crate::{
    NewItem, Paths,
    api::ServerUrls,
    crypto::{KdfParams, KeyRing, MasterKey, PasskeyKey},
    store::{self, Account, VaultCache, unix_now},
    write,
};

/// A Bitwarden test vector for a classic-encryption account with sample items.
pub const CLASSIC: &str = include_str!("../tests/vectors/bitwarden/users/v1-pbkdf2-password.json");

/// Parses the KDF parameters from a test vector's account metadata.
pub fn kdf(value: &Value) -> KdfParams {
    let number = |value: &Value| u32::try_from(value.as_u64().expect("expected a number")).unwrap();
    if let Some(pbkdf2) = value.get("pBKDF2") {
        KdfParams::Pbkdf2 {
            iterations: number(&pbkdf2["iterations"]),
        }
    } else {
        let argon2id = &value["argon2id"];
        KdfParams::Argon2id {
            iterations: number(&argon2id["iterations"]),
            memory_mib: number(&argon2id["memory"]),
            parallelism: number(&argon2id["parallelism"]),
        }
    }
}

/// Writes a Bitwarden test vector account and vault cache to disk as if logged in and synced,
/// pointing at an unreachable local address, and returns the account's master password.
pub fn account_on_disk(vector: &str, paths: &Paths) -> String {
    let vector: Value = serde_json::from_str(vector).unwrap();
    let account = &vector["account"];
    let unlock = vector["unlockMethods"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|method| method.get("masterPasswordUnlock"))
        .map(|method| &method["master_password_unlock"])
        .unwrap();
    let wrapped_user_key = unlock["masterKeyWrappedUserKey"].as_str().unwrap();
    let state = &account["accountCryptographicState"];
    let private_key = state["V1"]["private_key"]
        .as_str()
        .or_else(|| state["V2"]["private_key"].as_str())
        .unwrap();
    let stored = Account {
        server: ServerUrls::from_base("http://127.0.0.1:9").unwrap(),
        email: account["email"].as_str().unwrap().to_owned(),
        kdf: kdf(&account["kdf"]),
        protected_user_key: wrapped_user_key.to_owned(),
        protected_private_key: Some(private_key.to_owned()),
        refresh_token: None,
        access_token: "not a token".into(),
        access_token_expires_at: unix_now() + 86_400,
    };
    store::save_account(paths, &stored).unwrap();
    let ciphers: Vec<Value> = vector["vault"]["ciphers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|cipher| cipher["encrypted"].clone())
        .collect();
    let cache = VaultCache {
        synced_at: unix_now(),
        data: json!({
            "profile": { "key": wrapped_user_key, "privateKey": private_key, "organizations": [] },
            "folders": [],
            "ciphers": ciphers,
        }),
    };
    store::save_vault(paths, &cache).unwrap();
    account["password"].as_str().unwrap().to_owned()
}

/// Encrypts and appends `items` to the cached vault written by [`account_on_disk`], returning
/// their generated IDs in order. Useful for offline tests that need specific items without a server.
pub fn items_on_disk(vector: &str, paths: &Paths, items: &[NewItem]) -> Vec<String> {
    let items: Vec<(NewItem, Option<TestPasskey>)> =
        items.iter().map(|item| (item.clone(), None)).collect();
    logins_on_disk(vector, paths, &items)
        .into_iter()
        .map(|(id, _)| id)
        .collect()
}

/// A passkey for a login of an offline test: the website it signs in to and the account there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestPasskey {
    /// Relying party ID.
    pub rp_id: String,
    /// The account's name at the website.
    pub user_name: String,
    /// The website's identifier for the account.
    pub user_handle: Vec<u8>,
    /// Credential ID, 16 bytes.
    pub credential_id: [u8; 16],
}

/// Encrypts and appends `items` to the cached vault as [`items_on_disk`] does, each login with
/// a newly made passkey when one is given for it. Returns each item's generated ID, in order,
/// with the public key of its passkey (a `SubjectPublicKeyInfo` document) to check signatures
/// against with [`passkey_signature_is_by`].
pub fn logins_on_disk(
    vector: &str,
    paths: &Paths,
    items: &[(NewItem, Option<TestPasskey>)],
) -> Vec<(String, Option<Vec<u8>>)> {
    let read: Value = serde_json::from_str(vector).unwrap();
    let account = &read["account"];
    let wrapped_user_key = read["unlockMethods"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|method| method.get("masterPasswordUnlock"))
        .map(|method| &method["master_password_unlock"]["masterKeyWrappedUserKey"])
        .and_then(Value::as_str)
        .unwrap();
    let master_key = MasterKey::derive(
        account["password"].as_str().unwrap(),
        account["email"].as_str().unwrap(),
        &kdf(&account["kdf"]),
    )
    .unwrap();
    let keys = KeyRing::unlock(&master_key, wrapped_user_key).unwrap();
    let crypto = keys.for_item(None, None).unwrap();
    let mut cache = store::load_vault(paths).unwrap().unwrap();
    let mut made = Vec::new();
    for (index, (item, passkey)) in items.iter().enumerate() {
        let id = format!("70000000-0000-4000-8000-{:012}", index + 1);
        let key = PasskeyKey::generate().unwrap();
        let stored = passkey.as_ref().map(|passkey| write::NewStoredPasskey {
            credential_id: &passkey.credential_id,
            key: &key,
            rp_id: &passkey.rp_id,
            rp_name: None,
            user_handle: &passkey.user_handle,
            user_name: Some(&passkey.user_name),
            user_display_name: None,
            created: "2026-03-04T05:06:07.000Z",
        });
        let mut cipher =
            write::new_item_holding(item, stored.as_ref(), &crypto, None, "user", false).unwrap();
        cipher["id"] = json!(id);
        cipher["revisionDate"] = json!("2026-01-02T03:04:05.000Z");
        cache.data["ciphers"].as_array_mut().unwrap().push(cipher);
        made.push((id, stored.map(|_| key.public_key_der().unwrap())));
    }
    store::save_vault(paths, &cache).unwrap();
    made
}

/// Checks a passkey's signature of `message` (ASN.1 DER) against its public key (a
/// `SubjectPublicKeyInfo` document), as a website would.
pub fn passkey_signature_is_by(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    crate::crypto::passkey_signature_is_by(public_key, message, signature)
}
