//! Creating, editing, trashing, restoring, and deleting vault items and folders.

use super::{Core, Unlocked};
use crate::{
    api::Call,
    crypto::ItemCrypto,
    error::{Error, Result},
    model::{Cipher, ItemQuery, ItemSummary},
    store::{iso_timestamp, unix_now},
    write::{self, Change, NewItem, NewLogin, NewStoredPasskey},
};

impl Core {
    /// Verifies that the unlocked vault supports writes. Returns [`Error::Unsupported`] for
    /// accounts using Bitwarden's newer encryption format so clients can disable editing UI.
    pub fn check_writable(&self) -> Result<()> {
        self.state().unlocked()?.keys.check_writable()
    }

    /// Creates a login item in the user's personal vault and returns its summary.
    pub async fn create_login(&self, new: NewLogin) -> Result<ItemSummary> {
        self.create_item(new.into()).await
    }

    /// Creates an item in the user's personal vault and returns its summary.
    ///
    /// Requires an unlocked vault and network access, and syncs afterward so the local cache
    /// reflects the server state.
    pub async fn create_item(&self, new: NewItem) -> Result<ItemSummary> {
        self.create_item_holding(new, None).await
    }

    /// Creates an item as [`Core::create_item`] does, with a new passkey in it when it is a
    /// login made to hold one (see [`Core::passkey_create`]).
    pub(super) async fn create_item_holding(
        &self,
        new: NewItem,
        passkey: Option<&NewStoredPasskey<'_>>,
    ) -> Result<ItemSummary> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        // Query server config to see whether it preserves per-item keys; fall back to keyless
        // items if the check fails.
        let own_key = self
            .authorized(&api, Call::Config)
            .await
            .is_ok_and(|config| write::keeps_item_keys(&config));
        let request = {
            let state = self.state();
            let (unlocked, user_id) = state.writable()?;
            let folder_id = match &new.folder {
                Some(name) => Some(unlocked.directory.folder_id(name)?),
                None => None,
            };
            let crypto = unlocked.keys.for_item(None, None)?;
            let folder_id = folder_id.as_deref();
            write::new_item_holding(&new, passkey, &crypto, folder_id, user_id, own_key)?
        };
        let created = self.authorized(&api, Call::CreateItem(&request)).await?;
        self.sync_with(&api).await?;
        self.summary_of(
            created
                .get("id")
                .and_then(|id| id.as_str())
                .unwrap_or_default(),
        )
    }

    /// Creates a new folder. Folder names must be unique because folders are referenced by name.
    pub async fn create_folder(&self, name: &str) -> Result<()> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let request = self.folder_request(name, None)?;
        self.authorized(&api, Call::CreateFolder(&request)).await?;
        self.sync_with(&api).await
    }

    /// Renames an existing folder from `name` to `new_name`.
    pub async fn rename_folder(&self, name: &str, new_name: &str) -> Result<()> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let id = self.state().unlocked()?.directory.folder_id(name)?;
        let request = self.folder_request(new_name, Some(name))?;
        self.authorized(&api, Call::UpdateFolder(&id, &request))
            .await?;
        self.sync_with(&api).await
    }

    /// Deletes the folder named `name`. Items inside it remain in the vault without a folder.
    pub async fn delete_folder(&self, name: &str) -> Result<()> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let id = {
            let state = self.state();
            let (unlocked, _) = state.writable()?;
            unlocked.directory.folder_id(name)?
        };
        self.authorized(&api, Call::DeleteFolder(&id)).await?;
        self.sync_with(&api).await
    }

    /// Validates a folder name and builds the encrypted request body. `replacing` is the
    /// folder's current name during a rename (excluded from the uniqueness check).
    fn folder_request(&self, name: &str, replacing: Option<&str>) -> Result<serde_json::Value> {
        let name = name.trim();
        if name.is_empty() {
            return Err(Error::InvalidInput("folder name is required".into()));
        }
        let state = self.state();
        let (unlocked, _) = state.writable()?;
        let taken = unlocked
            .directory
            .folders
            .values()
            .any(|existing| existing == name && Some(existing.as_str()) != replacing);
        if taken {
            return Err(Error::InvalidInput(format!(
                "folder \"{name}\" already exists"
            )));
        }
        let crypto = unlocked.keys.for_item(None, None)?;
        Ok(serde_json::json!({ "name": crypto.encrypt(name)? }))
    }

    /// Applies `changes` to the matching item and returns its updated summary.
    ///
    /// Fetches the latest item JSON from the server first, patches only the requested fields,
    /// and includes `lastKnownRevisionDate` so the server rejects conflicting concurrent edits.
    pub async fn edit(&self, query: &ItemQuery, changes: Vec<Change>) -> Result<ItemSummary> {
        if changes.is_empty() {
            return Err(Error::InvalidInput("no changes specified".into()));
        }
        // Reject read-only vaults locally before making any network requests.
        self.state().unlocked()?.keys.check_writable()?;
        let id = self.id_of(query)?;
        self.rewrite_item(&id, |current, crypto, unlocked, user_id| {
            let folder_id = |name: &str| unlocked.directory.folder_id(name);
            let now = iso_timestamp(unix_now());
            write::edited(current, &changes, crypto, &folder_id, user_id, &now)
        })
        .await?;
        self.summary_of(&id)
    }

    /// Replaces the item with `id` on the server by what `rewrite` makes of it, then syncs.
    ///
    /// `rewrite` is given the latest item JSON, fetched from the server first, and the item's
    /// key context, and returns the update request (see [`write::rewritten`]). It runs only
    /// once the fetched item is known to be under the same keys as the synced copy.
    pub(super) async fn rewrite_item(
        &self,
        id: &str,
        rewrite: impl FnOnce(
            serde_json::Value,
            &ItemCrypto<'_>,
            &Unlocked,
            &str,
        ) -> Result<serde_json::Value>,
    ) -> Result<()> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let current = self.authorized(&api, Call::Item(id)).await?;

        let request = {
            let state = self.state();
            let (unlocked, user_id) = state.writable()?;
            let cipher: Cipher = serde_json::from_value(current.clone()).map_err(|error| {
                Error::Server(format!("could not parse item from server: {error}"))
            })?;
            if cipher.is_sealed() {
                return Err(Error::Unsupported(
                    "editing items stored in the newer sealed format".into(),
                ));
            }
            // Verify that the freshly fetched item uses the same keys as the synced copy
            // before encrypting new values under them. See `Cipher::check_same_keys`.
            state
                .vault
                .as_ref()
                .and_then(|vault| vault.ciphers.iter().find(|synced| synced.id == id))
                .ok_or_else(|| Error::NotFound(id.to_owned()))?
                .check_same_keys(&cipher)?;
            let crypto = cipher.crypto(&unlocked.keys)?;
            rewrite(current, &crypto, unlocked, user_id)?
        };
        self.authorized(&api, Call::UpdateItem(id, &request))
            .await?;
        self.sync_with(&api).await
    }

    /// Moves an item to the trash.
    pub async fn trash(&self, query: &ItemQuery) -> Result<ItemSummary> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let id = self.id_of(query)?;
        let id = id.as_str();
        self.authorized(&api, Call::TrashItem(id)).await?;
        self.sync_with(&api).await?;
        self.summary_of(id)
    }

    /// Restores an item from the trash (`query.in_trash` must be `true`).
    pub async fn restore(&self, query: &ItemQuery) -> Result<ItemSummary> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let id = self.id_of(query)?;
        let id = id.as_str();
        self.authorized(&api, Call::RestoreItem(id)).await?;
        self.sync_with(&api).await?;
        self.summary_of(id)
    }

    /// Permanently deletes an item (whether trashed or active) and returns its previous summary.
    pub async fn delete(&self, query: &ItemQuery) -> Result<ItemSummary> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let id = self.id_of(query)?;
        let summary = self.summary_of(&id)?;
        let id = id.as_str();
        self.authorized(&api, Call::DeleteItem(id)).await?;
        self.sync_with(&api).await?;
        Ok(summary)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{
        super::tests::{kdf, keys_of},
        *,
    };
    use crate::{
        FieldInput, FieldKind, UriInput, UriMatch,
        crypto::{KeyRing, MasterKey},
        model::{Directory, Item},
    };

    /// Edits one of a vector's items and returns the request that would be sent, along with the
    /// keys and the item as the "server" described it.
    fn edit(
        item_name: &str,
        tamper: impl Fn(&mut Value),
        changes: &[Change],
    ) -> (KeyRing, Value, Value) {
        let (keys, original, request) = rewrite(item_name, tamper, |item, crypto| {
            let folder = |name: &str| Ok(format!("id-of-{name}"));
            write::edited(
                item,
                changes,
                crypto,
                &folder,
                "the-user-id",
                "2026-01-02T03:04:05.000Z",
            )
        });
        (keys, original, request.unwrap())
    }

    /// Rewrites one of a vector's items with `rewrite` and returns the request it made, along
    /// with the keys and the item as the "server" described it.
    fn rewrite(
        item_name: &str,
        tamper: impl Fn(&mut Value),
        rewrite: impl FnOnce(Value, &ItemCrypto<'_>) -> Result<Value>,
    ) -> (KeyRing, Value, Result<Value>) {
        let vector: Value = serde_json::from_str(include_str!(
            "../../tests/vectors/bitwarden/users/v1-pbkdf2-password.json"
        ))
        .unwrap();
        let account = &vector["account"];
        let password = account["password"].as_str().unwrap();
        let unlock = &vector["unlockMethods"][0]["masterPasswordUnlock"]["master_password_unlock"];
        let master_key = MasterKey::derive(
            password,
            account["email"].as_str().unwrap(),
            &kdf(&account["kdf"]),
        )
        .unwrap();
        let keys = KeyRing::unlock(
            &master_key,
            unlock["masterKeyWrappedUserKey"].as_str().unwrap(),
        )
        .unwrap();

        let mut original = vector["vault"]["ciphers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|cipher| cipher["decrypted"]["name"] == item_name)
            .expect("the vector has this item")["encrypted"]
            .clone();
        tamper(&mut original);
        let cipher: Cipher = serde_json::from_value(original.clone()).unwrap();
        let request = {
            let crypto = cipher.crypto(&keys).unwrap();
            rewrite(original.clone(), &crypto)
        };
        (keys, original, request)
    }

    /// Reads a request back the way a client would read the item it describes.
    fn read_back(keys: &KeyRing, request: &Value) -> Item {
        let mut stored = request.clone();
        stored["id"] = json!("an-id");
        let cipher: Cipher = serde_json::from_value(stored).unwrap();
        cipher.item(keys, &Directory::default()).unwrap()
    }

    #[test]
    fn a_new_item_with_its_own_key_holds_on_to_what_is_in_it() {
        let keys = keys_of(include_str!(
            "../../tests/vectors/bitwarden/users/v1-pbkdf2-password.json"
        ));
        let crypto = keys.for_item(None, None).unwrap();
        let mut new = NewItem::named(crate::ItemKind::Login, "Site");
        new.username = Some("someone".into());
        new.password = Some("a password that looks like a.host".into());
        new.uris = vec!["https://site.example".into()];

        // Created for a server that supports per-item keys: wrapped key is present and item decrypts.
        let keyed = write::new_item_with_its_own_key(&new, &crypto, None, "user").unwrap();
        assert!(
            keyed["key"]
                .as_str()
                .is_some_and(|key| key.starts_with("2."))
        );
        let made = read_back(&keys, &keyed).login.unwrap();
        assert_eq!(made.username.as_deref(), Some("someone"));
        assert_eq!(made.uris, ["https://site.example"]);
        // Each item receives a distinct random per-item key.
        let again = write::new_item_with_its_own_key(&new, &crypto, None, "user").unwrap();
        assert_ne!(keyed["key"], again["key"]);

        // Swapping the password ciphertext into the URI slot is rejected by URI checksum check.
        let mut swapped = keyed.clone();
        swapped["login"]["uris"][0]["uri"] = swapped["login"]["password"].clone();
        assert!(read_back(&keys, &swapped).login.unwrap().uris.is_empty());
        // Copying a field from another item fails decryption because each item has its own key.
        let mut borrowed = keyed.clone();
        borrowed["login"]["uris"][0] = again["login"]["uris"][0].clone();
        borrowed["id"] = json!("an-id");
        let borrowed: Cipher = serde_json::from_value(borrowed).unwrap();
        assert!(borrowed.item(&keys, &Directory::default()).is_err());

        // Legacy keyless items (used only for older servers) cannot verify URI checksums.
        let keyless = write::new_item(&new, &crypto, None, "user").unwrap();
        assert!(keyless["key"].is_null());
        let mut swapped = keyless.clone();
        swapped["login"]["uris"][0]["uri"] = swapped["login"]["password"].clone();
        assert_eq!(
            read_back(&keys, &swapped).login.unwrap().uris,
            ["a password that looks like a.host"]
        );
    }

    #[test]
    fn a_passkey_is_stored_as_bitwardens_clients_store_one_and_the_rest_of_the_login_is_kept() {
        for item_name in ["Keyless Login", "Keyed Login"] {
            let key = crate::crypto::PasskeyKey::generate().unwrap();
            let credential_id: Vec<u8> = (0x10..0x20).collect();
            let new = NewStoredPasskey {
                credential_id: &credential_id,
                key: &key,
                rp_id: "example.com",
                rp_name: Some("Example"),
                user_handle: &[0xfb, 0xff, 0xfe],
                user_name: Some("me@example.com"),
                user_display_name: None,
                created: "2026-03-04T05:06:07.000Z",
            };
            let add = |item: Value, crypto: &ItemCrypto<'_>| {
                write::rewritten(item, "the-user-id", |object| {
                    write::add_passkey(object, &new, crypto)
                })
            };
            let (keys, original, request) = rewrite(item_name, |_| {}, add);
            let request = request.unwrap();

            // One passkey, with the members official clients read, each of them encrypted text
            // but the date.
            let stored = request["login"]["fido2Credentials"].as_array().unwrap();
            assert_eq!(stored.len(), 1, "{item_name}");
            let cipher: Cipher = serde_json::from_value(original.clone()).unwrap();
            let crypto = cipher.crypto(&keys).unwrap();
            let read = |member: &str| {
                let text = stored[0][member].as_str().unwrap();
                assert!(text.starts_with("2."), "{member} is not encrypted");
                crypto.text(text).unwrap()
            };
            assert_eq!(read("credentialId"), "10111213-1415-1617-1819-1a1b1c1d1e1f");
            assert_eq!(read("keyType"), "public-key");
            assert_eq!(read("keyAlgorithm"), "ECDSA");
            assert_eq!(read("keyCurve"), "P-256");
            assert_eq!(read("rpId"), "example.com");
            assert_eq!(read("rpName"), "Example");
            assert_eq!(read("userHandle"), "-__-");
            assert_eq!(read("userName"), "me@example.com");
            assert_eq!(read("counter"), "0");
            assert_eq!(read("discoverable"), "true");
            assert!(stored[0]["userDisplayName"].is_null());
            assert_eq!(stored[0]["creationDate"], "2026-03-04T05:06:07.000Z");
            let members = stored[0].as_object().unwrap().len();
            assert_eq!(members, 13, "nothing Bitwarden's clients do not write");
            // The private key is its PKCS#8 document in base64url, and it is the key made.
            let kept = crate::crypto::PasskeyKey::from_stored(&read("keyValue")).unwrap();
            assert_eq!(
                kept.public_key_der().unwrap(),
                key.public_key_der().unwrap()
            );
            assert!(!read("keyValue").contains(['+', '/', '=']));

            // Read back, it is the login's passkey, and the key that signs is the one made.
            let after = read_back(&keys, &request);
            let passkey = &after.login.as_ref().unwrap().passkeys[0];
            assert_eq!(passkey.rp_id, "example.com");
            assert_eq!(passkey.user_handle.as_deref(), Some("-__-"));
            assert!(passkey.discoverable);
            assert_eq!(passkey.created, Some(1_772_600_767));
            let mut saved = request.clone();
            saved["id"] = json!("an-id");
            let saved: Cipher = serde_json::from_value(saved).unwrap();
            let signs = saved.passkey_key(&keys, &credential_id).unwrap();
            assert_eq!(
                signs.public_key_der().unwrap(),
                key.public_key_der().unwrap()
            );
            assert!(saved.passkey_key(&keys, b"another passkey").is_err());

            // Nothing else of the login changed, and the request is an update like any other.
            for member in ["username", "password", "totp", "uris"] {
                assert_eq!(request["login"][member], original["login"][member]);
            }
            assert_eq!(request["name"], original["name"]);
            assert_eq!(request["key"], original["key"]);
            assert_eq!(request["lastKnownRevisionDate"], original["revisionDate"]);
            assert_eq!(request["encryptedFor"], "the-user-id");

            // A login keeps one passkey: a second is refused, and so the first is not lost.
            let has_one = |item: &mut Value| {
                item["login"]["fido2Credentials"] = json!(stored.clone());
            };
            let (_, _, second) = rewrite(item_name, has_one, add);
            assert!(matches!(
                second,
                Err(Error::InvalidInput(said)) if said.contains("already has a passkey")
            ));

            // Its count can be set, and it can be removed, which leaves the login without one.
            let count = |item: Value, crypto: &ItemCrypto<'_>| {
                write::rewritten(item, "the-user-id", |object| {
                    write::set_passkey_counter(object, &credential_id, 42, crypto)?;
                    let counted = object["login"]["fido2Credentials"][0]["counter"].as_str();
                    assert_eq!(crypto.text(counted.unwrap()).unwrap(), "42");
                    write::set_passkey_counter(object, b"another passkey", 1, crypto)
                })
            };
            let (_, _, counted) = rewrite(item_name, has_one, count);
            assert!(matches!(counted, Err(Error::NoSuchField(_))));
            let (keys, _, removed) = edit(item_name, has_one, &[Change::RemovePasskey]);
            assert!(removed["login"]["fido2Credentials"].is_null());
            assert!(
                read_back(&keys, &removed)
                    .login
                    .unwrap()
                    .passkeys
                    .is_empty()
            );
            assert_eq!(removed["login"]["password"], original["login"]["password"]);
        }

        // There is nothing to remove from a login without one, and no passkey for a note.
        let nothing = |item: Value, crypto: &ItemCrypto<'_>| {
            let folder = |name: &str| Ok(name.to_owned());
            write::edited(
                item,
                &[Change::RemovePasskey],
                crypto,
                &folder,
                "user",
                "now",
            )
        };
        let (_, _, removed) = rewrite("Keyed Login", |_| {}, nothing);
        assert!(matches!(removed, Err(Error::NoSuchField(_))));
    }

    #[test]
    fn an_edit_changes_what_it_was_asked_to_and_nothing_else() {
        // Test both vector item types: encrypted directly with the user key and with a per-item key.
        for item_name in ["Keyless Login", "Keyed Login"] {
            let tamper = |item: &mut Value| {
                // Things this client has no model for, of the kind a newer client might add.
                item["someFutureThing"] = json!({ "nested": [1, 2, 3] });
                item["login"]["fido2Credentials"] = json!([{ "credentialId": "opaque" }]);
                item["login"]["alsoNew"] = json!("kept");
            };
            let changes = [
                Change::Name("Renamed".into()),
                Change::Password(Some("a new password".into())),
                Change::AddUri("https://example.com/login".into()),
                Change::SetField(FieldInput {
                    name: "PIN".into(),
                    value: "1234".into(),
                    hidden: Some(true),
                    ..FieldInput::default()
                }),
                Change::Folder(Some("Work".into())),
                Change::Favorite(true),
            ];
            let (keys, original, request) = edit(item_name, tamper, &changes);
            let before = read_back(&keys, &original);
            let after = read_back(&keys, &request);

            // What was asked for.
            assert_eq!(after.name, "Renamed");
            let login = after.login.as_ref().unwrap();
            assert_eq!(login.password.as_deref(), Some("a new password"));
            assert_eq!(login.uris, ["https://example.com/login"]);
            assert_eq!(after.fields.len(), 1);
            assert_eq!(after.fields[0].name, "PIN");
            assert_eq!(after.fields[0].value.as_deref(), Some("1234"));
            assert_eq!(after.fields[0].kind, FieldKind::Hidden);
            assert!(after.favorite);
            assert_eq!(request["folderId"], "id-of-Work");

            // What was not: the same plaintext, and the very same ciphertext, as before.
            assert_eq!(
                login.username,
                before.login.as_ref().unwrap().username,
                "{item_name}"
            );
            assert_eq!(after.notes, before.notes);
            assert_eq!(request["login"]["username"], original["login"]["username"]);
            assert_eq!(request["notes"], original["notes"]);
            assert_eq!(request["key"], original["key"]);
            assert_eq!(request["type"], original["type"]);
            assert_eq!(request["someFutureThing"], json!({ "nested": [1, 2, 3] }));
            assert_eq!(
                request["login"]["fido2Credentials"],
                json!([{ "credentialId": "opaque" }])
            );
            assert_eq!(request["login"]["alsoNew"], "kept");

            // The old password went into the history, still as its original ciphertext.
            assert_eq!(
                request["passwordHistory"][0]["password"],
                original["login"]["password"]
            );
            assert_eq!(
                request["passwordHistory"][0]["lastUsedDate"],
                "2026-01-02T03:04:05.000Z"
            );
            assert_eq!(
                request["login"]["passwordRevisionDate"],
                "2026-01-02T03:04:05.000Z"
            );

            // The address carries the checksum other clients insist on: the base64 SHA-256 of
            // the address, encrypted like any other field of the item.
            let checksum = request["login"]["uris"][0]["uriChecksum"]
                .as_str()
                .unwrap()
                .to_owned();
            let cipher: Cipher = serde_json::from_value({
                let mut stored = request.clone();
                stored["id"] = json!("an-id");
                stored
            })
            .unwrap();
            let decrypted = cipher
                .crypto(&keys)
                .unwrap()
                .optional(Some(&checksum))
                .unwrap();
            assert_eq!(
                decrypted.as_deref(),
                Some("pGF1jY9OB4Lfpv5mts3QAjxtaJTVa0hmNkeVwhG3gPA=")
            );

            // Verify URI checksum enforcement: keyed items drop URIs with missing, swapped, or
            // corrupted checksums; legacy keyless items predate checksums and keep URIs as-is.
            let addresses = |stored: &Value| read_back(&keys, stored).login.unwrap().uris;
            let mut moved = request.clone();
            moved["login"]["uris"][0]["uri"] = request["login"]["password"].clone();
            let mut bare = request.clone();
            bare["login"]["uris"][0]
                .as_object_mut()
                .unwrap()
                .remove("uriChecksum");
            let mut garbled = request.clone();
            garbled["login"]["uris"][0]["uriChecksum"] = json!("2.not|a|value");
            if original["key"].is_string() {
                assert!(addresses(&moved).is_empty(), "{item_name}");
                assert!(addresses(&bare).is_empty(), "{item_name}");
                assert!(addresses(&garbled).is_empty(), "{item_name}");
                // The rest of the item is read as before.
                assert_eq!(read_back(&keys, &moved).name, "Renamed");
            } else {
                assert_eq!(addresses(&moved), ["a new password"], "{item_name}");
                assert_eq!(addresses(&bare), ["https://example.com/login"]);
            }

            // The request says which revision it is based on and who encrypted it, and leaves
            // out what the server only reports.
            assert_eq!(request["lastKnownRevisionDate"], original["revisionDate"]);
            assert_eq!(request["encryptedFor"], "the-user-id");
            for name in ["id", "revisionDate", "creationDate", "edit", "viewPassword"] {
                assert!(request.get(name).is_none(), "{name} should not be sent");
            }
        }
    }

    #[test]
    fn the_redundant_copy_of_the_fields_that_bitwarden_sends_does_not_make_an_item_sealed() {
        // Bitwarden's service puts a string of JSON in `data` on every item in the older
        // format. It must neither stop the item from being changed nor be sent back.
        let legacy_copy = |item: &mut Value| {
            item["data"] = json!(r#"{"Name":"2.x|y|z","Username":"2.x|y|z","Uris":null}"#);
        };
        let (keys, original, request) = edit(
            "Keyed Login",
            legacy_copy,
            &[Change::Notes(Some("changed".into()))],
        );
        let cipher: Cipher = serde_json::from_value(original).unwrap();
        assert!(!cipher.is_sealed());
        assert_eq!(read_back(&keys, &request).notes.as_deref(), Some("changed"));
        assert!(request.get("data").is_none());

        // Whereas an item from a newer account really is sealed, and is recognized as such.
        let vector: Value = serde_json::from_str(include_str!(
            "../../tests/vectors/bitwarden/users/v2-pbkdf2-blob.json"
        ))
        .unwrap();
        let sealed: Cipher =
            serde_json::from_value(vector["vault"]["ciphers"][0]["encrypted"].clone()).unwrap();
        assert!(sealed.is_sealed());
    }

    #[test]
    fn password_history_keeps_the_newest_five_and_ignores_a_change_to_the_same_password() {
        let unchanged = [Change::Password(Some("keyless-password".into()))];
        let (_, original, request) = edit("Keyless Login", |_| {}, &unchanged);
        assert_eq!(request["login"]["password"], original["login"]["password"]);
        assert!(request["passwordHistory"].is_null());

        let full = |item: &mut Value| {
            item["passwordHistory"] = json!([
                { "password": "older-1", "lastUsedDate": "2025-05-05T00:00:00Z" },
                { "password": "older-2", "lastUsedDate": "2025-04-04T00:00:00Z" },
                { "password": "older-3", "lastUsedDate": "2025-03-03T00:00:00Z" },
                { "password": "older-4", "lastUsedDate": "2025-02-02T00:00:00Z" },
                { "password": "older-5", "lastUsedDate": "2025-01-01T00:00:00Z" },
            ]);
        };
        let (_, original, request) = edit("Keyless Login", full, &[Change::Password(None)]);
        let history = request["passwordHistory"].as_array().unwrap();
        assert_eq!(history.len(), 5);
        assert_eq!(history[0]["password"], original["login"]["password"]);
        assert_eq!(history[1]["password"], "older-1");
        assert_eq!(history[4]["password"], "older-4");
        assert!(
            request["login"]["password"].is_null(),
            "the password was cleared"
        );
    }

    #[test]
    fn fields_and_addresses_are_matched_by_their_decrypted_text() {
        let add = [
            Change::AddUri("https://a.example".into()),
            Change::AddUri("https://b.example".into()),
            Change::AddUri("https://a.example".into()),
            Change::SetField(FieldInput {
                name: "Note".into(),
                value: "one".into(),
                hidden: None,
                ..FieldInput::default()
            }),
            Change::SetField(FieldInput {
                name: "Other".into(),
                value: "x".into(),
                hidden: Some(true),
                ..FieldInput::default()
            }),
            Change::SetField(FieldInput {
                name: "Note".into(),
                value: "two".into(),
                hidden: None,
                ..FieldInput::default()
            }),
            Change::RemoveUri("https://a.example".into()),
            Change::RemoveField("Other".into()),
        ];
        let (keys, _, request) = edit("Keyed Login", |_| {}, &add);
        let item = read_back(&keys, &request);
        assert_eq!(item.login.unwrap().uris, ["https://b.example"]);
        assert_eq!(item.fields.len(), 1);
        assert_eq!(item.fields[0].value.as_deref(), Some("two"));
        assert_eq!(item.fields[0].kind, FieldKind::Text);
    }

    /// Verifies bulk replacement of URIs and custom fields without disturbing untouched or
    /// unrecognized properties.
    #[test]
    fn addresses_and_fields_can_be_set_as_a_whole() {
        let hidden = |name: &str, value: &str, hidden: Option<bool>| FieldInput {
            name: name.into(),
            value: value.into(),
            hidden,
            ..FieldInput::default()
        };
        let (keys, _, mut item) = edit(
            "Keyed Login",
            |_| {},
            &[
                Change::AddUri("https://a.example".into()),
                Change::AddUri("https://b.example".into()),
                Change::SetField(hidden("Note", "one", None)),
                Change::SetField(hidden("PIN", "1234", Some(true))),
            ],
        );
        // The item as a server would hand it back.
        let stored = |item: &Value| {
            let mut stored = item.clone();
            stored["id"] = json!("an-id");
            stored["revisionDate"] = json!("2026-01-01T00:00:00.000Z");
            stored
        };
        let change = |item: &Value, changes: &[Change]| {
            let item = stored(item);
            let cipher: Cipher = serde_json::from_value(item.clone()).unwrap();
            let crypto = cipher.crypto(&keys).unwrap();
            let folder = |name: &str| Ok(format!("id-of-{name}"));
            write::edited(
                item,
                changes,
                &crypto,
                &folder,
                "the-user-id",
                "2026-01-02T03:04:05.000Z",
            )
        };

        // Add fields created by other clients: URI match rules, boolean and linked custom
        // fields, an unknown future field type, and an unknown extra JSON property.
        {
            let cipher: Cipher = serde_json::from_value(stored(&item)).unwrap();
            let crypto = cipher.crypto(&keys).unwrap();
            let checkbox = json!({
                "type": 2, "name": crypto.encrypt("Remember me").unwrap(),
                "value": crypto.encrypt("true").unwrap(), "linkedId": null,
            });
            let link = json!({
                "type": 3, "name": crypto.encrypt("Same as").unwrap(),
                "value": null, "linkedId": 100,
            });
            item["login"]["uris"][0]["match"] = json!(3);
            let from_the_future = json!({
                "type": 9, "name": crypto.encrypt("From the future").unwrap(),
                "value": crypto.encrypt("?").unwrap(), "linkedId": null,
            });
            let fields = item["fields"].as_array_mut().unwrap();
            fields[0]["somethingNew"] = json!("kept");
            fields.insert(1, checkbox);
            fields.push(link);
            fields.push(from_the_future);
        }
        let before = item.clone();

        let request = change(
            &item,
            &[
                // Reorder URIs, add a new one with explicit match rule, and deduplicate.
                Change::Uris(vec![
                    "https://b.example".into(),
                    UriInput {
                        uri: "https://c.example".into(),
                        matching: UriMatch::Never,
                    },
                    "https://b.example".into(),
                    UriInput {
                        uri: "https://a.example".into(),
                        matching: UriMatch::Exact,
                    },
                ]),
                // Update hidden, boolean, and linked fields, add a new one, and keep Note.
                Change::Fields(vec![
                    hidden("PIN", "4321", None),
                    FieldInput {
                        name: "Remember me".into(),
                        value: "false".into(),
                        kind: Some(FieldKind::Boolean),
                        ..FieldInput::default()
                    },
                    hidden("Extra", "x", Some(true)),
                    FieldInput {
                        name: "Same as".into(),
                        kind: Some(FieldKind::Linked),
                        linked_id: Some(101),
                        ..FieldInput::default()
                    },
                    hidden("Note", "one", None),
                ]),
            ],
        )
        .unwrap();
        let read = read_back(&keys, &request);

        assert_eq!(
            read.login.as_ref().unwrap().uris,
            [
                "https://b.example",
                "https://c.example",
                "https://a.example"
            ]
        );
        assert_eq!(
            read.login.as_ref().unwrap().uri_matches,
            [UriMatch::Default, UriMatch::Never, UriMatch::Exact]
        );
        // Existing URIs are reused without re-encryption.
        let uris = &request["login"]["uris"];
        assert_eq!(uris[0], before["login"]["uris"][1]);
        assert_eq!(uris[2], before["login"]["uris"][0]);
        assert_eq!(uris[2]["match"], 3);
        assert_eq!(uris[1]["match"], 5);

        // Changing only the match rule preserves the existing URI and checksum ciphertexts.
        let rematched = change(
            &item,
            &[Change::Uris(vec![
                UriInput {
                    uri: "https://a.example".into(),
                    matching: UriMatch::Host,
                },
                "https://b.example".into(),
            ])],
        )
        .unwrap();
        let (old, new) = (&before["login"]["uris"], &rematched["login"]["uris"]);
        assert_eq!(new[0]["match"], 1);
        assert_eq!(new[0]["uri"], old[0]["uri"]);
        assert_eq!(new[0]["uriChecksum"], old[0]["uriChecksum"]);
        assert_eq!(new[1], old[1]);
        // Resetting to UriMatch::Default writes `match: null`.
        let defaulted = change(&item, &[Change::Uris(vec!["https://a.example".into()])]).unwrap();
        assert!(defaulted["login"]["uris"][0]["match"].is_null());

        let fields: Vec<(&str, Option<&str>, FieldKind, Option<u32>)> = read
            .fields
            .iter()
            .map(|field| {
                (
                    field.name.as_str(),
                    field.value.as_deref(),
                    field.kind,
                    field.linked_id,
                )
            })
            .collect();
        assert_eq!(
            fields,
            [
                // Updated known-type fields fill the original known-type slots,
                ("PIN", Some("4321"), FieldKind::Hidden, None),
                ("Remember me", Some("false"), FieldKind::Boolean, None),
                ("Extra", Some("x"), FieldKind::Hidden, None),
                ("Same as", None, FieldKind::Linked, Some(101)),
                // the unrecognized future field stays in its original slot,
                ("From the future", Some("?"), FieldKind::Text, None),
                // and remaining fields are appended at the end.
                ("Note", Some("one"), FieldKind::Text, None),
            ]
        );
        let (old, new) = (&before["fields"], &request["fields"]);
        assert_eq!(new[4], old[4], "unknown field type is untouched");
        assert_eq!(new[4]["type"], 9);
        assert_eq!(new[5], old[0], "unchanged field is sent back verbatim");
        assert_eq!(new[5]["somethingNew"], "kept");
        assert_eq!(
            new[0]["name"], old[2]["name"],
            "updated field reuses its encrypted name"
        );
        assert_ne!(new[0]["value"], old[2]["value"]);
        // Boolean and linked fields preserve their encrypted names while updating values/targets.
        assert_eq!(new[1]["name"], old[1]["name"]);
        assert_ne!(new[1]["value"], old[1]["value"]);
        assert_eq!(new[3]["name"], old[3]["name"]);
        assert_eq!(new[3]["linkedId"], 101);
        assert!(new[3]["value"].is_null(), "linked field has null value");

        // Clearing lists empties known entries while preserving unknown custom field types.
        let request = change(&item, &[Change::Uris(vec![]), Change::Fields(vec![])]).unwrap();
        let read = read_back(&keys, &request);
        assert!(read.login.unwrap().uris.is_empty());
        let names: Vec<&str> = read
            .fields
            .iter()
            .map(|field| field.name.as_str())
            .collect();
        assert_eq!(names, ["From the future"]);
        assert_eq!(request["fields"][0]["type"], 9);

        // Fields can change types (e.g. text to boolean, or linked to text).
        let request = change(
            &item,
            &[Change::Fields(vec![
                FieldInput {
                    name: "Note".into(),
                    value: "true".into(),
                    kind: Some(FieldKind::Boolean),
                    ..FieldInput::default()
                },
                FieldInput {
                    name: "Same as".into(),
                    value: "now text".into(),
                    kind: Some(FieldKind::Text),
                    ..FieldInput::default()
                },
            ])],
        )
        .unwrap();
        let read = read_back(&keys, &request);
        assert_eq!(read.fields[0].kind, FieldKind::Boolean);
        assert_eq!(read.fields[0].value.as_deref(), Some("true"));
        assert_eq!(read.fields[1].kind, FieldKind::Text);
        assert_eq!(read.fields[1].value.as_deref(), Some("now text"));
        assert_eq!(read.fields[1].linked_id, None);

        // Hidden fields can be unhidden, and duplicate field names are supported.
        let request = change(
            &item,
            &[Change::Fields(vec![
                hidden("PIN", "1234", Some(false)),
                hidden("PIN", "5678", Some(true)),
            ])],
        )
        .unwrap();
        let read = read_back(&keys, &request);
        let pins: Vec<(Option<&str>, FieldKind)> = read
            .fields
            .iter()
            .filter(|field| field.name == "PIN")
            .map(|field| (field.value.as_deref(), field.kind))
            .collect();
        assert_eq!(
            pins,
            [
                (Some("1234"), FieldKind::Text),
                (Some("5678"), FieldKind::Hidden)
            ]
        );

        // Invalid URIs and unnamed fields are rejected before sending.
        for nonsense in [
            Change::Uris(vec!["https://a.example".into(), "  ".into()]),
            Change::Fields(vec![hidden("", "a value with no name", None)]),
        ] {
            assert!(matches!(
                change(&item, &[nonsense]),
                Err(Error::InvalidInput(_))
            ));
        }
    }

    /// Verifies creating, reading back, and editing every supported item type.
    #[test]
    fn an_item_of_every_kind_is_made_and_changed() {
        use crate::{ItemKind, NewItem, Property, SshKeyInput};

        let keys = keys_of(include_str!(
            "../../tests/vectors/bitwarden/users/v1-pbkdf2-password.json"
        ));
        let crypto = keys.for_item(None, None).unwrap();
        let make = |new: &NewItem| write::new_item(new, &crypto, Some("folder-id"), "user");
        let edit = |request: &Value, changes: &[Change]| {
            // Simulate a server-stored copy by adding `id` and `revisionDate`.
            let mut stored = request.clone();
            stored["id"] = json!("an-id");
            stored["revisionDate"] = json!("2026-01-02T03:04:05.000Z");
            let folder = |name: &str| Ok(format!("id-of-{name}"));
            write::edited(
                stored,
                changes,
                &crypto,
                &folder,
                "user",
                "2026-01-02T03:04:05.000Z",
            )
        };

        // Card item.
        let mut card = NewItem::named(ItemKind::Card, "Visa");
        card.properties = vec![
            (Property::CardholderName, "A. Holder".into()),
            (Property::CardNumber, "4111111111111111".into()),
            (Property::CardExpiryMonth, "7".into()),
        ];
        card.notes = Some("the blue one".into());
        card.favorite = true;
        let request = make(&card).unwrap();
        assert_eq!(request["type"], 3);
        assert_eq!(request["folderId"], "folder-id");
        assert_eq!(request["favorite"], true);
        assert!(request["key"].is_null() && request["organizationId"].is_null());
        // All card fields are present (null if unset), and no other type sections exist.
        let part = request["card"].as_object().unwrap();
        assert_eq!(part.len(), 6);
        assert!(part["brand"].is_null() && part["code"].is_null() && part["expYear"].is_null());
        assert!(part["number"].as_str().unwrap().starts_with("2."));
        for absent in ["login", "identity", "sshKey", "secureNote"] {
            assert!(request.get(absent).is_none(), "{absent}");
        }
        let read = read_back(&keys, &request);
        assert_eq!((read.kind, read.name.as_str()), (ItemKind::Card, "Visa"));
        assert_eq!(read.notes.as_deref(), Some("the blue one"));
        let made = read.card.unwrap();
        assert_eq!(made.cardholder_name.as_deref(), Some("A. Holder"));
        assert_eq!(made.number.as_deref(), Some("4111111111111111"));
        assert_eq!(made.exp_month.as_deref(), Some("7"));
        assert!(made.brand.is_none() && made.exp_year.is_none() && made.code.is_none());

        let changed = edit(
            &request,
            &[
                Change::Set(Property::CardBrand, Some("Visa".into())),
                Change::Set(Property::CardExpiryMonth, None),
            ],
        )
        .unwrap();
        let read = read_back(&keys, &changed).card.unwrap();
        assert_eq!(read.brand.as_deref(), Some("Visa"));
        assert_eq!(read.exp_month, None);
        assert_eq!(read.number.as_deref(), Some("4111111111111111"));
        assert_eq!(
            changed["card"]["number"], request["card"]["number"],
            "unchanged field keeps its original ciphertext"
        );

        // Identity item.
        let mut identity = NewItem::named(ItemKind::Identity, "Me");
        identity.properties = vec![
            (Property::IdentityFirstName, "Ada".into()),
            (Property::IdentityPostalCode, "N1 9GU".into()),
        ];
        let request = make(&identity).unwrap();
        assert_eq!(request["type"], 4);
        assert_eq!(request["identity"].as_object().unwrap().len(), 18);
        let made = read_back(&keys, &request).identity.unwrap();
        assert_eq!(made.first_name.as_deref(), Some("Ada"));
        assert_eq!(made.postal_code.as_deref(), Some("N1 9GU"));
        assert!(made.last_name.is_none() && made.ssn.is_none());
        let changed = edit(
            &request,
            &[Change::Set(
                Property::IdentitySsn,
                Some("078-05-1120".into()),
            )],
        );
        let read = read_back(&keys, &changed.unwrap()).identity.unwrap();
        assert_eq!(read.ssn.as_deref(), Some("078-05-1120"));
        assert_eq!(read.first_name.as_deref(), Some("Ada"));

        // Secure note item.
        let mut note = NewItem::named(ItemKind::SecureNote, "Wifi");
        note.notes = Some("the password is on the fridge".into());
        let request = make(&note).unwrap();
        assert_eq!(request["type"], 2);
        assert_eq!(request["secureNote"], json!({ "type": 0 }));
        let read = read_back(&keys, &request);
        assert_eq!(read.kind, ItemKind::SecureNote);
        assert_eq!(read.notes.as_deref(), Some("the password is on the fridge"));

        // SSH key item.
        let key = crate::crypto::generate_ssh_key().unwrap();
        let mut ssh = NewItem::named(ItemKind::SshKey, "Server");
        ssh.ssh_key = Some(key.clone());
        let request = make(&ssh).unwrap();
        assert_eq!(request["type"], 5);
        let made = read_back(&keys, &request).ssh_key.unwrap();
        assert_eq!(made.private_key.as_deref(), Some(key.private_key.as_str()));
        assert_eq!(made.public_key.as_deref(), Some(key.public_key.as_str()));
        assert_eq!(made.fingerprint.as_deref(), Some(key.fingerprint.as_str()));
        let other = crate::crypto::generate_ssh_key().unwrap();
        let mut stored = request.clone();
        stored["sshKey"]["somethingNew"] = json!("kept");
        let changed = edit(&stored, &[Change::SshKey(other.clone())]).unwrap();
        assert_eq!(changed["sshKey"]["somethingNew"], "kept");
        let read = read_back(&keys, &changed).ssh_key.unwrap();
        assert_eq!(read.public_key.as_deref(), Some(other.public_key.as_str()));
        assert_eq!(
            read.fingerprint.as_deref(),
            Some(other.fingerprint.as_str())
        );

        // Login item: preserves URI match rules and deduplicates URIs.
        let mut login = NewItem::named(ItemKind::Login, "Site");
        login.uris = vec![
            "https://a.example".into(),
            UriInput {
                uri: "https://b.example".into(),
                matching: UriMatch::RegularExpression,
            },
            "https://a.example".into(),
        ];
        let request = make(&login).unwrap();
        let made = read_back(&keys, &request).login.unwrap();
        assert_eq!(made.uris, ["https://a.example", "https://b.example"]);
        assert_eq!(
            made.uri_matches,
            [UriMatch::Default, UriMatch::RegularExpression]
        );
        assert!(request["login"]["uris"][0]["match"].is_null());
        assert_eq!(request["login"]["uris"][1]["match"], 4);
        // Verify URI deduplication across consecutive and interleaved duplicates.
        for (given, kept) in [
            (&["a", "a", "b", "b"][..], &["a", "b"][..]),
            (&["a", "a", "a", "b", "c", "c", "b"], &["a", "b", "c"]),
            (&["a", "b", "c"], &["a", "b", "c"]),
        ] {
            let mut login = NewItem::named(ItemKind::Login, "Site");
            login.uris = given.iter().map(|uri| (*uri).into()).collect();
            let made = read_back(&keys, &make(&login).unwrap()).login.unwrap();
            assert_eq!(made.uris, kept, "{given:?}");
        }

        // Type-specific fields are rejected on mismatched item types during create and edit.
        let refused = |result: Result<Value>, what: &str| match result {
            Err(Error::InvalidInput(why)) => assert!(why.contains(what), "{why}"),
            Err(other) => panic!("rejected with unexpected error: {other}"),
            Ok(_) => panic!("expected error, got Ok"),
        };
        let mut wrong = NewItem::named(ItemKind::Card, "X");
        wrong.username = Some("someone".into());
        refused(make(&wrong), "only a login");
        let mut wrong = NewItem::named(ItemKind::Card, "X");
        wrong.properties = vec![(Property::IdentityCity, "Paris".into())];
        refused(make(&wrong), "only an identity");
        let mut wrong = NewItem::named(ItemKind::Login, "X");
        wrong.ssh_key = Some(SshKeyInput { ..key.clone() });
        refused(make(&wrong), "only an SSH key item");
        // SSH key items generate a new Ed25519 key pair automatically when `ssh_key` is None.
        let keyed = make(&NewItem::named(ItemKind::SshKey, "X")).unwrap();
        let made = read_back(&keys, &keyed).ssh_key.unwrap();
        assert!(made.public_key.unwrap().starts_with("ssh-ed25519 "));
        assert!(made.private_key.unwrap().contains("OPENSSH PRIVATE KEY"));
        assert!(made.fingerprint.unwrap().starts_with("SHA256:"));
        // Explicitly supplying an empty SSH key is rejected.
        let mut hollow = NewItem::named(ItemKind::SshKey, "X");
        hollow.ssh_key = Some(SshKeyInput {
            private_key: String::new(),
            ..key.clone()
        });
        refused(make(&hollow), "requires a key");
        refused(make(&NewItem::named(ItemKind::Other, "X")), "unsupported");
        refused(
            make(&NewItem::named(ItemKind::Card, "  ")),
            "name is required",
        );
        let card = make(&NewItem::named(ItemKind::Card, "X")).unwrap();
        refused(
            edit(&card, &[Change::Username(Some("x".into()))]),
            "only a login",
        );
        refused(
            edit(&card, &[Change::Set(Property::IdentityCity, None)]),
            "only an identity",
        );
        refused(edit(&card, &[Change::SshKey(key)]), "only an SSH key item");
    }

    /// Accounts using Bitwarden's newer encryption format are read-only so this client never
    /// writes legacy-encrypted items into a migrated vault.
    #[test]
    fn an_account_on_the_newer_encryption_is_read_and_not_written() {
        let classic = keys_of(include_str!(
            "../../tests/vectors/bitwarden/users/v1-pbkdf2-password.json"
        ));
        assert!(classic.check_writable().is_ok());
        assert!(classic.for_item(None, None).unwrap().encrypt("x").is_ok());

        for vector in [
            include_str!("../../tests/vectors/bitwarden/users/v2-pbkdf2-blob.json"),
            include_str!("../../tests/vectors/bitwarden/users/v2-argon2id-blob.json"),
        ] {
            let keys = keys_of(vector);
            let refused = |result: Result<()>| match result {
                Err(Error::Unsupported(what)) => {
                    assert!(what.contains("newer encryption"), "{what}");
                }
                Err(other) => panic!("rejected with unexpected error: {other}"),
                Ok(()) => panic!("write succeeded on read-only account"),
            };
            refused(keys.check_writable());
            // Encryption itself also refuses read-only keys as defense in depth.
            let crypto = keys.for_item(None, None).unwrap();
            refused(crypto.encrypt("x").map(drop));
            let new = NewLogin {
                name: "New".into(),
                ..NewLogin::default()
            };
            refused(write::new_item(&new.into(), &crypto, None, "user").map(drop));
        }
    }
}
