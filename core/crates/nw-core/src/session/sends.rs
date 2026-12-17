//! Listing, creating, editing, and deleting Sends.
//!
//! Sends are synced alongside vault items in the same encrypted cache file and are only
//! readable while the vault is unlocked. Every mutation finishes with a sync to keep the
//! local cache up to date and notify subscribers.

use std::{
    io,
    path::{Path, PathBuf},
};

use serde_json::{Value, json};

use super::{Core, Unlocked, Vault};
use crate::{
    api::{Api, Call, FileForm},
    error::{Error, Result},
    send::{self, MAX_SEND_FILE_BYTES, NewSend, SendChange, SendContent, SendRecord, SendView},
    store::unix_now,
};

/// Parses all readable Sends from the synced vault, skipping unparseable entries.
fn records(vault: &Vault) -> impl Iterator<Item = SendRecord> + '_ {
    vault
        .data
        .sends
        .iter()
        .filter_map(|send| serde_json::from_value(send.clone()).ok())
}

/// Decrypts all readable Sends sorted by name, skipping any that fail to decrypt.
fn views(vault: Option<&Vault>, unlocked: &Unlocked) -> Vec<SendView> {
    let mut views: Vec<SendView> = vault
        .into_iter()
        .flat_map(records)
        .filter_map(|record| record.view(&unlocked.keys).ok())
        .collect();
    // Sort case-insensitively by name, breaking ties by exact case and then ID.
    views.sort_by_cached_key(|send| (send.name.to_lowercase(), send.name.clone(), send.id.clone()));
    views
}

impl Core {
    /// Returns all readable Sends for the account, sorted by name.
    pub fn sends(&self) -> Result<Vec<SendView>> {
        self.note_use();
        self.peek_sends()
    }

    /// Returns all readable Sends without resetting the auto-lock timer.
    /// Used when redrawing the UI in response to background updates.
    pub fn peek_sends(&self) -> Result<Vec<SendView>> {
        let state = self.state();
        let unlocked = state.unlocked()?;
        Ok(views(state.vault.as_ref(), unlocked))
    }

    /// Resolves a single Send by ID or exact/case-insensitive name.
    pub fn get_send(&self, which: &str) -> Result<SendView> {
        let mut sends = self.sends()?;
        let index = send::resolve(which, &sends)?;
        Ok(sends.swap_remove(index))
    }

    /// Builds the shareable URL for a Send. The link embeds the decryption secret and should
    /// be treated as sensitive, fetched only when the user asks to copy or view it.
    pub fn send_link(&self, which: &str) -> Result<String> {
        let found = self.get_send(which)?;
        let state = self.state();
        let unlocked = state.unlocked()?;
        let server = &state.account.as_ref().ok_or(Error::NotLoggedIn)?.server;
        let record = state
            .vault
            .as_ref()
            .into_iter()
            .flat_map(records)
            .find(|record| record.id == found.id)
            .ok_or_else(|| Error::NotFound(which.to_owned()))?;
        let secret = record.crypto(&unlocked.keys)?.link_secret();
        send::link(server, &found.access_id, &secret)
    }

    /// Creates a new text or file Send and returns the synced [`SendView`].
    ///
    /// For file Sends, encrypts the file locally and uploads it after creating the Send record,
    /// deleting the Send if the upload fails. File Sends may require a paid plan on hosted
    /// Bitwarden servers.
    pub async fn create_send(&self, new: NewSend) -> Result<SendView> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let file = match &new.content {
            SendContent::File { path } => Some(FileToSend::find(path, self.sandboxed())?),
            SendContent::Text { .. } => None,
        };

        let (mut request, sealer) = {
            let mut state = self.state();
            state.used();
            let unlocked = state.unlocked()?;
            let (crypto, wrapped_secret) = unlocked.keys.for_new_send()?;
            let file_name = file.as_ref().map(|file| file.name.as_str());
            let request = send::new_request(&new, &crypto, &wrapped_secret, file_name, unix_now())?;
            (request, file.is_some().then(|| crypto.file_sealer()))
        };

        let (Some(file), Some(sealer)) = (file, sealer) else {
            let created = self.authorized(&api, Call::CreateSend(&request)).await?;
            self.sync_with(&api).await?;
            return self.send_after_change(&id_in(&created)?);
        };

        // Read and encrypt on a blocking thread without holding the state lock.
        let path = file.path.clone();
        let encrypted = tokio::task::spawn_blocking(move || sealer.seal(&file.read()?))
            .await
            .map_err(|error| Error::Crypto(format!("file encryption failed: {error}")))?
            .map_err(|error| match error {
                Error::Storage(reason) => {
                    Error::InvalidInput(format!("cannot read {}: {reason}", path.display()))
                }
                other => other,
            })?;
        request["fileLength"] = json!(encrypted.len());

        let announced = self
            .authorized(&api, Call::CreateFileSend(&request))
            .await?;
        let created = announced.get("sendResponse").unwrap_or(&Value::Null);
        let id = id_in(created)?;
        let uploaded = self
            .upload_send_file(&api, &request, &announced, created, encrypted)
            .await;
        if let Err(error) = uploaded {
            // Delete the orphaned Send record if the file upload fails, while returning the
            // original upload error to the caller.
            let _ = self.authorized(&api, Call::DeleteSend(&id)).await;
            let _ = self.sync_with(&api).await;
            return Err(error);
        }
        self.sync_with(&api).await?;
        self.send_after_change(&id)
    }

    /// Uploads the encrypted file payload to the API server or external storage service.
    async fn upload_send_file(
        &self,
        api: &Api,
        request: &Value,
        announced: &Value,
        created: &Value,
        encrypted: Vec<u8>,
    ) -> Result<()> {
        let unreadable = || Error::Server("server response missing file upload target".into());
        let text = |value: &Value| value.as_str().map(str::to_owned);
        match announced.get("fileUploadType").and_then(Value::as_u64) {
            // Direct upload to the API server.
            Some(0) => {
                let id = id_in(created)?;
                let file_id = created
                    .pointer("/file/id")
                    .and_then(text)
                    .ok_or_else(unreadable)?;
                // Use the encrypted filename submitted in the creation request.
                let name = request
                    .pointer("/file/fileName")
                    .and_then(text)
                    .ok_or_else(unreadable)?;
                let form = FileForm::new("data", &name, &encrypted);
                drop(encrypted);
                self.authorized(
                    api,
                    Call::UploadSendFile {
                        send: &id,
                        file: &file_id,
                        form: &form,
                    },
                )
                .await
                .map(|_| ())
            }
            // Direct upload to external storage (e.g. Azure Blob Storage).
            Some(1) => {
                let url = announced.get("url").and_then(text).ok_or_else(unreadable)?;
                api.upload_to_storage(&url, encrypted).await
            }
            _ => Err(Error::Unsupported(
                "unsupported Send file upload method".into(),
            )),
        }
    }

    /// Updates an existing Send and returns the synced [`SendView`].
    ///
    /// Fetches the current Send JSON from the server first and patches only the changed fields,
    /// preserving all other properties untouched.
    pub async fn edit_send(&self, which: &str, changes: Vec<SendChange>) -> Result<SendView> {
        if changes.is_empty() {
            return Err(Error::InvalidInput("no changes specified".into()));
        }
        // Reject read-only vaults locally before making any network requests.
        self.state().unlocked()?.keys.check_writable()?;
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let id = self.get_send(which)?.id;
        let current = self.authorized(&api, Call::Send(&id)).await?;

        let request = {
            let state = self.state();
            let unlocked = state.unlocked()?;
            unlocked.keys.check_writable()?;
            let record: SendRecord = serde_json::from_value(current.clone()).map_err(|error| {
                Error::Server(format!("could not parse Send from server: {error}"))
            })?;
            // Verify that the freshly fetched Send uses the same wrapped key as our synced
            // copy so a malicious server cannot substitute another Send's key (whose link
            // someone else may hold) before we encrypt updated fields.
            let synced_key =
                state
                    .vault
                    .as_ref()
                    .and_then(|vault| {
                        vault.data.sends.iter().find(|send| {
                            send.get("id").and_then(Value::as_str) == Some(id.as_str())
                        })
                    })
                    .ok_or_else(|| Error::NotFound(id.clone()))?
                    .get("key")
                    .and_then(Value::as_str);
            if synced_key.is_none() || synced_key != record.key() {
                return Err(Error::Server(
                    "the server returned the Send under a different encryption key, so nothing \
                     was changed; sync, inspect the Send again, and retry"
                        .into(),
                ));
            }
            let crypto = record.crypto(&unlocked.keys)?;
            send::edited_request(current, &changes, &crypto, unix_now())?
        };
        self.authorized(&api, Call::UpdateSend(&id, &request))
            .await?;
        self.sync_with(&api).await?;
        self.send_after_change(&id)
    }

    /// Removes the password protection from a Send so the share link alone can open it.
    pub async fn remove_send_password(&self, which: &str) -> Result<SendView> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let id = self.get_send(which)?.id;
        self.authorized(&api, Call::RemoveSendPassword(&id)).await?;
        self.sync_with(&api).await?;
        self.send_after_change(&id)
    }

    /// Permanently deletes a Send (Sends have no trash) and invalidates its link.
    /// Returns the deleted [`SendView`].
    pub async fn delete_send(&self, which: &str) -> Result<SendView> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let deleted = self.get_send(which)?;
        self.authorized(&api, Call::DeleteSend(&deleted.id)).await?;
        self.sync_with(&api).await?;
        Ok(deleted)
    }

    /// Looks up the updated [`SendView`] by ID from the local cache after a sync.
    fn send_after_change(&self, id: &str) -> Result<SendView> {
        self.peek_sends()?
            .into_iter()
            .find(|send| send.id == id)
            .ok_or_else(|| Error::NotFound(id.to_owned()))
    }
}

/// Extracts the non-empty `id` field from a server Send response.
fn id_in(send: &Value) -> Result<String> {
    send.get("id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| Error::Server("server response missing Send ID".into()))
}

/// Validated local file queued for a file Send.
struct FileToSend {
    path: PathBuf,
    name: String,
    /// Whether this copy runs in the macOS App Sandbox (see [`Core::set_sandboxed`]).
    sandboxed: bool,
}

/// What a sandboxed copy that may not read the file asks the user to do instead.
const INSTEAD: &str = "create the Send in the app instead";

impl FileToSend {
    /// Validates that `path` is an existing, readable regular file with a valid filename within
    /// [`MAX_SEND_FILE_BYTES`] before contacting the server.
    fn find(path: &Path, sandboxed: bool) -> Result<Self> {
        let cannot = |what: String| Error::InvalidInput(format!("{}: {what}", path.display()));
        // Require an absolute path because callers (like the CLI) may have a different cwd than
        // the background agent.
        if !path.is_absolute() {
            return Err(cannot("file path must be absolute".into()));
        }
        let about = std::fs::metadata(path).map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => cannot("file does not exist".into()),
            _ => super::file_refused(path, &error, sandboxed, false, INSTEAD)
                .unwrap_or_else(|| cannot(format!("cannot read file: {error}"))),
        })?;
        if !about.is_file() {
            return Err(cannot("only a regular file can be sent".into()));
        }
        if about.len() > MAX_SEND_FILE_BYTES {
            return Err(cannot(format!(
                "file exceeds the {} MB Send limit",
                MAX_SEND_FILE_BYTES / (1024 * 1024)
            )));
        }
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| !name.is_empty())
            .ok_or_else(|| cannot("filename cannot be used for a Send".into()))?;
        Ok(Self {
            path: path.to_owned(),
            name: name.to_owned(),
            sandboxed,
        })
    }

    /// Reads the file bytes, re-checking [`MAX_SEND_FILE_BYTES`] in case the file grew.
    fn read(&self) -> Result<Vec<u8>> {
        let contents = std::fs::read(&self.path).map_err(|error| {
            super::file_refused(&self.path, &error, self.sandboxed, false, INSTEAD)
                .unwrap_or_else(|| Error::Storage(error.to_string()))
        })?;
        if contents.len() as u64 > MAX_SEND_FILE_BYTES {
            return Err(Error::Storage(format!(
                "file exceeds the {} MB Send limit",
                MAX_SEND_FILE_BYTES / (1024 * 1024)
            )));
        }
        Ok(contents)
    }
}
