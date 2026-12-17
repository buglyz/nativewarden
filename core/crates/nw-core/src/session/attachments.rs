//! Attaching files to vault items and deleting attachments.
//!
//! Each attachment is encrypted locally with a freshly generated key wrapped under the item's
//! key. The server specifies where to upload the ciphertext: directly to the API server or to
//! external object storage (on Bitwarden's hosted service). Downloading attachments lives in
//! `items`.
//!
//! Like all mutations, attachment operations finish with a vault sync to keep the local cache
//! up to date.

use std::{
    io,
    path::{Path, PathBuf},
};

use serde_json::{Value, json};

use super::Core;
use crate::{
    api::{Api, Call, FileForm},
    error::{Error, Result},
    model::{ItemQuery, ItemSummary},
};

/// Maximum attachment file size (500 MB). Matches Bitwarden's hosted limit, and files are
/// encrypted in memory.
pub const MAX_ATTACHMENT_BYTES: u64 = 500 * 1024 * 1024;

/// Validated local file queued for attachment upload.
struct FileToAttach {
    path: PathBuf,
    name: String,
    /// Whether this copy runs in the macOS App Sandbox (see [`Core::set_sandboxed`]).
    sandboxed: bool,
}

/// What a sandboxed copy that may not read the file asks the user to do instead.
const INSTEAD: &str = "add the attachment in the app instead";

impl FileToAttach {
    /// Validates that `path` is an existing, readable regular file with a valid filename within
    /// [`MAX_ATTACHMENT_BYTES`] before contacting the server.
    fn find(path: &Path, sandboxed: bool) -> Result<Self> {
        let cannot = |what: String| Error::InvalidInput(format!("{}: {what}", path.display()));
        // Require an absolute path because callers (like the CLI) may have a different cwd than
        // the background agent.
        if !path.is_absolute() {
            return Err(cannot("attachment path must be absolute".into()));
        }
        let about = std::fs::metadata(path).map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => cannot("file does not exist".into()),
            _ => super::file_refused(path, &error, sandboxed, false, INSTEAD)
                .unwrap_or_else(|| cannot(format!("cannot read file: {error}"))),
        })?;
        if !about.is_file() {
            return Err(cannot("only a regular file can be attached".into()));
        }
        if about.len() > MAX_ATTACHMENT_BYTES {
            return Err(cannot(too_large()));
        }
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| !name.is_empty())
            .ok_or_else(|| cannot("filename cannot be used for an attachment".into()))?;
        Ok(Self {
            path: path.to_owned(),
            name: name.to_owned(),
            sandboxed,
        })
    }

    /// Reads the file bytes, re-checking [`MAX_ATTACHMENT_BYTES`] in case the file grew.
    fn read(&self) -> Result<Vec<u8>> {
        let contents = std::fs::read(&self.path).map_err(|error| {
            super::file_refused(&self.path, &error, self.sandboxed, false, INSTEAD)
                .unwrap_or_else(|| Error::Storage(error.to_string()))
        })?;
        if contents.len() as u64 > MAX_ATTACHMENT_BYTES {
            return Err(Error::Storage(too_large()));
        }
        Ok(contents)
    }
}

fn too_large() -> String {
    format!(
        "file exceeds the {} MB attachment limit",
        MAX_ATTACHMENT_BYTES / (1024 * 1024)
    )
}

impl Core {
    /// Encrypts and attaches the file at `path` (must be absolute) to the matching item,
    /// returning the updated item summary.
    ///
    /// Rejects read-only vaults (Bitwarden's newer encryption format) and trashed items.
    pub async fn attach(&self, query: &ItemQuery, path: &Path) -> Result<ItemSummary> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        self.check_writable()?;
        let item_id = self.id_of(query)?;
        if self.summary_of(&item_id)?.trashed {
            return Err(Error::InvalidInput(
                "cannot modify a trashed item; restore it first".into(),
            ));
        }
        let file = FileToAttach::find(path, self.sandboxed())?;

        let (mut request, sealer) = self.with_cipher(&item_id, |cipher, unlocked| {
            let crypto = cipher.crypto(&unlocked.keys)?;
            let (wrapped_key, sealer) = crypto.new_attachment()?;
            let request = json!({
                "key": wrapped_key,
                "fileName": crypto.encrypt(&file.name)?,
                "adminRequest": false,
            });
            Ok((request, sealer))
        })?;
        self.note_use();

        // Read and encrypt on a blocking thread without holding the state lock.
        let shown = file.path.clone();
        let encrypted = tokio::task::spawn_blocking(move || sealer.seal(&file.read()?))
            .await
            .map_err(|error| Error::Crypto(format!("file encryption failed: {error}")))?
            .map_err(|error| match error {
                Error::Storage(reason) => {
                    Error::InvalidInput(format!("cannot read {}: {reason}", shown.display()))
                }
                other => other,
            })?;
        // Report the encrypted payload length expected by the server.
        request["fileSize"] = json!(encrypted.len());

        let announced = self
            .authorized(&api, Call::CreateAttachment(&item_id, &request))
            .await?;
        let attachment_id = announced
            .get("attachmentId")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| Error::Server("server response missing attachment ID".into()))?;
        let uploaded = self
            .upload_attachment(
                &api,
                &item_id,
                &attachment_id,
                &request,
                &announced,
                encrypted,
            )
            .await;
        if let Err(error) = uploaded {
            // Clean up the orphaned attachment record if the upload fails, while still returning
            // the original upload error to the caller.
            let _ = self
                .authorized(&api, Call::DeleteAttachment(&item_id, &attachment_id))
                .await;
            let _ = self.sync_with(&api).await;
            return Err(error);
        }
        self.sync_with(&api).await?;
        self.summary_of(&item_id)
    }

    /// Uploads the encrypted attachment bytes to the API server or external storage service.
    async fn upload_attachment(
        &self,
        api: &Api,
        item_id: &str,
        attachment_id: &str,
        request: &Value,
        announced: &Value,
        encrypted: Vec<u8>,
    ) -> Result<()> {
        let unreadable = || Error::Server("server response missing file upload target".into());
        match announced.get("fileUploadType").and_then(Value::as_u64) {
            // Direct upload to the API server.
            Some(0) => {
                let name = request
                    .get("fileName")
                    .and_then(Value::as_str)
                    .ok_or_else(unreadable)?;
                let form = FileForm::new("data", name, &encrypted);
                drop(encrypted);
                self.authorized(
                    api,
                    Call::UploadAttachment {
                        item: item_id,
                        attachment: attachment_id,
                        form: &form,
                    },
                )
                .await
                .map(|_| ())
            }
            // Direct upload to external storage (e.g. Azure Blob Storage).
            Some(1) => {
                let url = announced
                    .get("url")
                    .and_then(Value::as_str)
                    .ok_or_else(unreadable)?;
                api.upload_to_storage(url, encrypted).await
            }
            _ => Err(Error::Unsupported(
                "unsupported attachment upload method".into(),
            )),
        }
    }

    /// Permanently removes an attachment (matched by ID or exact filename) from an item and
    /// returns the updated item summary.
    pub async fn remove_attachment(&self, query: &ItemQuery, which: &str) -> Result<ItemSummary> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        self.check_writable()?;
        let item_id = self.id_of(query)?;
        let attachment_id = self.with_cipher(&item_id, |cipher, unlocked| {
            Ok(cipher.attachment(which, &unlocked.keys)?.1.id)
        })?;
        self.note_use();
        self.authorized(&api, Call::DeleteAttachment(&item_id, &attachment_id))
            .await?;
        self.sync_with(&api).await?;
        self.summary_of(&item_id)
    }
}
