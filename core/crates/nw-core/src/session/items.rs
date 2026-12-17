//! Reading vault items, folders, collections, and item attachments.

use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use super::{Core, Unlocked, attachments};
use crate::{
    api::Call,
    error::{Error, Result},
    model::{self, Cipher, CollectionView, FieldSelector, Item, ItemQuery, ItemSummary},
    store::unix_now,
};

/// Location and size of a downloaded attachment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedAttachment {
    /// Original attachment filename in the vault.
    pub file_name: String,
    /// Destination path written on disk.
    pub path: String,
    /// Number of decrypted bytes written.
    pub bytes: u64,
}

impl Core {
    /// Returns the account's collections sorted by name without resetting the auto-lock timer.
    pub fn peek_collections(&self) -> Result<Vec<CollectionView>> {
        let state = self.state();
        let mut collections: Vec<CollectionView> = state
            .unlocked()?
            .directory
            .collections
            .values()
            .cloned()
            .collect();
        collections.sort_by_cached_key(|collection| {
            (
                collection.name.to_lowercase(),
                collection.name.clone(),
                collection.id.clone(),
            )
        });
        Ok(collections)
    }

    /// Returns summaries of all readable items without resetting the auto-lock timer.
    /// Used when redrawing the UI in response to background changes.
    pub fn peek_list(&self) -> Result<Vec<ItemSummary>> {
        Ok(self.state().unlocked()?.summaries.clone())
    }

    /// Returns the decrypted item with `id` without resetting the auto-lock timer.
    pub fn peek_item(&self, id: &str) -> Result<Item> {
        self.with_cipher(id, |cipher, unlocked| {
            cipher.item(&unlocked.keys, &unlocked.directory)
        })
    }

    /// Returns the account's folder names in alphabetical order without resetting the auto-lock
    /// timer.
    pub fn peek_folders(&self) -> Result<Vec<String>> {
        let state = self.state();
        let mut names: Vec<String> = state
            .unlocked()?
            .directory
            .folders
            .values()
            .cloned()
            .collect();
        names.sort_by(|a, b| a.to_lowercase().cmp(&b.to_lowercase()).then(a.cmp(b)));
        names.dedup();
        Ok(names)
    }

    /// Returns summaries of all readable items (including trashed items), sorted by name.
    pub fn list(&self) -> Result<Vec<ItemSummary>> {
        let mut state = self.state();
        state.used();
        let unlocked = state.unlocked()?;
        Ok(unlocked.summaries.clone())
    }

    /// Returns item summaries sorted by name, excluding trashed items unless `trash` is true.
    /// When `address` is provided, filters to logins that match that URL under autofill rules.
    pub fn list_matching(&self, trash: bool, address: Option<&str>) -> Result<Vec<ItemSummary>> {
        let offered = match address {
            Some(address) => {
                Some(self.fill_candidates(&[crate::FillTarget::Url(address.to_owned())], "")?)
            }
            None => None,
        };
        Ok(self
            .list()?
            .into_iter()
            .filter(|item| trash || !item.trashed)
            .filter(|item| {
                offered
                    .as_ref()
                    .is_none_or(|offered| offered.iter().any(|login| login.id == item.id))
            })
            .collect())
    }

    /// Resolves `query` to a single item and decrypts it. See [`ItemQuery`].
    pub fn get(&self, query: &ItemQuery) -> Result<Item> {
        let mut state = self.state();
        state.used();
        let unlocked = state.unlocked()?;
        let index = model::resolve(query, &unlocked.summaries)?;
        let vault = state.vault.as_ref().ok_or(Error::Locked)?;
        vault.ciphers[unlocked.sources[index]].item(&unlocked.keys, &unlocked.directory)
    }

    /// Resolves `query` and extracts a single field value.
    ///
    /// Prefer this when only one secret is needed so the rest of the item stays inside the core.
    /// TOTP codes are computed for the current time.
    pub fn get_field(&self, query: &ItemQuery, field: &FieldSelector) -> Result<String> {
        self.get(query)?.field(field, unix_now())
    }

    /// Downloads an attachment, decrypts it, and writes it to disk with owner-only permissions.
    ///
    /// `which` matches the attachment ID or exact filename. When `destination` is a directory,
    /// saves under the sanitized basename of the attachment filename so path-traversal names
    /// like `../x` cannot escape the directory. Refuses to overwrite existing files unless
    /// `overwrite` is true.
    pub async fn save_attachment(
        &self,
        query: &ItemQuery,
        which: &str,
        destination: &Path,
        overwrite: bool,
    ) -> Result<SavedAttachment> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let item_id = self.id_of(query)?;
        let attachment_id = self.with_cipher(&item_id, |cipher, unlocked| {
            Ok(cipher.attachment(which, &unlocked.keys)?.1.id)
        })?;

        let location = self
            .authorized(&api, Call::Attachment(&item_id, &attachment_id))
            .await?;
        let url = location
            .get("url")
            .and_then(|url| url.as_str())
            .ok_or_else(|| {
                Error::Server("server response missing attachment download URL".into())
            })?;
        // Allow headroom above MAX_ATTACHMENT_BYTES for encryption padding and MAC overhead.
        let most = attachments::MAX_ATTACHMENT_BYTES + 1024 * 1024;
        let encrypted = api.download(url, most).await?;

        let (file_name, contents) = self.with_cipher(&item_id, |cipher, unlocked| {
            let keys = &unlocked.keys;
            let (attachment, view) = cipher.attachment(&attachment_id, keys)?;
            let contents = cipher
                .crypto(keys)?
                .decrypt_file(attachment.key.as_deref(), &encrypted)?;
            Ok((view.file_name, contents))
        })?;

        let path = if destination.is_dir() {
            file_in(destination, &file_name, cfg!(windows)).ok_or_else(|| {
                Error::InvalidInput(format!(
                    "attachment filename \"{file_name}\" cannot be saved safely; specify a \
                     destination file path"
                ))
            })?
        } else {
            destination.to_owned()
        };
        let mut options = fs::OpenOptions::new();
        options.write(true);
        if overwrite {
            options.create(true).truncate(true);
        } else {
            options.create_new(true);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        // A sandboxed copy can only save where the user picked in the app.
        let refused = |error: &io::Error| {
            super::file_refused(
                &path,
                error,
                self.sandboxed(),
                true,
                "save the attachment from the app instead",
            )
        };
        let mut file = options.open(&path).map_err(|error| match error.kind() {
            io::ErrorKind::AlreadyExists => {
                Error::InvalidInput(format!("{} already exists", path.display()))
            }
            _ => refused(&error).unwrap_or_else(|| {
                Error::Storage(format!("cannot write {}: {error}", path.display()))
            }),
        })?;
        file.write_all(&contents)
            .and_then(|()| file.sync_all())
            .map_err(|error| {
                refused(&error).unwrap_or_else(|| {
                    Error::Storage(format!("cannot write {}: {error}", path.display()))
                })
            })?;
        Ok(SavedAttachment {
            file_name,
            path: path.display().to_string(),
            bytes: contents.len() as u64,
        })
    }

    /// Runs `action` on the encrypted cipher matching `id` while the vault is unlocked.
    pub(super) fn with_cipher<T>(
        &self,
        id: &str,
        action: impl FnOnce(&Cipher, &Unlocked) -> Result<T>,
    ) -> Result<T> {
        let state = self.state();
        let unlocked = state.unlocked()?;
        let cipher = state
            .vault
            .as_ref()
            .and_then(|vault| vault.ciphers.iter().find(|cipher| cipher.id == id))
            .ok_or_else(|| Error::NotFound(id.to_owned()))?;
        action(cipher, unlocked)
    }

    /// Resolves `query` to its unique item ID.
    pub(super) fn id_of(&self, query: &ItemQuery) -> Result<String> {
        let mut state = self.state();
        state.used();
        let unlocked = state.unlocked()?;
        let index = model::resolve(query, &unlocked.summaries)?;
        Ok(unlocked.summaries[index].id.clone())
    }

    /// Returns the summary of the item with `id` from the local vault cache.
    pub(super) fn summary_of(&self, id: &str) -> Result<ItemSummary> {
        let state = self.state();
        state
            .unlocked()?
            .summaries
            .iter()
            .find(|summary| summary.id == id)
            .cloned()
            .ok_or_else(|| Error::NotFound(id.to_owned()))
    }
}

/// Resolves a safe destination path inside `directory` for an untrusted attachment filename.
///
/// Extracts only the final path component (after any `/` or `\`) and rejects empty names, `.`,
/// and `..`. On Windows, also rejects drive prefixes/ADS (`:`), reserved device names (`CON`,
/// `NUL`, `COM1`, etc.), and trailing dots or spaces that Windows silently strips.
fn file_in(directory: &Path, name: &str, on_windows: bool) -> Option<PathBuf> {
    let name = file_name_in(name, on_windows)?;
    let path = directory.join(name);
    // Double-check that the resolved path remains directly inside `directory`.
    (path.parent() == Some(directory)).then_some(path)
}

/// Sanitizes an untrusted attachment filename into a safe standalone filename for saving.
///
/// Keeps only the last path component (after `/` or `\`) and rejects traversal segments or
/// Windows-invalid names. Returns `None` if no safe filename can be derived, in which case the
/// caller should supply a fallback name.
pub fn save_name(attached_as: &str) -> Option<&str> {
    file_name_in(attached_as, cfg!(windows))
}

fn file_name_in(name: &str, on_windows: bool) -> Option<&str> {
    let name = name.rsplit(['/', '\\']).next()?;
    if name.is_empty() || name == "." || name == ".." {
        return None;
    }
    if on_windows {
        let stem = name
            .split('.')
            .next()
            .unwrap_or_default()
            .trim_end()
            .to_ascii_uppercase();
        let numbered = |prefix: &str| {
            stem.strip_prefix(prefix)
                .is_some_and(|rest| rest.len() == 1 && rest.bytes().all(|it| it.is_ascii_digit()))
        };
        let is_device = matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) || numbered("COM")
            || numbered("LPT");
        if is_device || name.contains(':') || name.ends_with(['.', ' ']) {
            return None;
        }
    }
    Some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_name_to_save_a_file_under_is_the_part_of_its_name_that_is_one() {
        assert_eq!(save_name("statement.pdf"), Some("statement.pdf"));
        // Attachment names may contain path separators of either style.
        assert_eq!(save_name("../../etc/passwd"), Some("passwd"));
        assert_eq!(
            save_name("C:\\Users\\someone\\codes.txt"),
            Some("codes.txt")
        );
        // Empty or traversal-only names return None so callers fall back to a default name.
        for hollow in ["", "/", "a/..", "folder/."] {
            assert_eq!(save_name(hollow), None, "{hollow}");
        }
    }

    #[test]
    fn an_attached_file_is_saved_in_the_folder_that_was_chosen_under_a_name_that_is_one() {
        let folder = Path::new("/home/me/Downloads");
        let saved = |name: &str, on_windows: bool| file_in(folder, name, on_windows);
        for on_windows in [false, true] {
            assert_eq!(
                saved("report.pdf", on_windows),
                Some(folder.join("report.pdf"))
            );
            // Strip directory prefixes using either slash style.
            assert_eq!(
                saved("../../etc/passwd", on_windows),
                Some(folder.join("passwd"))
            );
            assert_eq!(
                saved("C:\\Users\\me\\x.txt", on_windows),
                Some(folder.join("x.txt"))
            );
            for nothing in ["", ".", "..", "dir/", "a/.."] {
                assert_eq!(saved(nothing, on_windows), None, "{nothing:?}");
            }
        }
        // Reject Windows drive-relative paths, alternate data streams, reserved device names,
        // and trailing dots or spaces.
        for name in [
            "C:evil.cmd",
            "report.pdf:hidden",
            "NUL",
            "nul.txt",
            "CON",
            "com1",
            "LPT9.log",
            "aux .txt",
            "report.",
            "report ",
        ] {
            assert_eq!(saved(name, true), None, "{name:?}");
            // These are ordinary filenames on POSIX systems (on Windows itself, drive prefixes
            // are still caught by the parent-directory check).
            if !cfg!(windows) {
                assert!(
                    saved(name, false).is_some(),
                    "{name:?} is a valid filename on non-Windows platforms"
                );
            }
        }
        // Valid names that merely resemble reserved Windows device names are allowed.
        for name in ["COM10", "console.txt", "null", "LPT", "nul2.txt"] {
            assert_eq!(saved(name, true), Some(folder.join(name)), "{name:?}");
        }
    }
}
