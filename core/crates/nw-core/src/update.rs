//! Reading the signed update list published with each release.
//!
//! This is a mechanism, not update logic: it authenticates the list and reports what it offers.
//! When to check, what to show, and how to install are each platform's own. The Windows app
//! checks with this; the macOS app uses Sparkle and its `appcast.xml` instead, and package
//! managers and app stores update their own builds.
//!
//! The release workflow writes `update.json` with `.github/scripts/update-list.mjs`, signed with
//! the same Ed25519 key Sparkle uses:
//!
//! ```text
//! {"manifest": "<base64 manifest bytes>", "signature": "<base64 Ed25519 signature>"}
//! ```
//!
//! The signature covers the exact manifest bytes, which are only parsed once it verifies:
//!
//! ```text
//! {"format": 1, "app": "app.nativewarden", "version": "1.2.0", "page": URL, "notes": TEXT,
//!  "windows": {"x64": {"url": URL, "size": N, "sha256": HEX}, "arm64": {...}}}
//! ```

use std::cmp::Ordering;

use data_encoding::{BASE64, HEXLOWER};
use serde::Deserialize;

use crate::{Error, Result};

/// The only manifest format this version reads.
const FORMAT: u32 = 1;
/// Ties a list to this app, so a list signed for something else is not taken as ours.
const APP: &str = "app.nativewarden";
/// Upper bound on an installer's size, against a list that asks for an absurd download.
const MAX_INSTALLER_SIZE: u64 = 1 << 30;

/// The processor architecture whose installer is wanted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Architecture {
    /// 64-bit x86 (x86_64 / AMD64).
    X64,
    /// 64-bit ARM (AArch64).
    Arm64,
}

/// What an authentic update list offers for one architecture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateList {
    /// The latest released version, as three numbers.
    pub version: String,
    /// Whether [`UpdateList::version`] is newer than the running version. A list for the
    /// running version or an older one offers nothing to install.
    pub newer: bool,
    /// The release's page, for its full notes and downloads.
    pub page: String,
    /// The release notes, as Markdown. May be empty.
    pub notes: String,
    /// The installer for the requested architecture.
    pub installer: Installer,
}

/// A downloadable installer and what it must hash to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Installer {
    /// Where to download it from (always `https://`).
    pub url: String,
    /// Its exact size in bytes.
    pub size: u64,
    /// Its SHA-256, as 64 lowercase hexadecimal digits.
    pub sha256: String,
}

#[derive(Deserialize)]
struct Document {
    manifest: String,
    signature: String,
}

#[derive(Deserialize)]
struct Manifest {
    format: u32,
    app: String,
    version: String,
    page: String,
    #[serde(default)]
    notes: String,
    windows: Windows,
}

#[derive(Deserialize)]
struct Windows {
    x64: Option<WireInstaller>,
    arm64: Option<WireInstaller>,
}

#[derive(Deserialize)]
struct WireInstaller {
    url: String,
    size: u64,
    sha256: String,
}

/// Authenticates `document` (the bytes of `update.json`) with `public_key` (a base64 Ed25519
/// public key) and returns what it offers for `architecture`, compared with this build's version.
///
/// Fails with [`Error::Crypto`] when the signature does not verify, [`Error::Unsupported`] for a
/// newer manifest format or a list without an installer for `architecture`, and
/// [`Error::InvalidInput`] for anything malformed. Nothing in the manifest is looked at before
/// its signature verifies.
pub fn read_update_list(
    document: &[u8],
    public_key: &str,
    architecture: Architecture,
) -> Result<UpdateList> {
    read(
        document,
        public_key,
        architecture,
        env!("CARGO_PKG_VERSION"),
    )
}

fn read(
    document: &[u8],
    public_key: &str,
    architecture: Architecture,
    running: &str,
) -> Result<UpdateList> {
    let malformed = |what: &str| Error::InvalidInput(format!("update list: {what}"));
    let public_key = BASE64
        .decode(public_key.trim().as_bytes())
        .map_err(|_| malformed("the public key is not base64"))?;
    let document: Document =
        serde_json::from_slice(document).map_err(|_| malformed("not a signed update list"))?;
    let manifest = BASE64
        .decode(document.manifest.as_bytes())
        .map_err(|_| malformed("the manifest is not base64"))?;
    let signature = BASE64
        .decode(document.signature.as_bytes())
        .map_err(|_| malformed("the signature is not base64"))?;
    nw_crypto::ed25519::verify(&public_key, &manifest, &signature)
        .map_err(|error| Error::Crypto(format!("update list is not authentic: {error}")))?;

    let manifest: Manifest =
        serde_json::from_slice(&manifest).map_err(|_| malformed("the manifest is not valid"))?;
    if manifest.format != FORMAT {
        return Err(Error::Unsupported(format!(
            "update list format {} (this version reads {FORMAT})",
            manifest.format
        )));
    }
    if manifest.app != APP {
        return Err(malformed("it is for another app"));
    }
    let offered =
        numbers(&manifest.version).ok_or_else(|| malformed("the version is not three numbers"))?;
    let current =
        numbers(running).ok_or_else(|| malformed("the running version is not three numbers"))?;
    if !manifest.page.starts_with("https://") {
        return Err(malformed("the release page is not an https:// address"));
    }
    let installer = match architecture {
        Architecture::X64 => manifest.windows.x64,
        Architecture::Arm64 => manifest.windows.arm64,
    }
    .ok_or_else(|| Error::Unsupported("the update has no installer for this processor".into()))?;
    if !installer.url.starts_with("https://") {
        return Err(malformed("the installer is not at an https:// address"));
    }
    if installer.size == 0 || installer.size > MAX_INSTALLER_SIZE {
        return Err(malformed("the installer's size is not plausible"));
    }
    let digest = HEXLOWER
        .decode(installer.sha256.as_bytes())
        .ok()
        .filter(|digest| digest.len() == 32)
        .ok_or_else(|| malformed("the installer's SHA-256 is not 64 lowercase hex digits"))?;
    Ok(UpdateList {
        version: manifest.version,
        newer: offered.cmp(&current) == Ordering::Greater,
        page: manifest.page,
        notes: manifest.notes,
        installer: Installer {
            url: installer.url,
            size: installer.size,
            sha256: HEXLOWER.encode(&digest),
        },
    })
}

/// Parses a version of exactly three numbers (`1.2.0`), the only form releases have.
fn numbers(version: &str) -> Option<[u64; 3]> {
    let mut parts = version.split('.');
    let mut numbers = [0; 3];
    for number in &mut numbers {
        let part = parts.next()?;
        if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        *number = part.parse().ok()?;
    }
    parts.next().is_none().then_some(numbers)
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};

    use super::*;

    /// The list `.github/scripts/update-list.mjs` wrote with the test seed `[42; 32]`, so these
    /// tests read exactly what the release workflow publishes.
    const PUBLISHED: &[u8] = include_bytes!("../tests/vectors/update/update.json");
    const PUBLISHED_KEY: &str = "GX9rI+FshTLGq8g4+s1ep4m+DHaykgM0A5v6iz02jWE=";

    fn signer() -> SigningKey {
        SigningKey::from_bytes(&[42; 32])
    }

    fn manifest() -> serde_json::Value {
        serde_json::json!({
            "format": 1,
            "app": "app.nativewarden",
            "version": "1.2.0",
            "page": "https://github.com/hronro/nativewarden/releases/tag/v1.2.0",
            "notes": "Better.",
            "windows": {
                "x64": { "url": "https://example.com/x64.exe", "size": 10, "sha256": "aa".repeat(32) },
                "arm64": { "url": "https://example.com/arm64.exe", "size": 11, "sha256": "bb".repeat(32) },
            },
        })
    }

    fn signed(manifest: &serde_json::Value) -> Vec<u8> {
        let bytes = serde_json::to_vec(manifest).unwrap();
        let signature = signer().sign(&bytes).to_bytes();
        serde_json::to_vec(&serde_json::json!({
            "manifest": BASE64.encode(&bytes),
            "signature": BASE64.encode(&signature),
        }))
        .unwrap()
    }

    #[test]
    fn the_published_list_is_read_with_the_key_it_was_signed_with() {
        assert_eq!(
            BASE64.encode(signer().verifying_key().as_bytes()),
            PUBLISHED_KEY
        );
        let list = read(PUBLISHED, PUBLISHED_KEY, Architecture::Arm64, "0.1.0").unwrap();
        assert_eq!(list.version, "9.8.7");
        assert!(list.newer);
        assert_eq!(
            list.page,
            "https://github.com/hronro/nativewarden/releases/tag/v9.8.7"
        );
        assert_eq!(list.notes, "## What is new\n\n- Something better.");
        assert_eq!(
            list.installer,
            Installer {
                url: "https://github.com/hronro/nativewarden/releases/download/v9.8.7/NativeWarden-9.8.7-windows-arm64-setup.exe".into(),
                size: 20,
                sha256: "71c8abfc9f057ed7a3f5b124fa53b8141a7f89bd835acc5e899da727f989294b".into(),
            }
        );
        let x64 = read(PUBLISHED, PUBLISHED_KEY, Architecture::X64, "0.1.0").unwrap();
        assert_eq!(x64.installer.size, 18);
    }

    #[test]
    fn only_a_newer_version_is_newer() {
        let document = signed(&manifest());
        let key = BASE64.encode(signer().verifying_key().as_bytes());
        for (running, newer) in [
            ("1.1.9", true),
            ("0.9.0", true),
            ("1.2.0", false),
            ("1.2.1", false),
            ("2.0.0", false),
            ("1.10.0", false),
        ] {
            let list = read(&document, &key, Architecture::X64, running).unwrap();
            assert_eq!(list.newer, newer, "running {running}");
        }
    }

    #[test]
    fn a_list_not_signed_by_the_key_is_refused() {
        let document = signed(&manifest());
        let other = BASE64.encode(SigningKey::from_bytes(&[43; 32]).verifying_key().as_bytes());
        assert!(matches!(
            read(&document, &other, Architecture::X64, "1.0.0"),
            Err(Error::Crypto(_))
        ));

        // A manifest changed after signing, however slightly.
        let mut tampered: serde_json::Value = serde_json::from_slice(&document).unwrap();
        let bytes = BASE64
            .decode(tampered["manifest"].as_str().unwrap().as_bytes())
            .unwrap();
        let changed = String::from_utf8(bytes).unwrap().replace("1.2.0", "1.3.0");
        tampered["manifest"] = BASE64.encode(changed.as_bytes()).into();
        let key = BASE64.encode(signer().verifying_key().as_bytes());
        assert!(matches!(
            read(
                &serde_json::to_vec(&tampered).unwrap(),
                &key,
                Architecture::X64,
                "1.0.0"
            ),
            Err(Error::Crypto(_))
        ));
    }

    #[test]
    fn what_a_signed_list_says_is_still_checked() {
        let key = BASE64.encode(signer().verifying_key().as_bytes());
        let refused = |change: &dyn Fn(&mut serde_json::Value)| {
            let mut manifest = manifest();
            change(&mut manifest);
            read(&signed(&manifest), &key, Architecture::X64, "1.0.0").unwrap_err()
        };
        assert!(matches!(
            refused(&|it| it["format"] = 2.into()),
            Error::Unsupported(_)
        ));
        assert!(matches!(
            refused(&|it| it["app"] = "app.other".into()),
            Error::InvalidInput(_)
        ));
        assert!(matches!(
            refused(&|it| it["version"] = "1.2".into()),
            Error::InvalidInput(_)
        ));
        assert!(matches!(
            refused(&|it| it["version"] = "1.2.0-beta".into()),
            Error::InvalidInput(_)
        ));
        assert!(matches!(
            refused(&|it| it["page"] = "http://example.com".into()),
            Error::InvalidInput(_)
        ));
        assert!(matches!(
            refused(&|it| it["windows"]["x64"]["url"] = "http://example.com/x64.exe".into()),
            Error::InvalidInput(_)
        ));
        assert!(matches!(
            refused(&|it| it["windows"]["x64"]["size"] = 0.into()),
            Error::InvalidInput(_)
        ));
        assert!(matches!(
            refused(&|it| it["windows"]["x64"]["size"] = (2u64 << 30).into()),
            Error::InvalidInput(_)
        ));
        assert!(matches!(
            refused(&|it| it["windows"]["x64"]["sha256"] = "AA".repeat(32).into()),
            Error::InvalidInput(_)
        ));
        assert!(matches!(
            refused(&|it| it["windows"]["x64"]["sha256"] = "aa".repeat(31).into()),
            Error::InvalidInput(_)
        ));
        assert!(matches!(
            refused(&|it| it["windows"]
                .as_object_mut()
                .unwrap()
                .remove("x64")
                .map(drop)
                .unwrap()),
            Error::Unsupported(_)
        ));
    }

    #[test]
    fn what_is_not_a_signed_list_is_refused() {
        let key = BASE64.encode(signer().verifying_key().as_bytes());
        for document in [
            &b"not json"[..],
            b"{}",
            br#"{"manifest":"!!","signature":"AA=="}"#,
        ] {
            assert!(matches!(
                read(document, &key, Architecture::X64, "1.0.0"),
                Err(Error::InvalidInput(_))
            ));
        }
        assert!(matches!(
            read(
                &signed(&manifest()),
                "not base64!",
                Architecture::X64,
                "1.0.0"
            ),
            Err(Error::InvalidInput(_))
        ));
    }

    #[test]
    fn versions_are_exactly_three_numbers() {
        assert_eq!(numbers("0.1.0"), Some([0, 1, 0]));
        assert_eq!(numbers("10.20.30"), Some([10, 20, 30]));
        for wrong in [
            "", "1", "1.2", "1.2.3.4", "1.2.x", "1..2", "v1.2.3", "1.2.3-rc", " 1.2.3", "+1.2.3",
        ] {
            assert_eq!(numbers(wrong), None, "{wrong:?}");
        }
    }

    #[test]
    fn this_build_compares_with_its_own_version() {
        let mut manifest = manifest();
        manifest["version"] = env!("CARGO_PKG_VERSION").into();
        let key = BASE64.encode(signer().verifying_key().as_bytes());
        assert!(
            !read_update_list(&signed(&manifest), &key, Architecture::X64)
                .unwrap()
                .newer
        );
    }
}
