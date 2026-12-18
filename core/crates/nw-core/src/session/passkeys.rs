//! Signing in with the passkeys kept in logins, and creating new ones. The formats and the
//! rules are in [`crate::passkey`].

use uuid::Uuid;

use super::{Core, Unlocked};
use crate::{
    autofill::{FillCandidate, FillTarget},
    browser::PageLogin,
    crypto::{ES256, PasskeyKey},
    error::{Error, Result},
    model::{FillFacts, ItemKind, ItemSummary},
    passkey::{
        self, Ceremony, NewPasskey, PageAssertion, PagePasskeyCreate, PagePasskeyGet,
        PageRegistration, PasskeyAsked, PasskeyAssertion, PasskeyCandidate, PasskeyCreated,
        PasskeyFacts, PasskeyIdentity,
    },
    store::{iso_timestamp, unix_now},
    write::{self, NewItem, NewStoredPasskey},
};

/// Every passkey that can sign in, with the login that holds it: none from the trash.
fn holders(unlocked: &Unlocked) -> impl Iterator<Item = (&ItemSummary, &FillFacts, &PasskeyFacts)> {
    unlocked
        .summaries
        .iter()
        .zip(&unlocked.fills)
        .filter(|(summary, _)| !summary.trashed)
        .filter_map(|(summary, facts)| Some((summary, facts.as_ref()?)))
        .flat_map(|(summary, facts)| {
            facts
                .passkeys
                .iter()
                .map(move |passkey| (summary, facts, passkey))
        })
}

/// The name a passkey's account is shown under: the one the website gave, or else the login's
/// username.
fn user_name_of(summary: &ItemSummary, passkey: &PasskeyFacts) -> Option<String> {
    passkey
        .user_name
        .clone()
        .or_else(|| summary.username.clone())
        .filter(|name| !name.is_empty())
}

impl Core {
    /// Returns the non-secret description of every passkey in the vault, for OS AutoFill to
    /// suggest (macOS `ASCredentialIdentityStore`). Does not reset the vault auto-lock timer.
    pub fn passkey_identities(&self) -> Result<Vec<PasskeyIdentity>> {
        let state = self.state();
        let unlocked = state.unlocked()?;
        Ok(holders(unlocked)
            .map(|(summary, _, passkey)| PasskeyIdentity {
                id: summary.id.clone(),
                rp_id: passkey.rp_id.clone(),
                // The system needs a name to show; a passkey with none goes by its login's.
                user_name: user_name_of(summary, passkey).unwrap_or_else(|| summary.name.clone()),
                credential_id: passkey::encode(&passkey.credential_id),
                user_handle: passkey::encode(&passkey.user_handle),
            })
            .collect())
    }

    /// Returns the passkeys that can answer a sign-in request for the relying party `rp_id`,
    /// sorted by the name of their logins.
    ///
    /// When the request names credential IDs (`allowed`, in base64url), these are the passkeys
    /// with one of those IDs. When it names none, they are the passkeys that can sign in
    /// without being named (discoverable ones), which is every passkey made by this client or
    /// by Bitwarden's for a website that asked for one.
    pub fn passkey_candidates(
        &self,
        rp_id: &str,
        allowed: &[String],
    ) -> Result<Vec<PasskeyCandidate>> {
        let allowed = passkey::credential_ids(allowed);
        let mut state = self.state();
        state.used();
        let unlocked = state.unlocked()?;
        Ok(holders(unlocked)
            .filter(|(_, _, passkey)| passkey.rp_id == rp_id)
            .filter(|(_, _, passkey)| {
                if allowed.is_empty() {
                    passkey.discoverable
                } else {
                    allowed.contains(&passkey.credential_id)
                }
            })
            .map(|(summary, facts, passkey)| PasskeyCandidate {
                id: summary.id.clone(),
                name: summary.name.clone(),
                credential_id: passkey::encode(&passkey.credential_id),
                user_name: user_name_of(summary, passkey),
                reprompt: facts.reprompt,
            })
            .collect())
    }

    /// Signs in with a passkey: returns its signature over the authenticator data and the hash
    /// of the client data.
    ///
    /// The passkey is the one with the credential ID asked for, and it signs only for the
    /// relying party it was created for; anything else is [`Error::NotFound`]. A login that
    /// requires master password reprompt returns [`Error::PasswordRequired`] if `password` is
    /// `None`, or [`Error::WrongPassword`] if verification fails.
    ///
    /// Passkeys made by Bitwarden's clients and this one do not count their signatures. One
    /// that does (its counter is above zero) has its count saved on the server before it
    /// signs, so that a website never sees a count go backwards; that takes the network and a
    /// vault that can be written.
    pub async fn passkey_assert(
        &self,
        asked: &PasskeyAsked,
        password: Option<&str>,
    ) -> Result<PasskeyAssertion> {
        let hash = passkey::client_data_hash(&asked.client_data_hash)?;
        let credential_id = passkey::bytes_of(&asked.credential_id, "credential ID")?;
        let (id, reprompt) = {
            let state = self.state();
            let unlocked = state.unlocked()?;
            holders(unlocked)
                .find(|(_, _, passkey)| {
                    passkey.rp_id == asked.rp_id && passkey.credential_id == credential_id
                })
                .map(|(summary, facts, _)| (summary.id.clone(), facts.reprompt))
                .ok_or_else(|| Error::NotFound(format!("passkey for {}", asked.rp_id)))?
        };
        if reprompt {
            match password {
                Some(password) => self.verify_password(password).await?,
                None => return Err(Error::PasswordRequired),
            }
        }
        let counter = self.passkey_view(&id, &credential_id)?.counter;
        let counter = if counter > 0 {
            let next = counter.checked_add(1).ok_or_else(|| {
                Error::Unsupported("this passkey has signed as often as a passkey can".into())
            })?;
            self.rewrite_item(&id, |current, crypto, _, user_id| {
                write::rewritten(current, user_id, |object| {
                    write::set_passkey_counter(object, &credential_id, next, crypto)
                })
            })
            .await?;
            next
        } else {
            0
        };
        // Read after anything that waited, so what signs is what the vault holds now.
        let view = self.passkey_view(&id, &credential_id)?;
        let key = self.with_cipher(&id, |cipher, unlocked| {
            cipher.passkey_key(&unlocked.keys, &credential_id)
        })?;
        let authenticator_data = passkey::authenticator_data(&asked.rp_id, counter, None);
        let signature = key.sign(&[&authenticator_data[..], &hash[..]].concat())?;
        self.note_use();
        Ok(PasskeyAssertion {
            id,
            credential_id: passkey::encode(&credential_id),
            authenticator_data: passkey::encode(&authenticator_data),
            signature: passkey::encode(&signature),
            user_handle: view.user_handle,
        })
    }

    /// The passkey with this credential ID in the login `id`, which must not be in the trash.
    fn passkey_view(&self, id: &str, credential_id: &[u8]) -> Result<passkey::PasskeyView> {
        let item = self.peek_item(id)?;
        let credential_id = passkey::encode(credential_id);
        item.login
            .filter(|_| !item.trashed)
            .and_then(|login| {
                login
                    .passkeys
                    .into_iter()
                    .find(|passkey| passkey.credential_id == credential_id)
            })
            .ok_or_else(|| Error::NotFound(id.to_owned()))
    }

    /// Returns the logins a new passkey for the relying party `rp_id` could be kept in, sorted
    /// by name: the logins for that website, or with `search` the logins it finds anywhere in
    /// the vault. A login that already holds a passkey is not among them, since a login keeps
    /// one.
    ///
    /// Fails with [`Error::Unsupported`] for a vault this client cannot write to.
    pub fn passkey_homes(&self, rp_id: &str, search: &str) -> Result<Vec<FillCandidate>> {
        self.check_writable()?;
        let found = self.fill_candidates(&[FillTarget::Domain(rp_id.to_owned())], search)?;
        Ok(self.without_passkeys(found))
    }

    /// Leaves out the logins that already hold a passkey.
    fn without_passkeys(&self, logins: Vec<FillCandidate>) -> Vec<FillCandidate> {
        let state = self.state();
        let Ok(unlocked) = state.unlocked() else {
            return Vec::new();
        };
        let holds = |id: &str| {
            unlocked
                .summaries
                .iter()
                .zip(&unlocked.fills)
                .find(|(summary, _)| summary.id == id)
                .and_then(|(_, facts)| facts.as_ref())
                .is_none_or(|facts| facts.holds_passkey)
        };
        logins
            .into_iter()
            .filter(|login| !holds(&login.id))
            .collect()
    }

    /// Creates a passkey for an account at a website and saves it: in the login `new.home`
    /// names, or in a new login named after the website.
    ///
    /// Returns what the website needs to register it, and only once the server has stored it.
    /// Fails without creating anything if the website accepts no key of the kind made here
    /// (ES256), if the vault already holds one of the passkeys the website says the account
    /// has (`new.excluded`), if the login named already holds a passkey, or if the vault
    /// cannot be written. A login that requires master password reprompt takes a passkey only
    /// with `password`, as [`Core::passkey_assert`] signs only with it.
    pub async fn passkey_create(
        &self,
        new: &NewPasskey,
        password: Option<&str>,
    ) -> Result<PasskeyCreated> {
        let user_handle = passkey::check_new(new)?;
        self.check_writable()?;
        self.check_not_held(&new.rp_id, &new.excluded)?;
        let reprompt = {
            let mut state = self.state();
            state.used();
            let unlocked = state.unlocked()?;
            match &new.home {
                Some(home) => {
                    let (_, facts) = unlocked
                        .summaries
                        .iter()
                        .zip(&unlocked.fills)
                        .find(|(summary, _)| summary.id == *home && !summary.trashed)
                        .and_then(|(summary, facts)| Some((summary, facts.as_ref()?)))
                        .ok_or_else(|| Error::NotFound(home.clone()))?;
                    if facts.holds_passkey {
                        return Err(Error::InvalidInput(
                            "this login already has a passkey".into(),
                        ));
                    }
                    facts.reprompt
                }
                None => false,
            }
        };
        if reprompt {
            match password {
                Some(password) => self.verify_password(password).await?,
                None => return Err(Error::PasswordRequired),
            }
        }

        let key = PasskeyKey::generate()?;
        // Sixteen random bytes, which a login stores as a UUID, as Bitwarden's clients do.
        let credential_id = *Uuid::new_v4().as_bytes();
        let created = iso_timestamp(unix_now());
        let text = |text: &Option<String>| text.clone().filter(|text| !text.trim().is_empty());
        let (rp_name, display_name) = (text(&new.rp_name), text(&new.user_display_name));
        let user_name = Some(new.user_name.clone()).filter(|name| !name.trim().is_empty());
        let stored = NewStoredPasskey {
            credential_id: &credential_id,
            key: &key,
            rp_id: &new.rp_id,
            rp_name: rp_name.as_deref(),
            user_handle: &user_handle,
            user_name: user_name.as_deref(),
            user_display_name: display_name.as_deref(),
            created: &created,
        };
        let id = match &new.home {
            Some(home) => {
                self.rewrite_item(home, |current, crypto, _, user_id| {
                    write::rewritten(current, user_id, |object| {
                        write::add_passkey(object, &stored, crypto)
                    })
                })
                .await?;
                home.clone()
            }
            None => {
                let name = rp_name.as_deref().unwrap_or(&new.rp_id);
                let mut login = NewItem::named(ItemKind::Login, name);
                login.username = user_name.clone();
                login.uris = vec![format!("https://{}", new.rp_id).as_str().into()];
                self.create_item_holding(login, Some(&stored)).await?.id
            }
        };

        let authenticator_data = passkey::authenticator_data(
            &new.rp_id,
            0,
            Some((&credential_id, &key.cose_public_key())),
        );
        Ok(PasskeyCreated {
            id,
            credential_id: passkey::encode(&credential_id),
            attestation_object: passkey::encode(&passkey::attestation_object(&authenticator_data)),
            authenticator_data: passkey::encode(&authenticator_data),
            public_key: passkey::encode(&key.public_key_der()?),
            algorithm: ES256,
        })
    }

    /// Refuses a new passkey for the relying party `rp_id` when the vault already holds one of
    /// those the website says the account has (`excluded`, credential IDs in base64url): the
    /// account then has its passkey here, and a second would only leave one of them unused.
    fn check_not_held(&self, rp_id: &str, excluded: &[String]) -> Result<()> {
        let excluded = passkey::credential_ids(excluded);
        let state = self.state();
        let unlocked = state.unlocked()?;
        let has_it = holders(unlocked).any(|(_, _, passkey)| {
            passkey.rp_id == rp_id && excluded.contains(&passkey.credential_id)
        });
        if has_it {
            return Err(Error::InvalidInput(format!(
                "NativeWarden already has a passkey for this account at {rp_id}"
            )));
        }
        Ok(())
    }

    /// Returns the passkeys that can answer a sign-in request made by `page`
    /// (`navigator.credentials.get`), for the browser extension to show.
    ///
    /// Requires browser extension integration to be enabled in settings, and a page that may
    /// use the relying party it names: one served over HTTPS (or from `localhost`) under a
    /// domain name, naming its own host or a parent domain of it that is not a public suffix.
    /// An empty list means the vault has no passkey for the request, which the extension leaves
    /// to the browser.
    pub fn browser_passkeys(
        &self,
        page: &str,
        asked: &PagePasskeyGet,
    ) -> Result<Vec<PasskeyCandidate>> {
        let page = self.browser_page(page)?;
        let (_, rp_id) = passkey::relying_party(page, asked.rp_id.as_deref())?;
        passkey::bytes_of(&asked.challenge, "challenge")?;
        self.passkey_candidates(&rp_id, &asked.allowed)
    }

    /// Signs in to `page` with the passkey the user chose from [`Core::browser_passkeys`].
    ///
    /// The core writes the client data the passkey signs, from the page's address as the
    /// browser reported it, so the signature is good only for that page's website. A passkey
    /// that is not among those the request allows is [`Error::NotFound`], and one in a login
    /// that requires master password reprompt is [`Error::PasswordRequired`], since the master
    /// password is never entered in a browser.
    pub async fn browser_passkey_get(
        &self,
        page: &str,
        asked: &PagePasskeyGet,
        credential_id: &str,
    ) -> Result<PageAssertion> {
        let page = self.browser_page(page)?;
        let (origin, rp_id) = passkey::relying_party(page, asked.rp_id.as_deref())?;
        let challenge = passkey::bytes_of(&asked.challenge, "challenge")?;
        let credential_id = passkey::encode(&passkey::bytes_of(credential_id, "credential ID")?);
        let offered = self.passkey_candidates(&rp_id, &asked.allowed)?;
        if !offered
            .iter()
            .any(|passkey| passkey.credential_id == credential_id)
        {
            return Err(Error::NotFound(format!("passkey for {rp_id}")));
        }
        let client_data = passkey::client_data(Ceremony::Get, &challenge, &origin);
        let asked = PasskeyAsked {
            rp_id,
            credential_id,
            client_data_hash: passkey::encode(&passkey::hash_of(&client_data)),
        };
        let assertion = self.passkey_assert(&asked, None).await?;
        Ok(PageAssertion {
            credential_id: assertion.credential_id,
            client_data: passkey::encode(&client_data),
            authenticator_data: assertion.authenticator_data,
            signature: assertion.signature,
            user_handle: assertion.user_handle,
        })
    }

    /// Returns the logins a passkey that `page` asks to create
    /// (`navigator.credentials.create`) could be kept in, for the browser extension to show:
    /// the logins for the page, or with `search` what it finds in the vault, each tagged with
    /// whether it belongs to the page. A login that already holds a passkey is not among them.
    ///
    /// Fails, before the user is asked anything, if the request is one
    /// [`Core::browser_passkey_create`] would refuse whatever login is chosen.
    pub fn browser_passkey_homes(
        &self,
        page: &str,
        asked: &PagePasskeyCreate,
        search: &str,
    ) -> Result<Vec<PageLogin>> {
        let page = self.browser_page(page)?;
        let (new, _) = self.new_from_page(page, asked, None)?;
        self.check_writable()?;
        self.check_not_held(&new.rp_id, &new.excluded)?;
        let here = self.fill_candidates(&[FillTarget::Url(page.to_owned())], "")?;
        let found = if search.trim().is_empty() {
            here.clone()
        } else {
            self.fill_candidates(&[], search)?
        };
        Ok(self
            .without_passkeys(found)
            .into_iter()
            .take(crate::browser::MOST_FOUND)
            .map(|login| PageLogin {
                here: here.iter().any(|one| one.id == login.id),
                id: login.id,
                name: login.name,
                username: login.username,
                reprompt: login.reprompt,
            })
            .collect())
    }

    /// Creates the passkey `page` asked for and saves it in the login `home`, or in a new
    /// login when `home` is `None`; see [`Core::passkey_create`].
    ///
    /// The core writes the client data, as in [`Core::browser_passkey_get`]. A login that
    /// requires master password reprompt is [`Error::PasswordRequired`].
    pub async fn browser_passkey_create(
        &self,
        page: &str,
        asked: &PagePasskeyCreate,
        home: Option<&str>,
    ) -> Result<PageRegistration> {
        let page = self.browser_page(page)?;
        let (new, client_data) = self.new_from_page(page, asked, home)?;
        let created = self.passkey_create(&new, None).await?;
        Ok(PageRegistration {
            credential_id: created.credential_id,
            client_data: passkey::encode(&client_data),
            authenticator_data: created.authenticator_data,
            attestation_object: created.attestation_object,
            public_key: created.public_key,
            algorithm: created.algorithm,
        })
    }

    /// Turns what a page asked for into what the authenticator is asked, with the client data
    /// written for it, refusing a request that could not be met.
    fn new_from_page(
        &self,
        page: &str,
        asked: &PagePasskeyCreate,
        home: Option<&str>,
    ) -> Result<(NewPasskey, Vec<u8>)> {
        let (origin, rp_id) = passkey::relying_party(page, asked.rp_id.as_deref())?;
        let challenge = passkey::bytes_of(&asked.challenge, "challenge")?;
        let client_data = passkey::client_data(Ceremony::Create, &challenge, &origin);
        let new = NewPasskey {
            rp_id,
            rp_name: asked.rp_name.clone(),
            user_handle: asked.user_handle.clone(),
            user_name: asked.user_name.clone(),
            user_display_name: asked.user_display_name.clone(),
            client_data_hash: passkey::encode(&passkey::hash_of(&client_data)),
            algorithms: asked.algorithms.clone(),
            excluded: asked.excluded.clone(),
            home: home.map(str::to_owned),
        };
        passkey::check_new(&new)?;
        Ok((new, client_data))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};

    use super::super::tests::{account_on_disk, keys_of};
    use super::*;
    use crate::{Paths, UriInput, UriMatch, crypto::passkey_signature_is_by, store};

    const CLASSIC: &str =
        include_str!("../../tests/vectors/bitwarden/users/v1-pbkdf2-password.json");

    const SITE: &str = "a55e0000-0000-4000-8000-000000000001";
    const GUARDED: &str = "a55e0000-0000-4000-8000-000000000002";
    const TRASHED: &str = "a55e0000-0000-4000-8000-000000000003";
    const SECOND: &str = "a55e0000-0000-4000-8000-000000000004";
    const PLAIN: &str = "a55e0000-0000-4000-8000-000000000005";
    const NAMED_ONLY: &str = "a55e0000-0000-4000-8000-000000000006";
    const COUNTING: &str = "a55e0000-0000-4000-8000-000000000007";
    const GUARDED_PLAIN: &str = "a55e0000-0000-4000-8000-000000000008";

    /// A vault whose logins hold passkeys, and the public key of each by its login's ID.
    struct Kept {
        _directory: tempfile::TempDir,
        core: Core,
        password: String,
        public_keys: Vec<(&'static str, Vec<u8>)>,
    }

    impl Kept {
        fn public_key(&self, id: &str) -> &[u8] {
            &self
                .public_keys
                .iter()
                .find(|(of, _)| *of == id)
                .expect("a passkey was made for this login")
                .1
        }
    }

    /// The credential ID of the passkey made for the login `id`: its last byte is the login's.
    fn credential_id(id: &str) -> Vec<u8> {
        let mut bytes = vec![0xc0; 16];
        bytes[15] = id.as_bytes()[id.len() - 1] - b'0';
        bytes
    }

    fn encoded_id(id: &str) -> String {
        passkey::encode(&credential_id(id))
    }

    /// Builds the vault: logins with a passkey each (`rp_id` given), and one without.
    async fn kept() -> Kept {
        let directory = tempfile::tempdir().unwrap();
        let paths = Paths::in_dir(directory.path());
        let password = account_on_disk(CLASSIC, &paths);
        let keys = keys_of(CLASSIC);
        let crypto = keys.for_item(None, None).unwrap();
        let mut public_keys = Vec::new();
        let mut ciphers = Vec::new();
        // (id, name, username, address, relying party, reprompt, trashed, own key)
        let logins = [
            (
                SITE,
                "Site",
                Some("me@example.com"),
                "https://example.com",
                Some("example.com"),
                false,
                false,
                true,
            ),
            (
                GUARDED,
                "Guarded",
                Some("guarded"),
                "https://example.org",
                Some("example.org"),
                true,
                false,
                true,
            ),
            (
                TRASHED,
                "Trashed",
                Some("old"),
                "https://example.com",
                Some("example.com"),
                false,
                true,
                true,
            ),
            (
                SECOND,
                "Second",
                None,
                "https://login.example.com",
                Some("example.com"),
                false,
                false,
                false,
            ),
            (
                PLAIN,
                "Plain",
                Some("plain"),
                "https://www.example.com",
                None,
                false,
                false,
                true,
            ),
            (
                GUARDED_PLAIN,
                "Guarded Plain",
                Some("io"),
                "https://example.io",
                None,
                true,
                false,
                true,
            ),
        ];
        for (id, name, username, address, rp_id, reprompt, trashed, own_key) in logins {
            let mut new = NewItem::named(ItemKind::Login, name);
            new.username = username.map(str::to_owned);
            new.password = Some(format!("{name}-password"));
            new.reprompt = reprompt;
            new.uris = vec![UriInput {
                uri: address.to_owned(),
                matching: UriMatch::Default,
            }];
            let key = PasskeyKey::generate().unwrap();
            let credential_id = credential_id(id);
            let stored = rp_id.map(|rp_id| NewStoredPasskey {
                credential_id: &credential_id,
                key: &key,
                rp_id,
                rp_name: Some("Example"),
                user_handle: id.as_bytes(),
                user_name: (id != SECOND).then_some("me at the site"),
                user_display_name: Some("Me"),
                created: "2026-03-04T05:06:07.000Z",
            });
            let mut cipher =
                write::new_item_holding(&new, stored.as_ref(), &crypto, None, "user", own_key)
                    .unwrap();
            cipher["id"] = json!(id);
            cipher["revisionDate"] = json!("2026-01-02T03:04:05.000Z");
            if trashed {
                cipher["deletedDate"] = json!("2026-02-03T04:05:06.000Z");
            }
            if rp_id.is_some() {
                public_keys.push((id, key.public_key_der().unwrap()));
            }
            ciphers.push(cipher);
        }

        // A passkey that only signs in when the website names it, as a passkey made as a
        // second factor does, and one from elsewhere that counts its signatures and whose
        // credential ID is not 16 bytes.
        for (id, name, discoverable, counter) in [
            (NAMED_ONLY, "Named Only", "false", "0"),
            (COUNTING, "Counting", "true", "41"),
        ] {
            let new = NewItem::named(ItemKind::Login, name);
            let key = PasskeyKey::generate().unwrap();
            let stored = NewStoredPasskey {
                credential_id: &credential_id(id),
                key: &key,
                rp_id: "example.net",
                rp_name: None,
                user_handle: id.as_bytes(),
                user_name: None,
                user_display_name: None,
                created: "2026-03-04T05:06:07.000Z",
            };
            let mut cipher =
                write::new_item_holding(&new, Some(&stored), &crypto, None, "user", false).unwrap();
            cipher["id"] = json!(id);
            let passkey = &mut cipher["login"]["fido2Credentials"][0];
            passkey["discoverable"] = json!(crypto.encrypt(discoverable).unwrap());
            passkey["counter"] = json!(crypto.encrypt(counter).unwrap());
            if id == COUNTING {
                let long = format!("b64.{}", passkey::encode(&[7; 32]));
                passkey["credentialId"] = json!(crypto.encrypt(&long).unwrap());
            }
            public_keys.push((id, key.public_key_der().unwrap()));
            ciphers.push(cipher);
        }

        let mut cache = store::load_vault(&paths).unwrap().unwrap();
        cache.data["ciphers"]
            .as_array_mut()
            .unwrap()
            .extend(ciphers);
        store::save_vault(&paths, &cache).unwrap();
        let core = Core::open(paths).unwrap();
        core.unlock(&password).await.unwrap();
        Kept {
            _directory: directory,
            core,
            password,
            public_keys,
        }
    }

    /// Loads `tests/vectors/passkey-logins.json`: logins for the vault of
    /// `v1-pbkdf2-password.json`, two of them with a passkey, kept for the shells' own tests
    /// along with each passkey's public key. Set `NW_UPDATE_VECTORS=1` to make it anew, with new
    /// keys.
    fn kept_for_shells() -> Value {
        let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/vectors/passkey-logins.json");
        if std::env::var_os("NW_UPDATE_VECTORS").is_some() {
            let keys = keys_of(CLASSIC);
            let crypto = keys.for_item(None, None).unwrap();
            let mut encrypted = Vec::new();
            let mut passkeys = Vec::new();
            // (id, name, username, address, relying party, reprompt)
            let logins = [
                (
                    "a55e0000-0000-4000-8000-0000000000a1",
                    "Passkey",
                    "pat",
                    "https://passkeys.example",
                    Some("passkeys.example"),
                    false,
                ),
                (
                    "a55e0000-0000-4000-8000-0000000000a2",
                    "Passkey Guarded",
                    "guard",
                    "https://guarded-passkeys.example",
                    Some("guarded-passkeys.example"),
                    true,
                ),
                (
                    "a55e0000-0000-4000-8000-0000000000a3",
                    "Passkey Home",
                    "home",
                    "https://new.passkeys.example",
                    None,
                    false,
                ),
            ];
            for (index, (id, name, username, address, rp_id, reprompt)) in
                logins.into_iter().enumerate()
            {
                let mut new = NewItem::named(ItemKind::Login, name);
                new.username = Some(username.to_owned());
                new.password = Some(format!("{username}-password"));
                new.reprompt = reprompt;
                new.uris = vec![address.into()];
                let key = PasskeyKey::generate().unwrap();
                let credential_id = [0xa1 + index as u8; 16];
                let user_handle = format!("user-{username}");
                let user_name = format!("{username}@{}", rp_id.unwrap_or_default());
                let stored = rp_id.map(|rp_id| NewStoredPasskey {
                    credential_id: &credential_id,
                    key: &key,
                    rp_id,
                    rp_name: None,
                    user_handle: user_handle.as_bytes(),
                    user_name: Some(&user_name),
                    user_display_name: None,
                    created: "2026-03-04T05:06:07.000Z",
                });
                let mut cipher =
                    write::new_item_holding(&new, stored.as_ref(), &crypto, None, "user", true)
                        .unwrap();
                cipher["id"] = json!(id);
                cipher["revisionDate"] = json!("2026-01-02T03:04:05.000Z");
                encrypted.push(cipher);
                if let Some(rp_id) = rp_id {
                    passkeys.push(json!({
                        "id": id,
                        "name": name,
                        "rp_id": rp_id,
                        "user_name": user_name,
                        "credential_id": passkey::encode(&credential_id),
                        "user_handle": passkey::encode(user_handle.as_bytes()),
                        "public_key": passkey::encode(&key.public_key_der().unwrap()),
                    }));
                }
            }
            let kept = json!({
                "about": "Logins for the vault of v1-pbkdf2-password.json, two of them with a \
                          passkey, for tests of signing in with one. Each passkey's public key \
                          (a SubjectPublicKeyInfo document in base64url) is kept beside it, to \
                          check its signatures against. The passkeys guard nothing.",
                "encrypted": encrypted,
                "passkeys": passkeys,
            });
            let mut text = serde_json::to_string_pretty(&kept).unwrap();
            text.push('\n');
            std::fs::write(&file, text).unwrap();
        }
        serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap()
    }

    #[tokio::test]
    async fn the_passkeys_kept_for_the_shells_tests_sign_with_the_keys_beside_them() {
        let kept = kept_for_shells();
        let directory = tempfile::tempdir().unwrap();
        let paths = Paths::in_dir(directory.path());
        let password = account_on_disk(CLASSIC, &paths);
        let mut cache = store::load_vault(&paths).unwrap().unwrap();
        cache.data["ciphers"]
            .as_array_mut()
            .unwrap()
            .extend(kept["encrypted"].as_array().unwrap().clone());
        store::save_vault(&paths, &cache).unwrap();
        let core = Core::open(paths).unwrap();
        core.unlock(&password).await.unwrap();

        let passkeys = kept["passkeys"].as_array().unwrap();
        assert_eq!(passkeys.len(), 2);
        for passkey in passkeys {
            let text = |member: &str| passkey[member].as_str().unwrap().to_owned();
            let offered = core.passkey_candidates(&text("rp_id"), &[]).unwrap();
            assert_eq!(names(&offered), [text("name").as_str()]);
            assert_eq!(offered[0].id, text("id"));
            assert_eq!(offered[0].user_name, Some(text("user_name")));
            assert_eq!(offered[0].credential_id, text("credential_id"));
            let asked = PasskeyAsked {
                rp_id: text("rp_id"),
                credential_id: text("credential_id"),
                client_data_hash: passkey::encode(&[0x5a; 32]),
            };
            let reprompt = offered[0].reprompt;
            assert_eq!(reprompt, text("name") == "Passkey Guarded");
            let signed = core
                .passkey_assert(&asked, reprompt.then_some(password.as_str()))
                .await
                .unwrap();
            assert_eq!(signed.user_handle, Some(text("user_handle")));
            let data = passkey::decode(&signed.authenticator_data).unwrap();
            assert!(passkey_signature_is_by(
                &passkey::decode(&text("public_key")).unwrap(),
                &[&data[..], &[0x5a; 32][..]].concat(),
                &passkey::decode(&signed.signature).unwrap()
            ));
        }
        // The third login is where a new passkey for the first one's website could go.
        let homes = core.passkey_homes("passkeys.example", "").unwrap();
        assert_eq!(homes.len(), 1);
        assert_eq!(homes[0].name, "Passkey Home");
    }

    fn asked(rp_id: &str, id: &str) -> PasskeyAsked {
        PasskeyAsked {
            rp_id: rp_id.to_owned(),
            credential_id: encoded_id(id),
            client_data_hash: passkey::encode(&[0x5a; 32]),
        }
    }

    fn names(passkeys: &[PasskeyCandidate]) -> Vec<&str> {
        passkeys.iter().map(|it| it.name.as_str()).collect()
    }

    fn answers_browsers(core: &Core) {
        let mut settings = core.settings();
        settings.browser = true;
        core.set_settings(settings).unwrap();
    }

    #[tokio::test]
    async fn a_logins_passkey_is_read_and_its_private_key_is_in_no_view_of_it() {
        let kept = kept().await;
        let item = kept.core.peek_item(SITE).unwrap();
        let passkeys = &item.login.as_ref().unwrap().passkeys;
        assert_eq!(
            passkeys[..],
            [passkey::PasskeyView {
                credential_id: encoded_id(SITE),
                rp_id: "example.com".into(),
                rp_name: Some("Example".into()),
                user_handle: Some(passkey::encode(SITE.as_bytes())),
                user_name: Some("me at the site".into()),
                user_display_name: Some("Me".into()),
                discoverable: true,
                counter: 0,
                created: Some(1_772_600_767),
            }]
        );
        // What a client is given of the item names the passkey and holds none of its key.
        let given = serde_json::to_value(&item).unwrap();
        let passkey = &given["login"]["passkeys"][0];
        assert_eq!(passkey["rp_id"], "example.com");
        let members: Vec<&String> = passkey.as_object().unwrap().keys().collect();
        assert!(
            !members.iter().any(|name| name.contains("key")),
            "{members:?}"
        );
        // A counter above zero and a credential ID that is not a UUID are read as they are.
        let counting = kept.core.peek_item(COUNTING).unwrap().login.unwrap();
        assert_eq!(counting.passkeys[0].counter, 41);
        assert_eq!(
            counting.passkeys[0].credential_id,
            passkey::encode(&[7; 32])
        );
        assert!(
            !kept
                .core
                .peek_item(NAMED_ONLY)
                .unwrap()
                .login
                .unwrap()
                .passkeys[0]
                .discoverable
        );
        // A login without one has none.
        assert!(
            kept.core
                .peek_item(PLAIN)
                .unwrap()
                .login
                .unwrap()
                .passkeys
                .is_empty()
        );
    }

    #[tokio::test]
    async fn a_passkey_that_cannot_be_read_or_used_does_not_hide_its_login() {
        let directory = tempfile::tempdir().unwrap();
        let paths = Paths::in_dir(directory.path());
        let password = account_on_disk(CLASSIC, &paths);
        let keys = keys_of(CLASSIC);
        let crypto = keys.for_item(None, None).unwrap();
        let key = PasskeyKey::generate().unwrap();
        let stored = |id: &'static [u8]| NewStoredPasskey {
            credential_id: id,
            key: &key,
            rp_id: "example.com",
            rp_name: None,
            user_handle: b"someone",
            user_name: Some("someone"),
            user_display_name: None,
            created: "2026-03-04T05:06:07.000Z",
        };
        let mut ciphers = Vec::new();
        let mut made = |name: &str, change: &dyn Fn(&mut Value)| {
            let new = NewItem::named(ItemKind::Login, name);
            let id: &'static [u8] = name.as_bytes().to_vec().leak();
            let mut cipher =
                write::new_item_holding(&new, Some(&stored(id)), &crypto, None, "user", false)
                    .unwrap();
            cipher["id"] = json!(format!("id-{name}"));
            change(&mut cipher["login"]["fido2Credentials"][0]);
            ciphers.push(cipher);
        };
        // A key on a curve this client does not sign with, a relying party that is not
        // ciphertext, and a passkey as a sealed item could hold it, with a number and a
        // boolean where text is usual.
        made("Other Curve", &|passkey| {
            passkey["keyCurve"] = json!(crypto.encrypt("P-384").unwrap());
        });
        made("Unreadable", &|passkey| {
            passkey["rpId"] = json!("not ciphertext");
        });
        made("Typed", &|passkey| {
            passkey["counter"] = json!(7);
            passkey["discoverable"] = json!(true);
        });
        let mut cache = store::load_vault(&paths).unwrap().unwrap();
        cache.data["ciphers"]
            .as_array_mut()
            .unwrap()
            .extend(ciphers);
        store::save_vault(&paths, &cache).unwrap();
        let core = Core::open(paths).unwrap();
        core.unlock(&password).await.unwrap();

        // The login is listed with its passkey, which is not offered to sign in with, and the
        // login is not offered another.
        let other = core.peek_item("id-Other Curve").unwrap().login.unwrap();
        assert_eq!(other.passkeys.len(), 1);
        assert_eq!(
            names(&core.passkey_candidates("example.com", &[]).unwrap()),
            [] as [&str; 0]
        );
        assert!(
            core.passkey_homes("example.com", "Other Curve")
                .unwrap()
                .is_empty()
        );
        // The one that does not decrypt is left out, and the rest of its login is there.
        let unreadable = core.peek_item("id-Unreadable").unwrap();
        assert_eq!(unreadable.name, "Unreadable");
        assert!(unreadable.login.unwrap().passkeys.is_empty());
        assert!(
            core.passkey_homes("example.com", "Unreadable")
                .unwrap()
                .is_empty()
        );
        // Ciphertext is expected where the sealed kind has plain values, so in a legacy item
        // these two are not read; the item still is.
        let typed = core.peek_item("id-Typed").unwrap().login.unwrap();
        assert_eq!(typed.passkeys[0].counter, 0);
    }

    #[tokio::test]
    async fn the_passkeys_for_a_website_are_those_it_names_or_those_that_need_no_naming() {
        let kept = kept().await;
        let core = &kept.core;

        // Asking for any: the ones that sign in without being named, and none from the trash.
        let offered = core.passkey_candidates("example.com", &[]).unwrap();
        assert_eq!(names(&offered), ["Second", "Site"]);
        assert_eq!(
            offered[1],
            PasskeyCandidate {
                id: SITE.into(),
                name: "Site".into(),
                credential_id: encoded_id(SITE),
                user_name: Some("me at the site".into()),
                reprompt: false,
            }
        );
        // A passkey with no name of its own goes by its display name, then its login's.
        assert_eq!(offered[0].user_name.as_deref(), Some("Me"));
        let guarded = core.passkey_candidates("example.org", &[]).unwrap();
        assert_eq!(names(&guarded), ["Guarded"]);
        assert!(guarded[0].reprompt);
        assert_eq!(
            names(&core.passkey_candidates("example.net", &[]).unwrap()),
            ["Counting"]
        );

        // Naming them: only those named, whether or not they would sign in unnamed.
        let named = |ids: &[&str]| -> Vec<String> { ids.iter().map(|id| encoded_id(id)).collect() };
        assert_eq!(
            names(
                &core
                    .passkey_candidates("example.com", &named(&[SITE, TRASHED]))
                    .unwrap()
            ),
            ["Site"]
        );
        assert_eq!(
            names(
                &core
                    .passkey_candidates("example.net", &named(&[NAMED_ONLY]))
                    .unwrap()
            ),
            ["Named Only"]
        );
        // A passkey is for its own website: not a parent, a child, or another.
        for other in [
            "com",
            "login.example.com",
            "example.org.evil.example",
            "EXAMPLE.COM",
            "",
        ] {
            assert!(
                core.passkey_candidates(other, &[]).unwrap().is_empty(),
                "{other}"
            );
            assert!(
                core.passkey_candidates(other, &named(&[SITE]))
                    .unwrap()
                    .is_empty()
            );
        }
        // Names that are not credential IDs name nothing, which is not asking for any.
        assert_eq!(
            names(
                &core
                    .passkey_candidates("example.com", &["***".into(), encoded_id(SECOND)])
                    .unwrap()
            ),
            ["Second"]
        );

        core.lock();
        assert!(matches!(
            core.passkey_candidates("example.com", &[]),
            Err(Error::Locked)
        ));
        assert!(matches!(core.passkey_identities(), Err(Error::Locked)));
    }

    #[tokio::test]
    async fn the_system_is_told_of_every_passkey_that_can_sign_in() {
        let kept = kept().await;
        let told: Vec<(String, String, String)> = kept
            .core
            .passkey_identities()
            .unwrap()
            .into_iter()
            .map(|it| (it.id, it.rp_id, it.user_name))
            .collect();
        let row = |id: &str, rp_id: &str, user_name: &str| {
            (id.to_owned(), rp_id.to_owned(), user_name.to_owned())
        };
        // By the name of the login; a passkey with no name at all goes by its login's.
        assert_eq!(
            told,
            [
                row(COUNTING, "example.net", "Counting"),
                row(GUARDED, "example.org", "me at the site"),
                row(NAMED_ONLY, "example.net", "Named Only"),
                row(SECOND, "example.com", "Me"),
                row(SITE, "example.com", "me at the site"),
            ]
        );
        let site = &kept.core.passkey_identities().unwrap()[4];
        assert_eq!(site.credential_id, encoded_id(SITE));
        assert_eq!(site.user_handle, passkey::encode(SITE.as_bytes()));
    }

    #[tokio::test]
    async fn a_passkey_signs_for_its_website_what_the_website_can_check() {
        let kept = kept().await;
        let core = &kept.core;

        for id in [SITE, SECOND] {
            let signed = core
                .passkey_assert(&asked("example.com", id), None)
                .await
                .unwrap();
            assert_eq!(signed.id, id);
            assert_eq!(signed.credential_id, encoded_id(id));
            assert_eq!(signed.user_handle, Some(passkey::encode(id.as_bytes())));
            let data = passkey::decode(&signed.authenticator_data).unwrap();
            assert_eq!(data.len(), 37);
            assert_eq!(data[..32], Sha256::digest(b"example.com")[..]);
            // The user was present and verified, the passkey is backed up, and it does not count.
            assert_eq!(data[32], 0b0001_1101);
            assert_eq!(data[33..], [0; 4]);
            // The signature is over the authenticator data and the hash of the client data.
            let message = [&data[..], &[0x5a; 32][..]].concat();
            let signature = passkey::decode(&signed.signature).unwrap();
            assert!(passkey_signature_is_by(
                kept.public_key(id),
                &message,
                &signature
            ));
            assert!(!passkey_signature_is_by(
                kept.public_key(GUARDED),
                &message,
                &signature
            ));
            assert!(!passkey_signature_is_by(
                kept.public_key(id),
                &data,
                &signature
            ));
        }

        // Not for another website, not from the trash, and not a passkey that is not there.
        for (rp_id, id) in [
            ("example.org", SITE),
            ("evil.example", SITE),
            ("login.example.com", SITE),
            ("example.com", TRASHED),
            ("example.com", GUARDED),
            ("example.com", PLAIN),
        ] {
            assert!(
                matches!(
                    core.passkey_assert(&asked(rp_id, id), None).await,
                    Err(Error::NotFound(_))
                ),
                "{id} at {rp_id}"
            );
        }
        // What is not a hash or not a credential ID is refused as that.
        for (hash, credential_id) in [
            (passkey::encode(&[0x5a; 31]), encoded_id(SITE)),
            ("***".to_owned(), encoded_id(SITE)),
            (passkey::encode(&[0x5a; 32]), "***".to_owned()),
        ] {
            let wrong = PasskeyAsked {
                client_data_hash: hash,
                credential_id,
                ..asked("example.com", SITE)
            };
            assert!(matches!(
                core.passkey_assert(&wrong, None).await,
                Err(Error::InvalidInput(_))
            ));
        }
        // A passkey that counts its signatures has to save its count first, which a vault
        // with no server to reach cannot do; it does not sign without.
        assert!(
            core.passkey_assert(&asked("example.net", NAMED_ONLY), None)
                .await
                .is_ok()
        );
        let counting = PasskeyAsked {
            credential_id: passkey::encode(&[7; 32]),
            ..asked("example.net", COUNTING)
        };
        assert!(core.passkey_assert(&counting, None).await.is_err());

        core.lock();
        assert!(matches!(
            core.passkey_assert(&asked("example.com", SITE), None).await,
            Err(Error::Locked)
        ));
    }

    #[tokio::test]
    async fn a_login_that_asks_for_the_password_again_signs_only_with_it() {
        let kept = kept().await;
        let core = &kept.core;
        let guarded = asked("example.org", GUARDED);
        assert!(matches!(
            core.passkey_assert(&guarded, None).await,
            Err(Error::PasswordRequired)
        ));
        assert!(matches!(
            core.passkey_assert(&guarded, Some("not the password"))
                .await,
            Err(Error::WrongPassword)
        ));
        let signed = core
            .passkey_assert(&guarded, Some(&kept.password))
            .await
            .unwrap();
        let message = [
            &passkey::decode(&signed.authenticator_data).unwrap()[..],
            &[0x5a; 32][..],
        ]
        .concat();
        assert!(passkey_signature_is_by(
            kept.public_key(GUARDED),
            &message,
            &passkey::decode(&signed.signature).unwrap()
        ));
    }

    #[tokio::test]
    async fn a_new_passkey_can_go_in_a_login_for_the_website_that_has_none() {
        let kept = kept().await;
        let core = &kept.core;
        let names = |found: Vec<FillCandidate>| -> Vec<String> {
            found.into_iter().map(|login| login.name).collect()
        };
        // Of the logins for the website, the one without a passkey.
        assert_eq!(
            names(core.passkey_homes("example.com", "").unwrap()),
            ["Plain"]
        );
        assert_eq!(
            names(core.passkey_homes("login.example.com", "").unwrap()),
            ["Plain"]
        );
        assert!(core.passkey_homes("example.org", "").unwrap().is_empty());
        // Looking for one finds it anywhere in the vault, and still none that has a passkey.
        assert_eq!(
            names(core.passkey_homes("example.org", "plain").unwrap()),
            ["Guarded Plain", "Plain"]
        );
        assert!(
            core.passkey_homes("example.com", "site")
                .unwrap()
                .is_empty()
        );
        assert!(
            !core
                .passkey_homes("example.org", "keyed login")
                .unwrap()
                .is_empty()
        );

        core.lock();
        assert!(matches!(
            core.passkey_homes("example.com", ""),
            Err(Error::Locked)
        ));
    }

    fn new_passkey(home: Option<&str>) -> NewPasskey {
        NewPasskey {
            rp_id: "example.com".into(),
            rp_name: Some("Example".into()),
            user_handle: passkey::encode(b"a new user"),
            user_name: "new@example.com".into(),
            user_display_name: None,
            client_data_hash: passkey::encode(&[0x5a; 32]),
            algorithms: vec![-7, -257],
            excluded: Vec::new(),
            home: home.map(str::to_owned),
        }
    }

    #[tokio::test]
    async fn a_passkey_that_could_not_be_kept_or_used_is_not_made() {
        let kept = kept().await;
        let core = &kept.core;
        // The website has this account's passkey already, and it is in the vault.
        let again = NewPasskey {
            excluded: vec![encoded_id(GUARDED), encoded_id(SITE)],
            ..new_passkey(None)
        };
        assert!(matches!(
            core.passkey_create(&again, None).await,
            Err(Error::InvalidInput(said)) if said.contains("already has a passkey")
        ));
        // A login that has one, one that is in the trash, one that is not there.
        assert!(matches!(
            core.passkey_create(&new_passkey(Some(SECOND)), None).await,
            Err(Error::InvalidInput(said)) if said.contains("already has a passkey")
        ));
        for nowhere in [TRASHED, "no such item"] {
            assert!(matches!(
                core.passkey_create(&new_passkey(Some(nowhere)), None).await,
                Err(Error::NotFound(_))
            ));
        }
        // A website that wants another kind of key.
        let other_kind = NewPasskey {
            algorithms: vec![-257],
            ..new_passkey(None)
        };
        assert!(matches!(
            core.passkey_create(&other_kind, None).await,
            Err(Error::Unsupported(_))
        ));
        // A login that asks for the master password again takes a passkey only with it.
        assert!(matches!(
            core.passkey_create(&new_passkey(Some(GUARDED_PLAIN)), None)
                .await,
            Err(Error::PasswordRequired)
        ));
        assert!(matches!(
            core.passkey_create(&new_passkey(Some(GUARDED_PLAIN)), Some("not it"))
                .await,
            Err(Error::WrongPassword)
        ));
        // With nothing refused, what is left is saving it, for which there is no server here.
        for (home, password) in [(PLAIN, None), (GUARDED_PLAIN, Some(kept.password.as_str()))] {
            let unsaved = core
                .passkey_create(&new_passkey(Some(home)), password)
                .await;
            assert!(
                matches!(unsaved, Err(Error::Network(_) | Error::Server(_))),
                "{:?}",
                unsaved.map(|made| made.id)
            );
            assert!(
                core.peek_item(home)
                    .unwrap()
                    .login
                    .unwrap()
                    .passkeys
                    .is_empty()
            );
        }

        core.lock();
        assert!(matches!(
            core.passkey_create(&new_passkey(None), None).await,
            Err(Error::Locked)
        ));
    }

    #[tokio::test]
    async fn a_browser_is_given_a_signature_bound_to_the_page_that_asked() {
        let kept = kept().await;
        let core = &kept.core;
        const PAGE: &str = "https://login.example.com/start?next=%2F";
        let get = |rp_id: Option<&str>, allowed: &[&str]| PagePasskeyGet {
            rp_id: rp_id.map(str::to_owned),
            challenge: passkey::encode(b"the page's challenge"),
            allowed: allowed.iter().map(|id| encoded_id(id)).collect(),
        };

        // Refused while browser integration is off.
        assert!(matches!(
            core.browser_passkeys(PAGE, &get(Some("example.com"), &[])),
            Err(Error::InvalidInput(said)) if said.contains("turned off")
        ));
        assert!(matches!(
            core.browser_passkey_get(PAGE, &get(Some("example.com"), &[]), &encoded_id(SITE)).await,
            Err(Error::InvalidInput(said)) if said.contains("turned off")
        ));
        answers_browsers(core);

        // The page names its parent domain, whose passkeys it is shown.
        let offered = core
            .browser_passkeys(PAGE, &get(Some("example.com"), &[]))
            .unwrap();
        assert_eq!(names(&offered), ["Second", "Site"]);
        // Naming none is naming its own host, which has none.
        assert!(
            core.browser_passkeys(PAGE, &get(None, &[]))
                .unwrap()
                .is_empty()
        );
        // It is not shown another website's, whatever it names.
        for (page, rp_id) in [
            (PAGE, "example.org"),
            ("https://evil.example/", "example.com"),
            ("https://example.com.evil.example/", "example.com"),
            ("http://login.example.com/", "example.com"),
            ("https://login.example.com/", "com"),
        ] {
            assert!(
                matches!(
                    core.browser_passkeys(page, &get(Some(rp_id), &[])),
                    Err(Error::InvalidInput(_))
                ),
                "{rp_id} at {page}"
            );
            assert!(matches!(
                core.browser_passkey_get(page, &get(Some(rp_id), &[]), &encoded_id(SITE))
                    .await,
                Err(Error::InvalidInput(_))
            ));
        }

        let signed = core
            .browser_passkey_get(PAGE, &get(Some("example.com"), &[]), &encoded_id(SITE))
            .await
            .unwrap();
        // The client data is the core's: this ceremony, the page's challenge, and the origin
        // the browser reported, not anything the page said of itself.
        let client_data = passkey::decode(&signed.client_data).unwrap();
        assert_eq!(
            String::from_utf8(client_data.clone()).unwrap(),
            format!(
                r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://login.example.com","crossOrigin":false}}"#,
                passkey::encode(b"the page's challenge")
            )
        );
        let data = passkey::decode(&signed.authenticator_data).unwrap();
        assert_eq!(data[..32], Sha256::digest(b"example.com")[..]);
        let message = [&data[..], &Sha256::digest(&client_data)[..]].concat();
        assert!(passkey_signature_is_by(
            kept.public_key(SITE),
            &message,
            &passkey::decode(&signed.signature).unwrap()
        ));
        assert_eq!(signed.credential_id, encoded_id(SITE));
        assert_eq!(signed.user_handle, Some(passkey::encode(SITE.as_bytes())));

        // Only a passkey the request allows signs: not one the page did not name, not one
        // for another website, and not one from the trash.
        for (allowed, chosen) in [
            (&[SECOND][..], SITE),
            (&[][..], GUARDED),
            (&[][..], TRASHED),
            (&[TRASHED][..], TRASHED),
        ] {
            assert!(
                matches!(
                    core.browser_passkey_get(
                        PAGE,
                        &get(Some("example.com"), allowed),
                        &encoded_id(chosen)
                    )
                    .await,
                    Err(Error::NotFound(_))
                ),
                "{chosen}"
            );
        }
        // The master password is never typed into a browser.
        assert!(matches!(
            core.browser_passkey_get(
                "https://example.org/",
                &get(None, &[]),
                &encoded_id(GUARDED)
            )
            .await,
            Err(Error::PasswordRequired)
        ));
        // A challenge that is not one is refused.
        let unreadable = PagePasskeyGet {
            challenge: "***".into(),
            ..get(Some("example.com"), &[])
        };
        assert!(matches!(
            core.browser_passkeys(PAGE, &unreadable),
            Err(Error::InvalidInput(_))
        ));
    }

    #[tokio::test]
    async fn a_browser_is_shown_where_a_new_passkey_can_go_only_for_a_request_that_can_be_met() {
        let kept = kept().await;
        let core = &kept.core;
        const PAGE: &str = "https://www.example.com/settings/security";
        let create = || PagePasskeyCreate {
            rp_id: Some("example.com".into()),
            rp_name: Some("Example".into()),
            user_handle: passkey::encode(b"a new user"),
            user_name: "new@example.com".into(),
            user_display_name: Some("New".into()),
            challenge: passkey::encode(b"the page's challenge"),
            algorithms: vec![-7],
            excluded: Vec::new(),
        };
        assert!(matches!(
            core.browser_passkey_homes(PAGE, &create(), ""),
            Err(Error::InvalidInput(said)) if said.contains("turned off")
        ));
        answers_browsers(core);

        let told = |found: Vec<PageLogin>| -> Vec<(String, bool)> {
            found
                .into_iter()
                .map(|login| (login.name, login.here))
                .collect()
        };
        assert_eq!(
            told(core.browser_passkey_homes(PAGE, &create(), "").unwrap()),
            [("Plain".to_owned(), true)]
        );
        // Looked for, a login elsewhere in the vault is found and marked as not the page's.
        assert_eq!(
            told(
                core.browser_passkey_homes(
                    "https://example.org/",
                    &create_for("example.org"),
                    "plain"
                )
                .unwrap()
            ),
            [
                ("Guarded Plain".to_owned(), false),
                ("Plain".to_owned(), false)
            ]
        );
        fn create_for(rp_id: &str) -> PagePasskeyCreate {
            PagePasskeyCreate {
                rp_id: Some(rp_id.into()),
                user_handle: passkey::encode(b"a new user"),
                challenge: passkey::encode(b"the page's challenge"),
                ..PagePasskeyCreate::default()
            }
        }

        // What could not be made is refused before anything is chosen: a passkey the vault
        // already holds for the account, one of a kind this client does not make, one for
        // another website, and one for no account.
        let held = PagePasskeyCreate {
            excluded: vec![encoded_id(SITE)],
            ..create()
        };
        assert!(matches!(
            core.browser_passkey_homes(PAGE, &held, ""),
            Err(Error::InvalidInput(said)) if said.contains("already has a passkey")
        ));
        let other_kind = PagePasskeyCreate {
            algorithms: vec![-257],
            ..create()
        };
        assert!(matches!(
            core.browser_passkey_homes(PAGE, &other_kind, ""),
            Err(Error::Unsupported(_))
        ));
        let elsewhere = PagePasskeyCreate {
            rp_id: Some("example.org".into()),
            ..create()
        };
        let no_handle = PagePasskeyCreate {
            user_handle: String::new(),
            ..create()
        };
        for refused in [&elsewhere, &no_handle] {
            assert!(matches!(
                core.browser_passkey_homes(PAGE, refused, ""),
                Err(Error::InvalidInput(_))
            ));
            assert!(matches!(
                core.browser_passkey_create(PAGE, refused, None).await,
                Err(Error::InvalidInput(_))
            ));
        }
        // And a login that asks for the master password again takes none in a browser.
        assert!(matches!(
            core.browser_passkey_create(
                "https://example.io/",
                &create_for("example.io"),
                Some(GUARDED_PLAIN)
            )
            .await,
            Err(Error::PasswordRequired)
        ));
    }
}
