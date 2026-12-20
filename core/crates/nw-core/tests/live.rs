//! Integration tests for `nw-core` against a live Vaultwarden server.
//!
//! Ignored by default because they require a running server. Start a throwaway Vaultwarden
//! container (see `docs/development.md`) and run:
//!
//! ```sh
//! NW_TEST_SERVER=http://127.0.0.1:8181 cargo test -- --ignored
//! ```

use nw_core::{
    Change, Core, Error, FieldInput, FieldKind, FieldSelector, ItemKind, ItemQuery, LoginRequest,
    NewItem, NewLogin, Paths, Property, TwoFactorAnswer, TwoFactorProvider, VaultState,
};
use nw_testkit::{LoginSpec, Mailbox, TestAccount, TestKdf, next_authenticator_code};
use serde_json::json;

fn server() -> String {
    nw_testkit::server().expect("set NW_TEST_SERVER to the address of a test server")
}

fn open(dir: &tempfile::TempDir) -> Core {
    Core::open(Paths::in_dir(dir.path())).expect("open the core")
}

fn request(account: &TestAccount) -> LoginRequest {
    LoginRequest {
        server: account.server.clone(),
        email: account.email.clone(),
        password: account.password.clone().into(),
        // The test server runs over plain HTTP.
        allow_unencrypted: true,
        two_factor: None,
        device_verification_code: None,
    }
}

fn query(text: &str) -> ItemQuery {
    ItemQuery {
        text: text.into(),
        ..ItemQuery::default()
    }
}

const NOW: u64 = 1_700_000_000;

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn a_login_reads_every_part_of_a_login_item() {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    let folder = account.create_folder("Work").await;
    account
        .create_login(&LoginSpec {
            name: "GitHub",
            username: Some("octocat"),
            password: Some("correct horse battery staple"),
            totp: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            uris: &["https://github.com/login", "https://gist.github.com"],
            notes: Some("line one\nline two"),
            fields: &[("API key", "s3cr3t", true), ("Plan", "free", false)],
            folder_id: Some(&folder),
            item_key: false,
            reprompt: false,
            past_passwords: &[],
        })
        .await;

    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);
    assert_eq!(core.status().state, VaultState::LoggedOut);
    assert!(matches!(core.list(), Err(Error::NotLoggedIn)));

    let status = core.login(request(&account)).await.unwrap();
    assert_eq!(status.state, VaultState::Unlocked);
    assert_eq!(status.email.as_deref(), Some(account.email.as_str()));
    assert_eq!(status.items, Some(1));
    assert_eq!(status.unreadable_items, 0);
    assert!(status.last_sync.is_some());

    let summaries = core.list().unwrap();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].name, "GitHub");
    assert_eq!(summaries[0].kind, ItemKind::Login);
    assert_eq!(summaries[0].username.as_deref(), Some("octocat"));
    assert_eq!(summaries[0].folder.as_deref(), Some("Work"));
    assert_eq!(summaries[0].uris.len(), 2);

    let item = core.get(&query("GitHub")).unwrap();
    let field = |name: &str| item.field(&FieldSelector::parse(name), NOW).unwrap();
    assert_eq!(field("password"), "correct horse battery staple");
    assert_eq!(field("username"), "octocat");
    assert_eq!(field("uri"), "https://github.com/login");
    assert_eq!(field("notes"), "line one\nline two");
    assert_eq!(field("API key"), "s3cr3t");
    assert_eq!(field("plan"), "free");
    // The independent implementation in the test kit agrees on the authenticator code.
    assert_eq!(
        field("totp"),
        nw_testkit::authenticator_code_at("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", NOW)
    );
    assert!(matches!(
        item.field(&FieldSelector::parse("nope"), NOW),
        Err(Error::NoSuchField(_))
    ));

    // The same item is found by the host of either address, and by its id.
    assert_eq!(core.get(&query("github.com")).unwrap().id, item.id);
    assert_eq!(core.get(&query("gist.github.com")).unwrap().id, item.id);
    assert_eq!(core.get(&query(&item.id)).unwrap().name, "GitHub");
    assert!(matches!(
        core.get(&query("gitlab")),
        Err(Error::NotFound(_))
    ));
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn locking_unlocking_and_restarting_work_offline() {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    account
        .create_login(&LoginSpec {
            name: "Bank",
            password: Some("p4ss"),
            ..LoginSpec::default()
        })
        .await;

    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);
    core.login(request(&account)).await.unwrap();

    core.lock();
    assert_eq!(core.status().state, VaultState::Locked);
    assert!(matches!(core.get(&query("Bank")), Err(Error::Locked)));
    assert!(matches!(
        core.unlock("not the password").await,
        Err(Error::WrongPassword)
    ));
    assert_eq!(core.status().state, VaultState::Locked);
    assert_eq!(core.unlock(&account.password).await.unwrap().items, Some(1));
    drop(core);

    // A new process finds the account on disk, locked, and can unlock it without the network.
    let reopened = open(&dir);
    let status = reopened.status();
    assert_eq!(status.state, VaultState::Locked);
    assert_eq!(status.email.as_deref(), Some(account.email.as_str()));
    reopened.unlock(&account.password).await.unwrap();
    let item = reopened.get(&query("Bank")).unwrap();
    assert_eq!(item.field(&FieldSelector::Password, NOW).unwrap(), "p4ss");

    reopened.logout().unwrap();
    assert_eq!(reopened.status().state, VaultState::LoggedOut);
    assert_eq!(open(&dir).status().state, VaultState::LoggedOut);
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn an_argon2id_account_and_items_with_their_own_keys_decrypt() {
    let account = TestAccount::register(&server(), TestKdf::Argon2id).await;
    account
        .create_login(&LoginSpec {
            name: "Keyed",
            username: Some("someone"),
            password: Some("item-key-password"),
            uris: &["https://keyed.example/login", "keyed.example"],
            fields: &[("Hidden", "value", true)],
            item_key: true,
            ..LoginSpec::default()
        })
        .await;

    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);
    core.login(request(&account)).await.unwrap();
    let item = core.get(&query("Keyed")).unwrap();
    assert_eq!(
        item.field(&FieldSelector::Password, NOW).unwrap(),
        "item-key-password"
    );
    // Keyed items verify URI checksums on read; all URIs written by the client pass.
    assert_eq!(
        item.login.as_ref().unwrap().uris,
        ["https://keyed.example/login", "keyed.example"]
    );
    assert_eq!(
        item.field(&FieldSelector::parse("Hidden"), NOW).unwrap(),
        "value"
    );

    core.lock();
    core.unlock(&account.password).await.unwrap();
    assert_eq!(
        core.get(&query("Keyed"))
            .unwrap()
            .login
            .unwrap()
            .username
            .as_deref(),
        Some("someone")
    );
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn organisation_items_decrypt_with_the_organisation_key() {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    let organization = account.create_organization("Acme").await;
    for item_key in [false, true] {
        account
            .create_organization_login(
                &organization,
                &LoginSpec {
                    name: if item_key { "Shared keyed" } else { "Shared" },
                    password: Some("shared-password"),
                    item_key,
                    ..LoginSpec::default()
                },
            )
            .await;
    }
    account
        .create_login(&LoginSpec {
            name: "Mine",
            password: Some("my-password"),
            ..LoginSpec::default()
        })
        .await;

    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);
    let status = core.login(request(&account)).await.unwrap();
    assert_eq!(status.items, Some(3));
    assert_eq!(status.unreadable_items, 0);

    for name in ["Shared", "Shared keyed"] {
        let item = core.get(&query(name)).unwrap();
        assert_eq!(item.organization.as_deref(), Some("Acme"));
        assert_eq!(
            item.field(&FieldSelector::Password, NOW).unwrap(),
            "shared-password"
        );
    }
    assert_eq!(core.get(&query("Mine")).unwrap().organization, None);

    // Organization keys must also be recoverable after a restart.
    drop(core);
    let reopened = open(&dir);
    reopened.unlock(&account.password).await.unwrap();
    assert_eq!(reopened.status().unreadable_items, 0);
    assert_eq!(
        reopened
            .get(&query("Shared"))
            .unwrap()
            .field(&FieldSelector::Password, NOW)
            .unwrap(),
        "shared-password"
    );
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn other_item_types_and_the_trash() {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    account
        .create_item(json!({
            "type": 3, "name": "Visa", "notes": null, "favorite": true, "reprompt": 0,
            "card": { "cardholderName": "A Person", "brand": "Visa", "number": "4111111111111111",
                      "expMonth": "12", "expYear": "2030", "code": "123" },
        }))
        .await;
    account
        .create_item(json!({
            "type": 2, "name": "Wifi", "notes": "the password is swordfish", "favorite": false,
            "reprompt": 0, "secureNote": { "type": 0 },
        }))
        .await;
    account
        .create_item(json!({
            "type": 4, "name": "Me", "notes": null, "favorite": false, "reprompt": 0,
            "identity": { "firstName": "Ada", "lastName": "Lovelace", "email": "ada@example.com" },
        }))
        .await;
    let trashed = account
        .create_login(&LoginSpec {
            name: "Old login",
            password: Some("gone"),
            ..LoginSpec::default()
        })
        .await;
    account.trash(&trashed).await;

    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);
    let status = core.login(request(&account)).await.unwrap();
    assert_eq!(status.items, Some(3), "the trashed item is not counted");

    let card = core.get(&query("Visa")).unwrap();
    assert_eq!(card.kind, ItemKind::Card);
    assert!(card.favorite);
    assert_eq!(
        card.field(&FieldSelector::parse("number"), NOW).unwrap(),
        "4111111111111111"
    );
    assert_eq!(
        card.field(&FieldSelector::parse("exp-month"), NOW).unwrap(),
        "12"
    );
    // "code" means the authenticator code for a login; a card has none, so it is an error
    // rather than the card's security code. That one is asked for as "cvv".
    assert!(matches!(
        card.field(&FieldSelector::parse("password"), NOW),
        Err(Error::NoSuchField(_))
    ));
    assert_eq!(
        card.field(&FieldSelector::parse("cvv"), NOW).unwrap(),
        "123"
    );

    let note = core.get(&query("wifi")).unwrap();
    assert_eq!(note.kind, ItemKind::SecureNote);
    assert_eq!(
        note.field(&FieldSelector::Notes, NOW).unwrap(),
        "the password is swordfish"
    );

    let identity = core.get(&query("Me")).unwrap();
    assert_eq!(
        identity
            .field(&FieldSelector::parse("first name"), NOW)
            .unwrap(),
        "Ada"
    );
    assert_eq!(
        identity.field(&FieldSelector::parse("email"), NOW).unwrap(),
        "ada@example.com"
    );

    // The trashed item is listed, flagged, and never matched by a lookup.
    let listed = core.list().unwrap();
    assert!(
        listed
            .iter()
            .any(|item| item.name == "Old login" && item.trashed)
    );
    assert!(matches!(
        core.get(&query("Old login")),
        Err(Error::NotFound(_))
    ));
}

/// Polls until `is_so` returns true or the timeout expires.
async fn eventually(what: &str, mut is_so: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !is_so() {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for: {what}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

/// Verifies that live push notifications trigger automatic syncs when another device modifies
/// the vault, both while unlocked and while locked.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs NW_TEST_SERVER"]
async fn what_another_device_changes_arrives_without_being_fetched() {
    use std::sync::Arc;

    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    let (here_dir, there_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let here = Arc::new(open(&here_dir));
    assert_eq!(here.login(request(&account)).await.unwrap().items, Some(0));
    // Disable periodic polling so any incoming updates must arrive via push notifications.
    here.set_settings(nw_core::Settings {
        sync_interval_secs: 0,
        lock_timeout_secs: 0,
        ..nw_core::Settings::default()
    })
    .unwrap();
    let there = open(&there_dir);
    there.login(request(&account)).await.unwrap();
    let names = |core: &Core| -> Vec<String> {
        let mut names: Vec<String> = core
            .peek_list()
            .unwrap_or_default()
            .into_iter()
            .map(|item| item.name)
            .collect();
        names.sort();
        names
    };
    let login = |name: &str| NewLogin {
        name: name.into(),
        username: None,
        password: Some("p".into()),
        uris: Vec::new(),
        notes: None,
        totp: None,
        folder: None,
        favorite: false,
        fields: Vec::new(),
    };

    let keeping = tokio::spawn(nw_core::keep_house(here.clone()));
    // Wait until the WebSocket push connection is established by creating items from `there`
    // until `here` receives a push notification and syncs.
    let mut made = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(40);
    loop {
        let name = format!("Made elsewhere {}", made.len());
        there.create_login(login(&name)).await.unwrap();
        made.push(name);
        let heard = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while here.peek_list().unwrap().is_empty() && std::time::Instant::now() < heard {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        if !here.peek_list().unwrap().is_empty() {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for push notification from other device"
        );
    }
    // Push connection is live; subsequent changes should arrive automatically.
    eventually("everything made so far", || names(&here) == made).await;

    there.create_login(login("Another")).await.unwrap();
    made.insert(0, "Another".into());
    eventually("the new item", || names(&here) == made).await;

    // Edits and trashing from another device propagate via push.
    there
        .edit(&query("Another"), vec![Change::Name("Renamed".into())])
        .await
        .unwrap();
    eventually("the new name", || {
        names(&here).contains(&"Renamed".to_owned())
    })
    .await;
    assert!(!names(&here).contains(&"Another".to_owned()));
    there.trash(&query("Renamed")).await.unwrap();
    eventually("the item gone to the trash", || {
        here.peek_list()
            .unwrap()
            .iter()
            .any(|item| item.name == "Renamed" && item.trashed)
    })
    .await;

    // Local changes sync immediately and self-originated push events are harmless.
    here.create_login(login("Made here")).await.unwrap();
    assert!(names(&here).contains(&"Made here".to_owned()));
    there.sync().await.unwrap();
    assert!(names(&there).contains(&"Made here".to_owned()));

    // Push-triggered syncs also update the encrypted cache while locked.
    here.lock();
    let before = here.status().last_sync;
    // Wait >1s so `last_sync` (1-second resolution) advances on the next sync.
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    there.create_login(login("While locked")).await.unwrap();
    eventually("a fetch while locked", || here.status().last_sync > before).await;
    assert_eq!(here.status().state, VaultState::Locked);
    here.unlock(&account.password).await.unwrap();
    assert!(names(&here).contains(&"While locked".to_owned()));

    keeping.abort();
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn a_sync_picks_up_changes_while_unlocked_and_while_locked() {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);
    assert_eq!(core.login(request(&account)).await.unwrap().items, Some(0));

    account
        .create_login(&LoginSpec {
            name: "First",
            password: Some("1"),
            ..LoginSpec::default()
        })
        .await;
    assert!(matches!(core.get(&query("First")), Err(Error::NotFound(_))));
    assert_eq!(core.sync().await.unwrap().items, Some(1));
    assert_eq!(core.get(&query("First")).unwrap().name, "First");

    core.lock();
    account
        .create_login(&LoginSpec {
            name: "Second",
            password: Some("2"),
            ..LoginSpec::default()
        })
        .await;
    assert_eq!(core.sync().await.unwrap().state, VaultState::Locked);
    assert_eq!(core.unlock(&account.password).await.unwrap().items, Some(2));
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn wrong_credentials_and_two_step_login() {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);

    let mut wrong = request(&account);
    wrong.password = "not the password".to_owned().into();
    assert!(matches!(
        core.login(wrong).await,
        Err(Error::InvalidCredentials)
    ));
    assert_eq!(core.status().state, VaultState::LoggedOut);

    let authenticator_key = account.enable_authenticator().await;
    match core.login(request(&account)).await {
        Err(Error::TwoFactorRequired(providers)) => {
            assert!(
                providers.contains(&TwoFactorProvider::Authenticator),
                "{providers:?}"
            );
        }
        other => panic!(
            "expected a two-step login challenge, got {:?}",
            other.map(|s| s.state)
        ),
    }
    assert_eq!(core.status().state, VaultState::LoggedOut);

    let mut bad_code = request(&account);
    bad_code.two_factor = Some(TwoFactorAnswer {
        provider: TwoFactorProvider::Authenticator,
        code: "000000".into(),
    });
    assert!(core.login(bad_code).await.is_err());

    let mut with_code = request(&account);
    with_code.two_factor = Some(TwoFactorAnswer {
        provider: TwoFactorProvider::Authenticator,
        code: next_authenticator_code(&authenticator_key),
    });
    assert_eq!(
        core.login(with_code).await.unwrap().state,
        VaultState::Unlocked
    );
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn a_session_the_server_ended_logs_out_and_removes_the_local_copy() {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    account
        .create_login(&LoginSpec {
            name: "Secret",
            password: Some("s"),
            ..LoginSpec::default()
        })
        .await;
    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);
    core.login(request(&account)).await.unwrap();

    account.deauthorize_sessions().await;
    assert!(matches!(core.sync().await, Err(Error::SessionExpired)));
    assert_eq!(core.status().state, VaultState::LoggedOut);
    assert!(!dir.path().join("vault.json").exists());
    assert!(!dir.path().join("account.json").exists());
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn an_unreachable_server_is_a_network_error() {
    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);
    let result = core
        .login(LoginRequest {
            // Nothing listens on port 9, the discard port.
            server: "http://127.0.0.1:9".into(),
            email: "nobody@example.com".into(),
            password: "x".to_owned().into(),
            allow_unencrypted: false,
            two_factor: None,
            device_verification_code: None,
        })
        .await;
    assert!(
        matches!(result, Err(Error::Network(_))),
        "{:?}",
        result.map(|s| s.state)
    );
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn files_on_disk_are_private_and_hold_no_plaintext() {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    account
        .create_login(&LoginSpec {
            name: "Plaintext canary name",
            username: Some("plaintext-canary-user"),
            password: Some("plaintext-canary-password"),
            ..LoginSpec::default()
        })
        .await;
    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);
    core.login(request(&account)).await.unwrap();

    for name in ["account.json", "vault.json", "device-id"] {
        let file = dir.path().join(name);
        let contents = std::fs::read_to_string(&file).unwrap();
        assert!(
            !contents.contains("plaintext-canary"),
            "{name} holds plaintext"
        );
        assert!(
            !contents.contains("Plaintext canary"),
            "{name} holds plaintext"
        );
        assert!(
            !contents.contains(&account.password),
            "{name} holds the master password"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{name} is readable by others");
        }
    }
}

/// The mailbox the test server delivers to, or `None` (with a note) when mail is not set up.
fn mailbox() -> Option<&'static Mailbox> {
    let mailbox = Mailbox::shared();
    if mailbox.is_none() {
        eprintln!(
            "skipped: set {} to test email",
            nw_testkit::MAIL_PORT_VARIABLE
        );
    }
    mailbox
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn two_step_login_with_a_code_sent_by_email() {
    let Some(mailbox) = mailbox() else { return };
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    account.enable_email_two_factor(mailbox).await;
    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);

    match core.login(request(&account)).await {
        Err(Error::TwoFactorRequired(providers)) => {
            assert_eq!(providers, [TwoFactorProvider::Email]);
        }
        other => panic!(
            "expected a two-step login challenge, got {:?}",
            other.map(|s| s.state)
        ),
    }
    // Even as the account's only method, the code is sent when the client asks, not before.
    core.request_email_code(&account.server, &account.email, &account.password)
        .await
        .unwrap();
    let mut with_code = request(&account);
    with_code.two_factor = Some(TwoFactorAnswer {
        provider: TwoFactorProvider::Email,
        code: mailbox.next_code(&account.email),
    });
    assert_eq!(
        core.login(with_code).await.unwrap().state,
        VaultState::Unlocked
    );
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn an_email_code_can_be_asked_for_when_email_is_one_of_several_methods() {
    let Some(mailbox) = mailbox() else { return };
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    account.enable_email_two_factor(mailbox).await;
    account.enable_authenticator().await;
    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);

    match core.login(request(&account)).await {
        Err(Error::TwoFactorRequired(providers)) => assert_eq!(
            providers,
            [TwoFactorProvider::Authenticator, TwoFactorProvider::Email]
        ),
        other => panic!(
            "expected a two-step login challenge, got {:?}",
            other.map(|s| s.state)
        ),
    }
    core.request_email_code(&account.server, &account.email, &account.password)
        .await
        .unwrap();
    let mut with_code = request(&account);
    with_code.two_factor = Some(TwoFactorAnswer {
        provider: TwoFactorProvider::Email,
        code: mailbox.next_code(&account.email),
    });
    assert_eq!(
        core.login(with_code).await.unwrap().state,
        VaultState::Unlocked
    );
}

fn field(name: &str, value: &str, hidden: Option<bool>) -> FieldInput {
    FieldInput {
        name: name.into(),
        value: value.into(),
        hidden,
        ..FieldInput::default()
    }
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn a_part_is_read_back_under_every_name_it_can_be_set_by() {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);
    core.login(request(&account)).await.unwrap();

    for (kind, name) in [(ItemKind::Card, "A card"), (ItemKind::Identity, "Someone")] {
        let parts: Vec<Property> = Property::ALL
            .into_iter()
            .filter(|part| part.kind() == kind)
            .collect();
        let value = |part: &Property| format!("the {}", part.name());
        let mut new = NewItem::named(kind, name);
        new.properties = parts.iter().map(|part| (*part, value(part))).collect();
        core.create_item(new).await.unwrap();

        // Includes names shared with logins ("code" and "username"), which resolve to card
        // and identity fields on those item types.
        let item = core.get(&query(name)).unwrap();
        for part in &parts {
            for typed in part.names() {
                assert_eq!(
                    item.field(&FieldSelector::parse(typed), NOW).unwrap(),
                    value(part),
                    "{typed}"
                );
            }
        }
    }
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn an_item_can_be_created_changed_trashed_restored_and_deleted() {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    account.create_folder("Work").await;
    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);
    core.login(request(&account)).await.unwrap();

    let created = core
        .create_login(NewLogin {
            name: "New site".into(),
            username: Some("me@example.com".into()),
            password: Some("first password".into()),
            totp: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into()),
            uris: vec!["https://new.example/login".into()],
            notes: Some("a note".into()),
            folder: Some("Work".into()),
            favorite: true,
            fields: vec![
                field("PIN", "1234", Some(true)),
                field("Plan", "free", None),
            ],
        })
        .await
        .unwrap();
    assert_eq!(created.name, "New site");
    assert_eq!(created.folder.as_deref(), Some("Work"));
    // Server reports a version supporting per-item keys, so new items get a per-item key.
    assert!(
        account.item(&created.id).await["key"]
            .as_str()
            .is_some_and(|key| !key.is_empty()),
        "new item should have a per-item key"
    );
    assert_eq!(created.uris, ["https://new.example/login"]);
    assert!(created.favorite);

    let item = core.get(&query("New site")).unwrap();
    assert_eq!(
        item.field(&FieldSelector::Password, NOW).unwrap(),
        "first password"
    );
    assert_eq!(item.field(&FieldSelector::Totp, NOW).unwrap().len(), 6);
    assert_eq!(item.notes.as_deref(), Some("a note"));
    assert_eq!(item.fields[0].kind, FieldKind::Hidden);
    assert_eq!(item.fields[1].kind, FieldKind::Text);

    let changed = core
        .edit(
            &query("New site"),
            vec![
                Change::Name("Renamed site".into()),
                Change::Password(Some("second password".into())),
                Change::RemoveUri("https://new.example/login".into()),
                Change::AddUri("https://other.example".into()),
                Change::Folder(None),
                Change::Notes(None),
                Change::SetField(field("PIN", "9999", None)),
                Change::RemoveField("Plan".into()),
                Change::Favorite(false),
            ],
        )
        .await
        .unwrap();
    assert_eq!(changed.id, created.id);
    assert_eq!(changed.name, "Renamed site");
    assert_eq!(changed.folder, None);

    // A second installation, which has never seen the item, reads the same thing from the
    // server: the change is really there, not just in this process's memory.
    let other_dir = tempfile::tempdir().unwrap();
    let other = open(&other_dir);
    other.login(request(&account)).await.unwrap();
    for core in [&core, &other] {
        assert!(matches!(
            core.get(&query("New site")),
            Err(Error::NotFound(_))
        ));
        let item = core.get(&query("Renamed site")).unwrap();
        let login = item.login.as_ref().unwrap();
        assert_eq!(login.password.as_deref(), Some("second password"));
        assert_eq!(login.username.as_deref(), Some("me@example.com"));
        assert_eq!(login.uris, ["https://other.example"]);
        assert_eq!(item.notes, None);
        assert!(!item.favorite);
        assert_eq!(item.fields.len(), 1);
        assert_eq!(item.fields[0].value.as_deref(), Some("9999"));
        assert_eq!(
            item.fields[0].kind,
            FieldKind::Hidden,
            "an edit keeps a field concealed"
        );
    }
    // The old password is in the item's history on the server, and the change is dated.
    let stored = account.item(&created.id).await;
    assert_eq!(stored["passwordHistory"].as_array().unwrap().len(), 1);
    assert!(stored["login"]["passwordRevisionDate"].is_string());

    let in_trash = ItemQuery {
        in_trash: true,
        ..query("Renamed site")
    };
    assert!(core.trash(&query("Renamed site")).await.unwrap().trashed);
    assert!(matches!(
        core.get(&query("Renamed site")),
        Err(Error::NotFound(_))
    ));
    assert!(!core.restore(&in_trash).await.unwrap().trashed);
    assert_eq!(core.get(&query("Renamed site")).unwrap().id, created.id);

    core.delete(&query("Renamed site")).await.unwrap();
    assert!(matches!(
        core.get(&query("Renamed site")),
        Err(Error::NotFound(_))
    ));
    assert!(matches!(core.get(&in_trash), Err(Error::NotFound(_))));
    assert_eq!(core.status().items, Some(0));
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn an_edit_keeps_what_another_client_stored() {
    // Items created by other clients: one with a per-item key and one owned by an organization.
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    let keyed = account
        .create_login(&LoginSpec {
            name: "Keyed",
            username: Some("before"),
            password: Some("keyed password"),
            totp: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            uris: &["https://keyed.example"],
            notes: Some("keyed notes"),
            fields: &[("Hidden", "secret", true)],
            item_key: true,
            ..LoginSpec::default()
        })
        .await;
    let organization = account.create_organization("Acme").await;
    account
        .create_organization_login(
            &organization,
            &LoginSpec {
                name: "Shared",
                username: Some("team"),
                password: Some("shared password"),
                ..LoginSpec::default()
            },
        )
        .await;
    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);
    core.login(request(&account)).await.unwrap();

    let before = account.item(&keyed).await;
    core.edit(
        &query("Keyed"),
        vec![Change::Username(Some("after".into()))],
    )
    .await
    .unwrap();
    let after = account.item(&keyed).await;
    // Only the username's ciphertext differs; the rest is byte for byte what the other client
    // stored, including the item's own key.
    assert_ne!(after["login"]["username"], before["login"]["username"]);
    for path in [
        "/name",
        "/notes",
        "/key",
        "/login/password",
        "/login/totp",
        "/login/uris/0/uri",
        "/fields/0/name",
        "/fields/0/value",
    ] {
        assert_eq!(
            after.pointer(path),
            before.pointer(path),
            "{path} was altered"
        );
    }
    let item = core.get(&query("Keyed")).unwrap();
    assert_eq!(
        item.login.as_ref().unwrap().username.as_deref(),
        Some("after")
    );
    assert_eq!(
        item.field(&FieldSelector::Password, NOW).unwrap(),
        "keyed password"
    );
    assert_eq!(
        item.field(&FieldSelector::parse("Hidden"), NOW).unwrap(),
        "secret"
    );

    // Organization items are edited using the organization key and stay in the organization.
    core.edit(
        &query("Shared"),
        vec![Change::Password(Some("rotated".into()))],
    )
    .await
    .unwrap();
    let shared = core.get(&query("Shared")).unwrap();
    assert_eq!(shared.organization.as_deref(), Some("Acme"));
    assert_eq!(
        shared.field(&FieldSelector::Password, NOW).unwrap(),
        "rotated"
    );
    assert_eq!(shared.field(&FieldSelector::Username, NOW).unwrap(), "team");
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn changes_that_cannot_be_made_are_refused_before_anything_is_sent() {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    account
        .create_item(json!({
            "type": 2, "name": "A note", "notes": "text", "favorite": false, "reprompt": 0,
            "secureNote": { "type": 0 },
        }))
        .await;
    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);
    core.login(request(&account)).await.unwrap();

    let new = |name: &str, folder: Option<&str>| NewLogin {
        name: name.into(),
        folder: folder.map(str::to_owned),
        ..NewLogin::default()
    };
    assert!(matches!(
        core.create_login(new("  ", None)).await,
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        core.create_login(new("X", Some("No such folder"))).await,
        Err(Error::NotFound(_))
    ));
    assert!(matches!(
        core.edit(&query("No such item"), vec![Change::Favorite(true)])
            .await,
        Err(Error::NotFound(_))
    ));
    assert!(matches!(
        core.edit(&query("A note"), vec![]).await,
        Err(Error::InvalidInput(_))
    ));
    // A note has no password to set.
    assert!(matches!(
        core.edit(&query("A note"), vec![Change::Password(Some("x".into()))])
            .await,
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        core.edit(&query("A note"), vec![Change::RemoveField("Nope".into())])
            .await,
        Err(Error::NoSuchField(_))
    ));
    // Nothing above changed the vault.
    assert_eq!(core.sync().await.unwrap().items, Some(1));
    assert_eq!(
        core.get(&query("A note")).unwrap().notes.as_deref(),
        Some("text")
    );

    // A locked vault cannot be changed.
    core.lock();
    assert!(matches!(
        core.create_login(new("X", None)).await,
        Err(Error::Locked)
    ));
    assert!(matches!(
        core.trash(&query("A note")).await,
        Err(Error::Locked)
    ));
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn attachments_are_listed_downloaded_and_decrypted() {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    let item_id = account
        .create_login(&LoginSpec {
            name: "With files",
            password: Some("p"),
            ..LoginSpec::default()
        })
        .await;
    // Not text, and longer than one cipher block, so that a wrong key or a wrong framing shows.
    let contents: Vec<u8> = (0..5000u32).map(|n| (n * 7 % 251) as u8).collect();
    let attachment_id = account.attach(&item_id, "report.bin", &contents).await;
    account
        .attach(&item_id, "../escape.txt", b"contained")
        .await;

    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);
    core.login(request(&account)).await.unwrap();

    let item = core.get(&query("With files")).unwrap();
    let names: Vec<&str> = item
        .attachments
        .iter()
        .map(|file| file.file_name.as_str())
        .collect();
    assert_eq!(names, ["report.bin", "../escape.txt"]);
    assert_eq!(item.attachments[0].id, attachment_id);
    assert!(
        item.attachments[0].size.unwrap() > 5000,
        "the size is of the encrypted file"
    );

    let downloads = tempfile::tempdir().unwrap();
    // Into a directory, under its own name; by name and by id.
    let saved = core
        .save_attachment(&query("With files"), "report.bin", downloads.path(), false)
        .await
        .unwrap();
    assert_eq!(saved.bytes, 5000);
    assert_eq!(
        std::fs::read(downloads.path().join("report.bin")).unwrap(),
        contents
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&saved.path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    // An existing file is not replaced unless asked.
    let again = core
        .save_attachment(
            &query("With files"),
            &attachment_id,
            downloads.path(),
            false,
        )
        .await;
    assert!(
        matches!(again, Err(Error::InvalidInput(message)) if message.contains("already exists"))
    );
    core.save_attachment(&query("With files"), &attachment_id, downloads.path(), true)
        .await
        .unwrap();
    // To a named file.
    let named = downloads.path().join("copy.bin");
    core.save_attachment(&query("With files"), "report.bin", &named, false)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&named).unwrap(), contents);

    // A name that tries to climb out of the directory is reduced to its last part.
    let inner = downloads.path().join("inner");
    std::fs::create_dir(&inner).unwrap();
    let saved = core
        .save_attachment(&query("With files"), "../escape.txt", &inner, false)
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(inner.join("escape.txt")).unwrap(),
        b"contained"
    );
    assert!(
        !downloads.path().join("escape.txt").exists(),
        "{}",
        saved.path
    );

    assert!(matches!(
        core.save_attachment(&query("With files"), "nothing.txt", downloads.path(), false)
            .await,
        Err(Error::NoSuchField(_))
    ));
}

// ---------------------------------------------------------------------------------------------
// Presentation layer tests, driven the way a desktop client drives `App`
// ---------------------------------------------------------------------------------------------

mod shell {
    use std::{sync::Arc, time::Duration};

    use nw_core::{App, Core, View};
    use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

    /// Minimal test harness wrapping `App` and receiving view-change notifications.
    pub struct Shell {
        pub app: Arc<App>,
        changes: UnboundedReceiver<()>,
    }

    impl Shell {
        pub fn new(core: Arc<Core>) -> Self {
            let (changed, changes) = unbounded_channel();
            let app = App::new(core, tokio::runtime::Handle::current(), move || {
                let _ = changed.send(());
            });
            Self { app, changes }
        }

        /// Waits for view-change callbacks until `wanted` returns true.
        pub async fn until(&mut self, what: &str, wanted: impl Fn(&View) -> bool) -> Arc<View> {
            loop {
                let view = self.app.view();
                if wanted(&view) {
                    return view;
                }
                tokio::time::timeout(Duration::from_secs(20), self.changes.recv())
                    .await
                    .unwrap_or_else(|_| panic!("timed out waiting for view ({what}): {view:#?}"));
            }
        }
    }
}

use nw_core::{Activity, Challenge, ErrorCode, FieldRole, Screen};
use shell::Shell;

fn settled(view: &nw_core::View, screen: Screen) -> bool {
    view.screen == screen && view.activity == Activity::Idle
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn a_shell_logs_in_searches_and_looks_at_an_item() {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    account
        .create_login(&LoginSpec {
            name: "GitHub",
            username: Some("octocat"),
            password: Some("hunter2"),
            totp: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            uris: &["https://github.com/login"],
            fields: &[("PIN", "1234", true)],
            ..LoginSpec::default()
        })
        .await;
    account
        .create_login(&LoginSpec {
            name: "Bank",
            username: Some("me"),
            ..LoginSpec::default()
        })
        .await;
    let gone = account
        .create_login(&LoginSpec {
            name: "Old",
            password: Some("x"),
            ..LoginSpec::default()
        })
        .await;
    account.trash(&gone).await;

    let dir = tempfile::tempdir().unwrap();
    let core = std::sync::Arc::new(open(&dir));
    let mut shell = Shell::new(core.clone());
    let view = shell.app.view();
    assert_eq!(view.screen, Screen::LoggedOut);
    assert!(view.account.is_none() && view.items.is_empty());

    // Commands return immediately; progress and results arrive via view snapshots.
    shell
        .app
        .login(&account.server, &account.email, &account.password, true);
    assert_eq!(shell.app.view().activity, Activity::LoggingIn);
    let view = shell
        .until("the unlocked vault", |view| settled(view, Screen::Unlocked))
        .await;
    assert_eq!(view.account.as_ref().unwrap().email, account.email);
    assert!(view.problem.is_none() && view.challenge.is_none() && view.last_sync.is_some());
    let names: Vec<&str> = view.items.iter().map(|row| row.name.as_str()).collect();
    assert_eq!(names, ["Bank", "GitHub"], "sorted, and without the trash");
    assert_eq!(view.items[1].subtitle, "octocat");

    // Searching narrows the list, by name, username or address.
    let listed = view.items_revision;
    shell.app.set_search("github.com");
    let view = shell.app.view();
    assert_eq!(view.items.len(), 1);
    assert!(view.items_revision > listed);
    shell.app.set_search("nothing matches this");
    assert!(shell.app.view().items.is_empty());
    shell.app.set_search("");
    assert_eq!(shell.app.view().items.len(), 2);

    // Selecting an item shows its fields, without the secrets.
    let id = view.items[0].id.clone();
    shell.app.select(Some(&id));
    let view = shell.app.view();
    let detail = view.detail.as_ref().expect("a selected item");
    assert_eq!(detail.name, "GitHub");
    let roles: Vec<FieldRole> = detail.fields.iter().map(|field| field.role).collect();
    assert_eq!(
        roles,
        [
            FieldRole::Username,
            FieldRole::Password,
            FieldRole::Totp,
            FieldRole::Uri,
            FieldRole::Custom
        ]
    );
    assert!(
        !format!("{view:?}").contains("hunter2"),
        "a view never holds a secret"
    );

    // The secrets come one at a time, when asked for.
    assert_eq!(shell.app.reveal(&id, 1).unwrap(), "hunter2");
    assert_eq!(shell.app.reveal(&id, 4).unwrap(), "1234");
    let code = shell.app.totp(&id).unwrap();
    assert_eq!(code.code.len(), 6);
    assert!((1..=30).contains(&code.seconds_left));

    // Polling TOTP codes while an item is open must not reset the auto-lock timer;
    // explicitly revealing a secret does.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let before = core.locks_in().expect("an unlocked vault locks itself");
    shell.app.totp(&id).unwrap();
    assert!(
        core.locks_in().unwrap() <= before,
        "reading a TOTP code should not reset the auto-lock timer"
    );
    shell.app.reveal(&id, 1).unwrap();
    assert!(
        core.locks_in().unwrap() > before,
        "revealing a secret should reset the auto-lock timer"
    );
    assert_eq!(
        shell.app.reveal(&id, 2).unwrap().len(),
        6,
        "an authenticator field reveals a code"
    );
    assert!(shell.app.reveal(&id, 99).is_err());

    let shown = shell.app.view().detail_revision;
    shell.app.select(None);
    let view = shell.app.view();
    assert!(view.detail.is_none() && view.detail_revision > shown);

    shell.app.logout();
    shell.app.answer_confirm(true);
    let view = shell.app.view();
    assert_eq!(view.screen, Screen::LoggedOut);
    assert!(view.account.is_none() && view.items.is_empty());
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn a_shell_shows_a_wrong_password_and_follows_changes_made_elsewhere() {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    account
        .create_login(&LoginSpec {
            name: "First",
            password: Some("1"),
            ..LoginSpec::default()
        })
        .await;
    let dir = tempfile::tempdir().unwrap();
    let core = std::sync::Arc::new(open(&dir));
    let mut shell = Shell::new(core.clone());
    shell
        .app
        .login(&account.server, &account.email, &account.password, true);
    let view = shell
        .until("the unlocked vault", |view| settled(view, Screen::Unlocked))
        .await;
    let id = view.items[0].id.clone();
    shell.app.select(Some(&id));

    // Locking closes the list and the detail, and nothing can be revealed.
    shell.app.lock();
    let view = shell
        .until("the lock screen", |view| settled(view, Screen::Locked))
        .await;
    assert!(view.items.is_empty() && view.detail.is_none());
    assert!(view.account.is_some(), "still logged in");
    assert!(matches!(shell.app.reveal(&id, 0), Err(Error::Locked)));

    // A wrong password is a problem to show, on the same screen.
    shell.app.unlock("not the password");
    let view = shell
        .until("the wrong-password problem", |view| {
            view.problem.is_some() && view.activity == Activity::Idle
        })
        .await;
    assert_eq!(view.screen, Screen::Locked);
    assert_eq!(
        view.problem.as_ref().unwrap().code,
        ErrorCode::WrongPassword
    );
    // The next command clears it.
    shell.app.unlock(&account.password);
    let view = shell
        .until("the unlocked vault", |view| settled(view, Screen::Unlocked))
        .await;
    assert!(view.problem.is_none());

    // The same core can be driven from elsewhere, as the agent does for the command line. The
    // shell is told and its view follows, without having issued any command itself.
    core.lock();
    shell
        .until("the lock made elsewhere", |view| {
            view.screen == Screen::Locked
        })
        .await;
    core.unlock(&account.password).await.unwrap();
    shell
        .until("the unlock made elsewhere", |view| {
            view.screen == Screen::Unlocked
        })
        .await;
    account
        .create_login(&LoginSpec {
            name: "Second",
            password: Some("2"),
            ..LoginSpec::default()
        })
        .await;
    core.sync().await.unwrap();
    let view = shell
        .until("the item synced elsewhere", |view| view.items.len() == 2)
        .await;
    assert_eq!(view.items[1].name, "Second");
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn a_shell_is_asked_for_a_two_step_code_and_can_try_again() {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    let key = account.enable_authenticator().await;
    let dir = tempfile::tempdir().unwrap();
    let mut shell = Shell::new(std::sync::Arc::new(open(&dir)));

    // Nothing is waiting for a code yet, so answering is a problem, not a crash.
    shell
        .app
        .answer_two_factor(TwoFactorProvider::Authenticator, "123456");
    assert_eq!(
        shell.app.view().problem.as_ref().unwrap().code,
        ErrorCode::InvalidInput
    );

    shell
        .app
        .login(&account.server, &account.email, &account.password, true);
    let view = shell
        .until("the two-step challenge", |view| {
            view.challenge.is_some() && view.activity == Activity::Idle
        })
        .await;
    assert_eq!(view.screen, Screen::LoggedOut);
    assert_eq!(
        view.challenge,
        Some(Challenge::TwoFactor(vec![TwoFactorProvider::Authenticator]))
    );
    assert!(
        view.problem.is_none(),
        "being asked for a code is not a failure"
    );

    // A wrong code is a problem, and the challenge stays so the user can try again without
    // typing the password a second time.
    shell
        .app
        .answer_two_factor(TwoFactorProvider::Authenticator, "000000");
    let view = shell
        .until("the wrong-code problem", |view| {
            view.problem.is_some() && view.activity == Activity::Idle
        })
        .await;
    assert!(view.challenge.is_some());
    assert_eq!(view.screen, Screen::LoggedOut);
    assert_eq!(
        view.problem.as_ref().map(|problem| problem.code),
        Some(ErrorCode::InvalidCode),
        "{:?}",
        view.problem
    );

    shell.app.answer_two_factor(
        TwoFactorProvider::Authenticator,
        &next_authenticator_code(&key),
    );
    let view = shell
        .until("the unlocked vault", |view| settled(view, Screen::Unlocked))
        .await;
    assert!(view.challenge.is_none() && view.problem.is_none());

    // And a login that is waiting can be abandoned.
    shell.app.logout();
    shell.app.answer_confirm(true);
    shell
        .app
        .login(&account.server, &account.email, &account.password, true);
    shell
        .until("the challenge again", |view| view.challenge.is_some())
        .await;
    shell.app.cancel_login();
    assert!(shell.app.view().challenge.is_none());
}

/// Verifies saving `apptitle://` window associations on the server when selecting a login for
/// auto-type, including deferring the save until after master password reprompt.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs NW_TEST_SERVER"]
async fn a_login_is_remembered_for_the_window_it_was_chosen_for() {
    use std::sync::Arc;

    use nw_core::{App, Setting, TypeTarget, TypingStage};

    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    let plain = account
        .create_login(&LoginSpec {
            name: "Plain",
            username: Some("plain"),
            password: Some("plain-password"),
            uris: &["https://plain.example"],
            ..LoginSpec::default()
        })
        .await;
    let keyed = account
        .create_login(&LoginSpec {
            name: "Keyed",
            username: Some("keyed"),
            password: Some("keyed-password"),
            item_key: true,
            reprompt: true,
            ..LoginSpec::default()
        })
        .await;
    let dir = tempfile::tempdir().unwrap();
    let core = Arc::new(open(&dir));
    core.login(request(&account)).await.unwrap();
    let app = App::new(core.clone(), tokio::runtime::Handle::current(), || {});
    app.set_setting(Setting::Autotype, 1);
    // Auto-Type is already on by default on Windows, where its shortcut is not.
    app.set_setting(Setting::AutotypeByShortcut, 1);
    let window = |title: &str| TypeTarget {
        title: title.to_owned(),
        program: Some(r"C:\Tools\tool.exe".into()),
        reachable: true,
    };
    let typing = |app: &App| app.view().typing.clone();
    let stage = |app: &App| typing(app).map(|it| it.stage);
    let addresses = |id: &str| core.peek_item(id).unwrap().login.unwrap().uris;

    // Search for a login, select it, and remember it using the suggested window title words.
    let request_id = app.type_into(window("report.txt - Plain Tool"));
    assert_eq!(stage(&app), Some(TypingStage::Choose));
    assert_eq!(
        typing(&app).unwrap().remember.as_deref(),
        Some("Plain Tool")
    );
    app.typing_search("plain");
    app.typing_choose(&plain, Some("Plain Tool"));
    assert_eq!(stage(&app), Some(TypingStage::Fields));
    eventually("window association saved", || {
        typing(&app).is_some_and(|it| it.remembered.is_some() || it.remember_problem.is_some())
    })
    .await;
    let view = typing(&app).unwrap();
    assert_eq!(view.remember_problem, None);
    assert_eq!(view.remembered.as_deref(), Some("Plain Tool"));
    assert_eq!(
        addresses(&plain),
        ["https://plain.example", "apptitle://Plain Tool"]
    );
    // Persisted on the server so other devices see it too.
    assert_eq!(
        account.item(&plain).await["login"]["uris"]
            .as_array()
            .map(Vec::len),
        Some(2)
    );
    assert_eq!(
        app.take_typing(request_id, 0)
            .as_deref()
            .map(String::as_str),
        Some("plain")
    );
    // Pressing the shortcut again dismisses the overlay; the next invocation auto-selects it.
    assert_eq!(app.type_into(window("report.txt - Plain Tool")), 0);
    let request_id = app.type_into(window("other.txt - plain tool"));
    assert_eq!(stage(&app), Some(TypingStage::Fields));
    assert_eq!(typing(&app).unwrap().login.as_deref(), Some("Plain"));
    assert_eq!(
        app.take_typing(request_id, 1)
            .as_deref()
            .map(String::as_str),
        Some("plain-password")
    );
    app.typing_cancel();
    // Matches windows containing the remembered title words in any position.
    app.type_into(window("Plain Tool - Setup"));
    assert_eq!(stage(&app), Some(TypingStage::Fields));
    app.typing_cancel();

    // Keyed login with master password reprompt: association is saved only after verification.
    app.type_into(window("Keyed Console"));
    assert_eq!(
        typing(&app).unwrap().remember.as_deref(),
        Some("Keyed Console")
    );
    app.typing_search("keyed");
    app.typing_choose(&keyed, Some("keyed console"));
    assert_eq!(stage(&app), Some(TypingStage::Password));
    assert!(
        addresses(&keyed).is_empty(),
        "item should not be modified before master password verification"
    );
    app.typing_password(&account.password);
    eventually("advance to Fields stage", || {
        stage(&app) == Some(TypingStage::Fields)
    })
    .await;
    eventually("window association saved", || {
        typing(&app).is_some_and(|it| it.remembered.is_some() || it.remember_problem.is_some())
    })
    .await;
    assert_eq!(typing(&app).unwrap().remember_problem, None);
    assert_eq!(addresses(&keyed), ["apptitle://keyed console"]);
    app.typing_cancel();
    // Next invocation matches automatically and still prompts for the master password.
    app.type_into(window("Keyed Console - Session 2"));
    assert_eq!(stage(&app), Some(TypingStage::Password));
    assert_eq!(typing(&app).unwrap().login.as_deref(), Some("Keyed"));
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn a_login_typed_in_a_browser_is_kept_and_then_brought_up_to_date() {
    use std::sync::Arc;

    use nw_core::{App, HeldField, PageField, SaveKind, Setting};

    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    let dir = tempfile::tempdir().unwrap();
    let core = Arc::new(open(&dir));
    core.login(request(&account)).await.unwrap();
    let app = App::new(core.clone(), tokio::runtime::Handle::current(), || {});
    app.set_setting(Setting::Browser, 1);
    const PAGE: &str = "https://www.typed.example/login?next=%2Fhome";
    let fields = |username: &str, password: &str| {
        let field = |field, kind: &str, value: &str| HeldField {
            field: PageField {
                field,
                kind: kind.to_owned(),
                form: Some(0),
                shown: true,
                editable: true,
                ..PageField::default()
            },
            value: value.to_owned(),
        };
        vec![field(0, "email", username), field(1, "password", password)]
    };
    let login = |name: &str| core.get(&query(name)).unwrap().login.unwrap();

    // New login submitted in a browser is offered and saved with the site name and origin URL.
    assert!(
        core.browser_typed(3, PAGE, &fields("somebody", "first password"))
            .unwrap()
    );
    core.browser_landed(3, false).unwrap();
    eventually("save offer appears", || app.view().save.is_some()).await;
    let offered = app.view().save.clone().unwrap();
    assert_eq!(
        (
            offered.kind,
            offered.site.as_str(),
            offered.username.as_deref()
        ),
        (SaveKind::New, "typed.example", Some("somebody"))
    );
    app.save_typed(offered.offer, None);
    eventually("new login saved", || app.view().save.is_none()).await;
    let kept = login("typed.example");
    assert_eq!(kept.username.as_deref(), Some("somebody"));
    assert_eq!(kept.password.as_deref(), Some("first password"));
    assert_eq!(
        kept.uris
            .iter()
            .map(|uri| uri.to_string())
            .collect::<Vec<_>>(),
        ["https://www.typed.example"]
    );
    // Persisted on the server.
    let id = core.get(&query("typed.example")).unwrap().id;
    assert_eq!(account.item(&id).await["id"], id.as_str());

    // Submitting the same credentials again produces no save offer.
    assert!(
        core.browser_typed(3, PAGE, &fields("somebody", "first password"))
            .unwrap()
    );
    core.browser_landed(3, false).unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(app.view().save.is_none());
    // Submitting a new password offers to update the existing login and preserves password history.
    assert!(
        core.browser_typed(3, PAGE, &fields("Somebody", "second password"))
            .unwrap()
    );
    core.browser_landed(3, false).unwrap();
    eventually("update offer appears", || app.view().save.is_some()).await;
    let offered = app.view().save.clone().unwrap();
    assert_eq!(
        (offered.kind, offered.login.as_deref()),
        (SaveKind::Update, Some("typed.example"))
    );
    app.save_typed(offered.offer, None);
    eventually("existing login updated", || app.view().save.is_none()).await;
    let item = core.get(&query("typed.example")).unwrap();
    assert_eq!(
        item.id, id,
        "updates existing login rather than creating a duplicate"
    );
    assert_eq!(
        item.login.as_ref().unwrap().password.as_deref(),
        Some("second password")
    );
    assert_eq!(
        item.password_history
            .iter()
            .map(|past| past.password.as_str())
            .collect::<Vec<_>>(),
        ["first password"]
    );
    assert_eq!(core.list().unwrap().len(), 1);

    // Updating a login with master password reprompt enabled requires the correct master password.
    core.edit(&query("typed.example"), vec![Change::Reprompt(true)])
        .await
        .unwrap();
    assert!(
        core.browser_typed(3, PAGE, &fields("somebody", "third password"))
            .unwrap()
    );
    core.browser_landed(3, false).unwrap();
    eventually("reprompted update offer appears", || {
        app.view().save.is_some()
    })
    .await;
    let offered = app.view().save.clone().unwrap();
    assert_eq!(
        (offered.kind, offered.asks_password),
        (SaveKind::Update, true)
    );
    for (given, why) in [
        (None, ErrorCode::PasswordRequired),
        (Some("not the master password"), ErrorCode::WrongPassword),
    ] {
        app.save_typed(offered.offer, given);
        eventually("update rejected", || {
            app.view()
                .save
                .as_ref()
                .is_some_and(|offer| !offer.saving && offer.problem.is_some())
        })
        .await;
        let standing = app.view().save.clone().unwrap();
        assert_eq!(standing.problem.unwrap().code, why);
        assert_eq!(
            login("typed.example").password.as_deref(),
            Some("second password")
        );
    }
    app.save_typed(offered.offer, Some(&account.password));
    eventually("reprompted login updated", || app.view().save.is_none()).await;
    let item = core.get(&query("typed.example")).unwrap();
    assert!(item.reprompt, "reprompt remains enabled");
    assert_eq!(
        item.login.as_ref().unwrap().password.as_deref(),
        Some("third password")
    );
    assert_eq!(
        item.password_history
            .iter()
            .map(|past| past.password.as_str())
            .collect::<Vec<_>>(),
        ["second password", "first password"]
    );
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn a_passkey_is_made_kept_and_signs_in_as_a_website_can_check() {
    use nw_core::{NewPasskey, PagePasskeyCreate, PagePasskeyGet, PasskeyAsked};
    use nw_testkit::passkey::{
        ForeignPasskey, base64url, from_base64url, passkey_signed, passkey_signed_hash,
        read_attestation,
    };
    use sha2::{Digest, Sha256};

    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    // A login another client made, with a key of its own and no passkey yet.
    let plain = account
        .create_login(&LoginSpec {
            name: "Plain",
            username: Some("plain"),
            password: Some("plain password"),
            uris: &["https://plain.example"],
            item_key: true,
            ..LoginSpec::default()
        })
        .await;
    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);
    core.login(request(&account)).await.unwrap();

    // A website asks for a passkey, and it goes into a login of its own.
    let hash = [0x5a_u8; 32];
    let new = NewPasskey {
        rp_id: "example.com".into(),
        rp_name: Some("Example".into()),
        user_handle: base64url(b"user-1"),
        user_name: "me@example.com".into(),
        user_display_name: Some("Me".into()),
        client_data_hash: base64url(&hash),
        algorithms: vec![-257, -7],
        excluded: Vec::new(),
        home: None,
    };
    let created = core.passkey_create(&new, None).await.unwrap();
    assert_eq!(created.algorithm, -7);
    // What the website keeps of it: no attestation, the website's own ID, the user present
    // and verified, the passkey backed up, and a P-256 key for ES256.
    let registered = read_attestation(&from_base64url(&created.attestation_object));
    assert_eq!(registered.format, "none");
    assert_eq!(
        registered.rp_id_hash[..],
        Sha256::digest(b"example.com")[..]
    );
    assert_eq!(registered.flags, 0x01 | 0x04 | 0x08 | 0x10 | 0x40);
    assert_eq!(registered.counter, 0);
    assert_eq!(registered.algorithm, -7);
    assert_eq!(registered.credential_id.len(), 16);
    assert_eq!(
        registered.credential_id,
        from_base64url(&created.credential_id)
    );
    assert_eq!(
        registered.authenticator_data,
        from_base64url(&created.authenticator_data)
    );
    assert_eq!(
        uuid::Uuid::from_bytes(registered.aaguid).to_string(),
        "900082d3-90b2-4022-b882-6eff1b7603e5"
    );
    // The public key document a browser gives a page ends with the same point.
    assert!(from_base64url(&created.public_key).ends_with(&registered.public_key));

    // The login made for it is named after the website and is for its address.
    let item = core.peek_item(&created.id).unwrap();
    assert_eq!(item.name, "Example");
    let login = item.login.as_ref().unwrap();
    assert_eq!(login.username.as_deref(), Some("me@example.com"));
    assert_eq!(login.uris, ["https://example.com"]);
    assert!(login.password.is_none());
    let passkey = &login.passkeys[0];
    assert_eq!(passkey.credential_id, created.credential_id);
    assert_eq!(passkey.rp_id, "example.com");
    assert_eq!(passkey.rp_name.as_deref(), Some("Example"));
    assert_eq!(passkey.user_handle, Some(base64url(b"user-1")));
    assert_eq!(passkey.user_name.as_deref(), Some("me@example.com"));
    assert_eq!(passkey.user_display_name.as_deref(), Some("Me"));
    assert!(passkey.discoverable && passkey.counter == 0);
    assert!(passkey.created.is_some());
    // On the server it is what Bitwarden's clients store: every member encrypted text but the
    // date, under the item's own key.
    let stored = account.item(&created.id).await;
    assert!(
        stored["key"]
            .as_str()
            .is_some_and(|key| key.starts_with("2."))
    );
    let kept = stored["login"]["fido2Credentials"][0].as_object().unwrap();
    for (name, value) in kept {
        if name == "creationDate" {
            assert!(value.as_str().is_some_and(|date| date.ends_with('Z')));
        } else {
            assert!(
                value.as_str().is_some_and(|text| text.starts_with("2.")),
                "{name} is not encrypted: {value}"
            );
        }
    }
    for name in [
        "credentialId",
        "keyType",
        "keyAlgorithm",
        "keyCurve",
        "keyValue",
        "rpId",
        "rpName",
        "userHandle",
        "userName",
        "userDisplayName",
        "counter",
        "discoverable",
        "creationDate",
    ] {
        assert!(kept.contains_key(name), "{name} is missing");
    }

    // It is offered for its website and signs what the website can check with the key it kept.
    let offered = core.passkey_candidates("example.com", &[]).unwrap();
    assert_eq!(offered.len(), 1);
    assert_eq!(offered[0].id, created.id);
    assert_eq!(offered[0].user_name.as_deref(), Some("me@example.com"));
    let asked = |rp_id: &str, credential_id: &str| PasskeyAsked {
        rp_id: rp_id.to_owned(),
        credential_id: credential_id.to_owned(),
        client_data_hash: base64url(&hash),
    };
    let signed = core
        .passkey_assert(&asked("example.com", &created.credential_id), None)
        .await
        .unwrap();
    let data = from_base64url(&signed.authenticator_data);
    assert_eq!(data[..32], Sha256::digest(b"example.com")[..]);
    assert_eq!(data[32], 0x01 | 0x04 | 0x08 | 0x10);
    assert_eq!(data[33..], [0; 4]);
    assert!(passkey_signed_hash(
        &registered.public_key,
        &data,
        &hash,
        &from_base64url(&signed.signature)
    ));
    assert_eq!(signed.user_handle, Some(base64url(b"user-1")));

    // The website says the account has this passkey already: no second one is made.
    let again = NewPasskey {
        excluded: vec![base64url(b"another"), created.credential_id.clone()],
        ..new.clone()
    };
    assert!(matches!(
        core.passkey_create(&again, None).await,
        Err(Error::InvalidInput(said)) if said.contains("already has a passkey")
    ));
    assert_eq!(
        core.passkey_candidates("example.com", &[]).unwrap().len(),
        1
    );

    // A passkey for another website goes into the login chosen for it, which keeps everything
    // else it had, byte for byte.
    assert_eq!(
        core.passkey_homes("plain.example", "").unwrap()[0].id,
        plain
    );
    let before = account.item(&plain).await;
    let elsewhere = NewPasskey {
        rp_id: "plain.example".into(),
        rp_name: None,
        user_handle: base64url(b"user-2"),
        user_name: "plain".into(),
        user_display_name: None,
        home: Some(plain.clone()),
        ..new.clone()
    };
    let second = core.passkey_create(&elsewhere, None).await.unwrap();
    assert_eq!(second.id, plain);
    let after = account.item(&plain).await;
    for path in [
        "/name",
        "/key",
        "/login/username",
        "/login/password",
        "/login/uris/0/uri",
    ] {
        assert_eq!(
            after.pointer(path),
            before.pointer(path),
            "{path} was altered"
        );
    }
    assert!(before["login"]["fido2Credentials"].is_null());
    assert_eq!(
        after["login"]["fido2Credentials"].as_array().unwrap().len(),
        1
    );
    // A login keeps one: it is no longer somewhere a passkey could go, and takes no other.
    assert!(core.passkey_homes("plain.example", "").unwrap().is_empty());
    assert!(matches!(
        core.passkey_create(&elsewhere, None).await,
        Err(Error::InvalidInput(said)) if said.contains("already has a passkey")
    ));
    let registered_elsewhere = read_attestation(&from_base64url(&second.attestation_object));
    let signed = core
        .passkey_assert(&asked("plain.example", &second.credential_id), None)
        .await
        .unwrap();
    assert!(passkey_signed_hash(
        &registered_elsewhere.public_key,
        &from_base64url(&signed.authenticator_data),
        &hash,
        &from_base64url(&signed.signature)
    ));
    // Each passkey is for its own website only.
    assert!(matches!(
        core.passkey_assert(&asked("example.com", &second.credential_id), None)
            .await,
        Err(Error::NotFound(_))
    ));

    // Another device logged in to the account has the passkeys too, and its signature is as
    // good.
    let other_dir = tempfile::tempdir().unwrap();
    let other = open(&other_dir);
    other.login(request(&account)).await.unwrap();
    let signed = other
        .passkey_assert(&asked("example.com", &created.credential_id), None)
        .await
        .unwrap();
    assert!(passkey_signed_hash(
        &registered.public_key,
        &from_base64url(&signed.authenticator_data),
        &hash,
        &from_base64url(&signed.signature)
    ));

    // For a browser, the core is the WebAuthn client as well: it writes the client data from
    // the page's address, and the website checks the signature over it.
    let mut settings = core.settings();
    settings.browser = true;
    core.set_settings(settings).unwrap();
    const PAGE: &str = "https://app.site.example/account/security?tab=passkeys";
    let wanted = PagePasskeyCreate {
        rp_id: Some("site.example".into()),
        rp_name: Some("The Site".into()),
        user_handle: base64url(b"user-3"),
        user_name: "browser@site.example".into(),
        user_display_name: None,
        challenge: base64url(b"a registration challenge"),
        algorithms: vec![-7],
        excluded: Vec::new(),
    };
    assert!(
        core.browser_passkey_homes(PAGE, &wanted, "")
            .unwrap()
            .is_empty()
    );
    let made = core
        .browser_passkey_create(PAGE, &wanted, None)
        .await
        .unwrap();
    let client_data: serde_json::Value =
        serde_json::from_slice(&from_base64url(&made.client_data)).unwrap();
    assert_eq!(
        client_data,
        json!({
            "type": "webauthn.create",
            "challenge": base64url(b"a registration challenge"),
            "origin": "https://app.site.example",
            "crossOrigin": false,
        })
    );
    let in_browser = read_attestation(&from_base64url(&made.attestation_object));
    assert_eq!(
        in_browser.rp_id_hash[..],
        Sha256::digest(b"site.example")[..]
    );
    assert_eq!(
        in_browser.credential_id,
        from_base64url(&made.credential_id)
    );
    assert!(from_base64url(&made.public_key).ends_with(&in_browser.public_key));
    let saved = core.get(&query("The Site")).unwrap();
    assert_eq!(saved.login.as_ref().unwrap().uris, ["https://site.example"]);

    let sign_in = PagePasskeyGet {
        rp_id: Some("site.example".into()),
        challenge: base64url(b"a sign-in challenge"),
        allowed: Vec::new(),
    };
    let offered = core
        .browser_passkeys("https://www.site.example/login", &sign_in)
        .unwrap();
    assert_eq!(offered.len(), 1);
    assert_eq!(offered[0].name, "The Site");
    assert_eq!(offered[0].credential_id, made.credential_id);
    let signed = core
        .browser_passkey_get(
            "https://www.site.example/login",
            &sign_in,
            &made.credential_id,
        )
        .await
        .unwrap();
    let client_data = from_base64url(&signed.client_data);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&client_data).unwrap(),
        json!({
            "type": "webauthn.get",
            "challenge": base64url(b"a sign-in challenge"),
            "origin": "https://www.site.example",
            "crossOrigin": false,
        })
    );
    assert!(passkey_signed(
        &in_browser.public_key,
        &from_base64url(&signed.authenticator_data),
        &client_data,
        &from_base64url(&signed.signature)
    ));
    assert_eq!(signed.user_handle, Some(base64url(b"user-3")));
    // Another website's page is not given it, whatever it names.
    assert!(
        core.browser_passkey_get(
            "https://site.example.evil.example/",
            &sign_in,
            &made.credential_id
        )
        .await
        .is_err()
    );

    // A passkey another client stored, which counts its signatures: each sign-in saves the
    // next count on the server first, and signs it.
    let foreign = ForeignPasskey::generate();
    let counting = account
        .create_item(json!({
            "type": 1,
            "name": "Counting",
            "login": {
                "username": "counter",
                "fido2Credentials": [{
                    "credentialId": "0b0b0b0b-0b0b-4b0b-8b0b-0b0b0b0b0b0b",
                    "keyType": "public-key",
                    "keyAlgorithm": "ECDSA",
                    "keyCurve": "P-256",
                    "keyValue": foreign.stored(),
                    "rpId": "counting.example",
                    "userHandle": base64url(b"user-4"),
                    "userName": "counter",
                    "counter": "5",
                    "discoverable": "true",
                }],
            },
        }))
        .await;
    core.sync().await.unwrap();
    let counting_id = base64url(
        uuid::Uuid::parse_str("0b0b0b0b-0b0b-4b0b-8b0b-0b0b0b0b0b0b")
            .unwrap()
            .as_bytes(),
    );
    for expected in [6_u32, 7] {
        let signed = core
            .passkey_assert(&asked("counting.example", &counting_id), None)
            .await
            .unwrap();
        let data = from_base64url(&signed.authenticator_data);
        assert_eq!(data[33..], expected.to_be_bytes());
        assert!(passkey_signed_hash(
            &foreign.public_key(),
            &data,
            &hash,
            &from_base64url(&signed.signature)
        ));
        let kept = core.peek_item(&counting).unwrap().login.unwrap();
        assert_eq!(kept.passkeys[0].counter, expected);
        assert_eq!(kept.username.as_deref(), Some("counter"));
    }

    // Removed, a passkey no longer signs, and the rest of its login stays.
    core.edit(&query("Example"), vec![Change::RemovePasskey])
        .await
        .unwrap();
    let item = core.peek_item(&created.id).unwrap();
    let login = item.login.unwrap();
    assert!(login.passkeys.is_empty());
    assert_eq!(login.username.as_deref(), Some("me@example.com"));
    assert!(
        account.item(&created.id).await["login"]["fido2Credentials"]
            .as_array()
            .is_none_or(|passkeys| passkeys.is_empty())
    );
    assert!(
        core.passkey_candidates("example.com", &[])
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        core.passkey_assert(&asked("example.com", &created.credential_id), None)
            .await,
        Err(Error::NotFound(_))
    ));
    assert!(matches!(
        core.edit(&query("Example"), vec![Change::RemovePasskey])
            .await,
        Err(Error::NoSuchField(_))
    ));
    // It is somewhere a passkey could go again.
    assert_eq!(
        core.passkey_homes("example.com", "").unwrap()[0].id,
        created.id
    );
}
