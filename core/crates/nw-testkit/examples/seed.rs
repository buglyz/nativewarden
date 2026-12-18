//! Creates a throwaway account with sample items on a test server and prints its login
//! credentials as JSON. Useful for manual testing:
//!
//! ```sh
//! NW_TEST_SERVER=http://127.0.0.1:8181 cargo run -p nw-testkit --example seed
//! ```
//!
//! Flags:
//! - `--two-factor`: enables TOTP two-step login and includes a valid `code` in the JSON
//!   output (for UI test suites like macOS that don't generate TOTP codes themselves).
//! - `--guarded`: adds a `"Sealed"` login with master password reprompt enabled and one
//!   previous password in its history.
//! - `--passkey`: adds a `"Passkey"` login that holds a passkey for `passkeys.example`, stored
//!   as the official clients store one.

use nw_testkit::{
    LoginSpec, TestAccount, TestKdf,
    passkey::{ForeignPasskey, base64url},
};
use serde_json::json;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let server = nw_testkit::server().expect("set NW_TEST_SERVER to the test server URL");
    let account = TestAccount::register(&server, TestKdf::Pbkdf2).await;
    let folder = account.create_folder("Work").await;
    account
        .create_login(&LoginSpec {
            name: "GitHub",
            username: Some("octocat"),
            password: Some("correct horse battery staple"),
            totp: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            uris: &["https://github.com/login"],
            notes: Some("A sample login."),
            fields: &[("API key", "ghp_example", true)],
            folder_id: Some(&folder),
            item_key: true,
            reprompt: false,
            past_passwords: &[],
        })
        .await;
    account
        .create_login(&LoginSpec {
            name: "Example",
            username: Some("someone@example.com"),
            password: Some("hunter2"),
            uris: &["https://example.com"],
            ..LoginSpec::default()
        })
        .await;
    account
        .create_item(json!({
            "type": 2, "name": "Wifi", "notes": "The password is swordfish.", "favorite": false,
            "reprompt": 0, "secureNote": { "type": 0 },
        }))
        .await;

    if std::env::args().any(|argument| argument == "--guarded") {
        account
            .create_login(&LoginSpec {
                name: "Sealed",
                username: Some("keeper"),
                password: Some("under seal"),
                reprompt: true,
                past_passwords: &["under wraps"],
                ..LoginSpec::default()
            })
            .await;
    }

    if std::env::args().any(|argument| argument == "--passkey") {
        account
            .create_item(json!({
                "type": 1, "name": "Passkey", "favorite": false, "reprompt": 0,
                "login": {
                    "username": "someone@passkeys.example",
                    "password": "a password beside the passkey",
                    "uris": [{ "uri": "https://passkeys.example" }],
                    "fido2Credentials": [{
                        "credentialId": "a55e0000-0000-4000-8000-0000000000c1",
                        "keyType": "public-key",
                        "keyAlgorithm": "ECDSA",
                        "keyCurve": "P-256",
                        "keyValue": ForeignPasskey::generate().stored(),
                        "rpId": "passkeys.example",
                        "rpName": "Passkeys Example",
                        "userHandle": base64url(b"user-1"),
                        "userName": "someone@passkeys.example",
                        "counter": "0",
                        "discoverable": "true",
                    }],
                },
            }))
            .await;
    }

    let code = if std::env::args().any(|argument| argument == "--two-factor") {
        let key = account.enable_authenticator().await;
        Some(nw_testkit::next_authenticator_code(&key))
    } else {
        None
    };

    println!(
        "{}",
        json!({
            "server": account.server,
            "email": account.email,
            "password": account.password,
            "code": code,
        })
    );
}
