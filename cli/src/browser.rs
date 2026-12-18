//! Native messaging host for the NativeWarden browser extension.
//!
//! Browsers communicate with native applications by spawning the host binary and exchanging
//! length-prefixed JSON messages (a 4-byte native-endian length followed by UTF-8 JSON) over
//! stdin and stdout. `nw` acts as this host: it forwards requests to the running agent and never
//! spawns a new agent on its own.
//!
//! Supported requests:
//!
//! - `logins`: given a page URL, returns the vault state and (when unlocked) matching logins,
//!   plus an optional `at_once` login ID to auto-fill immediately. Immediate auto-fill is only
//!   allowed when triggered by the browser toolbar button or keyboard shortcut, not by a page.
//!   When `search` is provided, returns matching logins across the vault marked with whether
//!   they belong to the current page.
//! - `fill`: given a page URL, login ID, and page input fields, returns which values to fill
//!   into which fields. Filling a login that does not match the current page requires
//!   `elsewhere: true` (indicating explicit user confirmation).
//! - `open`: brings the NativeWarden desktop app to the foreground so the user can unlock the
//!   vault.
//! - `stands`: returns the vault state and the `browser_fills_at_once` setting for the
//!   extension's options page.
//! - `typed`: given a tab ID, page URL, and submitted form values, checks whether the app
//!   should watch for navigation to offer saving or updating a login. Never reveals whether the
//!   vault already contains the login.
//! - `landed`: given a tab ID and whether the resulting page still shows a password field,
//!   notifies the app whether a previously submitted login succeeded so it can prompt the user
//!   to save or update it.
//! - `passkeys`: given a page URL and what the page asked of `navigator.credentials.get`,
//!   returns the passkeys that can answer it. An empty list means the vault has none for the
//!   request, which the extension then leaves to the browser.
//! - `passkey_get`: given the same and the credential ID of the passkey the user chose, returns
//!   its signature and the client data the app wrote for the page.
//! - `passkey_homes`: given a page URL and what the page asked of
//!   `navigator.credentials.create`, returns the logins the new passkey could be kept in
//!   (matching the page, or matching `search` anywhere in the vault).
//! - `passkey_create`: given the same and the login the user chose (or none, for a new login),
//!   creates the passkey, saves it, and returns what the page registers.
//!
//! All matching, fill decisions, and browser-integration policy live in `nw-core`; this module
//! only translates native messaging frames to agent IPC requests. Protocol compatibility is
//! tracked independently by [`SPOKEN`], because the browser extension (from a browser store)
//! and the desktop app may be updated on different schedules.

use std::{
    io::{self, Read, Write},
    process::ExitCode,
};

use nw_agent::{
    Client,
    protocol::{Failure, NotThat, Request},
};
use nw_core::{
    CalledBy, HeldField, PageAssertion, PageField, PageFill, PagePasskeyCreate, PagePasskeyGet,
    PageRegistration, PasskeyCandidate, VaultState,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Native messaging protocol version shared with the browser extension. Increment this when a
/// breaking change would cause an older extension or CLI to misinterpret messages (additive,
/// ignorable fields do not require a bump).
///
/// Stays at 1 until the first public release, since no older releases exist to break.
pub(crate) const SPOKEN: u32 = 1;

/// Maximum incoming message size (1 MiB). Legitimate page payloads are a few kilobytes.
const LONGEST_ASKED: u32 = 1024 * 1024;

/// Maximum outgoing message size supported by browsers (1 MiB).
const LONGEST_ANSWER: usize = 1024 * 1024;

/// Maximum number of form fields accepted per request, bounding work on huge pages.
const MOST_FIELDS: usize = 2000;

/// Maximum number of credential IDs accepted in a passkey request. A website names the few
/// passkeys of one account; this only bounds the work a page can ask for.
const MOST_CREDENTIALS: usize = 512;

/// Incoming request from the browser extension.
#[derive(Deserialize)]
struct Message {
    /// Protocol version spoken by the extension.
    #[serde(default)]
    protocol: u32,
    #[serde(flatten)]
    asked: Asked,
}

#[derive(Deserialize)]
#[serde(tag = "ask", rename_all = "snake_case")]
enum Asked {
    Logins {
        page: String,
        #[serde(default)]
        search: String,
        /// How the extension was invoked (browser toolbar/shortcut vs. in-page trigger;
        /// defaults to page).
        #[serde(default)]
        called: CalledBy,
        /// Whether this page was already auto-filled immediately in this session.
        #[serde(default)]
        filled_before: bool,
    },
    Fill {
        page: String,
        id: String,
        #[serde(default)]
        fields: Vec<PageField>,
        #[serde(default)]
        elsewhere: bool,
    },
    Open,
    Stands,
    Typed {
        tab: u64,
        page: String,
        #[serde(default)]
        fields: Vec<HeldField>,
    },
    Landed {
        tab: u64,
        #[serde(default)]
        asks: bool,
    },
    Passkeys {
        page: String,
        asked: PagePasskeyGet,
    },
    PasskeyGet {
        page: String,
        asked: PagePasskeyGet,
        /// Credential ID (base64url) of the passkey the user chose.
        credential_id: String,
    },
    PasskeyHomes {
        page: String,
        asked: PagePasskeyCreate,
        #[serde(default)]
        search: String,
    },
    PasskeyCreate {
        page: String,
        asked: PagePasskeyCreate,
        /// Item ID of the login the user chose to keep the passkey in; absent for a new login.
        #[serde(default)]
        home: Option<String>,
    },
}

/// Outgoing response to the browser extension, always including protocol version, app version,
/// and vault state.
#[derive(Serialize)]
struct Answer {
    protocol: u32,
    version: &'static str,
    state: State,
    /// Which side needs to be updated when `state` is `incompatible`.
    #[serde(skip_serializing_if = "Option::is_none")]
    update: Option<Outdated>,
    /// Matching logins for the page (present for `logins` requests when unlocked).
    #[serde(skip_serializing_if = "Option::is_none")]
    logins: Option<Vec<Login>>,
    /// Login ID to auto-fill immediately without showing the picker, if eligible.
    #[serde(skip_serializing_if = "Option::is_none")]
    at_once: Option<String>,
    /// Whether single-match immediate auto-fill is enabled (for `stands` requests when unlocked).
    #[serde(skip_serializing_if = "Option::is_none")]
    fills_at_once: Option<bool>,
    /// Field-to-value assignments to fill into the page.
    #[serde(skip_serializing_if = "Option::is_none")]
    fills: Option<Vec<PageFill>>,
    /// Whether the desktop app was launched or brought to the foreground.
    #[serde(skip_serializing_if = "Option::is_none")]
    opened: Option<bool>,
    /// Whether the agent is waiting for a `landed` follow-up after `typed`.
    #[serde(skip_serializing_if = "Option::is_none")]
    waits: Option<bool>,
    /// Passkeys that can answer the page's sign-in request (non-secret).
    #[serde(skip_serializing_if = "Option::is_none")]
    passkeys: Option<Vec<PasskeyCandidate>>,
    /// The chosen passkey's answer to the page's sign-in request.
    #[serde(skip_serializing_if = "Option::is_none")]
    assertion: Option<PageAssertion>,
    /// The passkey created for the page.
    #[serde(skip_serializing_if = "Option::is_none")]
    registration: Option<PageRegistration>,
    /// Error details when a request is refused while the vault is unlocked.
    #[serde(skip_serializing_if = "Option::is_none")]
    problem: Option<Refusal>,
}

/// Vault and integration state reported to the browser extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum State {
    /// No agent is running (the desktop app is not open).
    NotRunning,
    /// Protocol mismatch between the extension and the CLI (see [`Answer::update`]).
    Incompatible,
    /// Browser integration is disabled in settings.
    Off,
    /// Not logged in.
    LoggedOut,
    /// The vault is locked.
    Locked,
    /// The vault is unlocked and ready.
    Unlocked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Outdated {
    /// The desktop app / CLI is older than the extension.
    App,
    /// The browser extension is older than the CLI.
    Extension,
}

/// Non-secret login metadata shown in the extension popup.
#[derive(Serialize)]
struct Login {
    id: String,
    name: String,
    username: Option<String>,
    /// Whether this item requires master password reprompt (and cannot be filled by the browser).
    reprompt: bool,
    /// Whether this login matches the current page URL (false for cross-site search results).
    here: bool,
}

impl From<nw_core::PageLogin> for Login {
    fn from(login: nw_core::PageLogin) -> Self {
        Self {
            id: login.id,
            name: login.name,
            username: login.username,
            reprompt: login.reprompt,
            here: login.here,
        }
    }
}

#[derive(Serialize)]
struct Refusal {
    code: nw_core::ErrorCode,
    message: String,
}

impl Answer {
    fn of(state: State) -> Self {
        Self {
            protocol: SPOKEN,
            version: nw_core::VERSION,
            state,
            update: None,
            logins: None,
            at_once: None,
            fills_at_once: None,
            fills: None,
            opened: None,
            waits: None,
            passkeys: None,
            assertion: None,
            registration: None,
            problem: None,
        }
    }

    fn refused(failure: Failure) -> Self {
        Self {
            problem: Some(Refusal {
                code: failure.code,
                message: failure.message,
            }),
            ..Self::of(State::Unlocked)
        }
    }
}

/// Handles native messaging requests on stdin/stdout until the browser closes stdin.
pub(crate) fn run() -> ExitCode {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    loop {
        let message = match read(&mut input) {
            Ok(Some(message)) => message,
            Ok(None) => return ExitCode::SUCCESS,
            Err(error) => {
                // Stderr output is shown in the browser's extension console.
                eprintln!("{}: failed to read browser message: {error}", crate::NAME);
                return ExitCode::from(2);
            }
        };
        let answer = match serde_json::from_slice::<Message>(&message) {
            Ok(message) => answer(message),
            // An unparseable payload indicates a newer or incompatible extension protocol.
            Err(_) => Answer {
                update: Some(Outdated::App),
                ..Answer::of(State::Incompatible)
            },
        };
        if let Err(error) = write(&mut output, &answer) {
            eprintln!("{}: failed to send browser response: {error}", crate::NAME);
            return ExitCode::FAILURE;
        }
    }
}

/// Reads the next length-prefixed message, returning `Ok(None)` on EOF. The buffer is zeroized
/// on drop because it may contain typed credentials.
fn read(input: &mut impl Read) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut length = [0u8; 4];
    match input.read(&mut length[..1])? {
        0 => return Ok(None),
        _ => input.read_exact(&mut length[1..])?,
    }
    let length = u32::from_ne_bytes(length);
    if length > LONGEST_ASKED {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "incoming message exceeds maximum size",
        ));
    }
    let mut message = Zeroizing::new(vec![0u8; length as usize]);
    input.read_exact(&mut message)?;
    Ok(Some(message))
}

fn write(output: &mut impl Write, answer: &Answer) -> io::Result<()> {
    let message = Zeroizing::new(serde_json::to_vec(answer).map_err(io::Error::other)?);
    if message.len() > LONGEST_ANSWER {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "outgoing response exceeds browser size limit",
        ));
    }
    output.write_all(&(message.len() as u32).to_ne_bytes())?;
    output.write_all(&message)?;
    output.flush()
}

fn answer(message: Message) -> Answer {
    if message.protocol != SPOKEN {
        return Answer {
            update: Some(if message.protocol > SPOKEN {
                Outdated::App
            } else {
                Outdated::Extension
            }),
            ..Answer::of(State::Incompatible)
        };
    }
    if matches!(message.asked, Asked::Open) {
        return Answer {
            opened: Some(open_the_app()),
            ..Answer::of(stands().map_or_else(|state| state, |(_, state)| state))
        };
    }
    let (mut client, state) = match stands() {
        Ok(reached) => reached,
        Err(state) => return Answer::of(state),
    };
    if matches!(message.asked, Asked::Stands) {
        // Settings are only verified and trustworthy once the vault is unlocked.
        let fills_at_once = matches!(state, State::Unlocked | State::Off)
            .then(|| client.call(Request::Settings).ok()?.settings().ok())
            .flatten()
            .map(|settings| settings.browser_fills_at_once);
        return Answer {
            fills_at_once,
            ..Answer::of(state)
        };
    }
    if state != State::Unlocked {
        return Answer::of(state);
    }
    match message.asked {
        Asked::Logins {
            page,
            search,
            called,
            filled_before,
        } => {
            match ask(
                &mut client,
                Request::BrowserLogins {
                    page,
                    search,
                    called,
                    filled_before,
                },
                |reply| reply.page_logins(),
            ) {
                Ok(told) => Answer {
                    at_once: told.at_once,
                    logins: Some(told.logins.into_iter().map(Login::from).collect()),
                    ..Answer::of(State::Unlocked)
                },
                Err(answer) => *answer,
            }
        }
        Asked::Fill {
            page,
            id,
            mut fields,
            elsewhere,
        } => {
            fields.truncate(MOST_FIELDS);
            match ask(
                &mut client,
                Request::BrowserFill {
                    id,
                    page,
                    fields,
                    elsewhere,
                },
                |reply| reply.page_fills(),
            ) {
                Ok(fills) => Answer {
                    fills: Some(fills),
                    ..Answer::of(State::Unlocked)
                },
                Err(answer) => *answer,
            }
        }
        Asked::Typed {
            tab,
            page,
            mut fields,
        } => {
            fields.truncate(MOST_FIELDS);
            match ask(
                &mut client,
                Request::BrowserTyped { tab, page, fields },
                |reply| reply.waits(),
            ) {
                Ok(waits) => Answer {
                    waits: Some(waits),
                    ..Answer::of(State::Unlocked)
                },
                Err(answer) => *answer,
            }
        }
        Asked::Landed { tab, asks } => {
            match ask(&mut client, Request::BrowserLanded { tab, asks }, |reply| {
                reply.done()
            }) {
                Ok(()) => Answer::of(State::Unlocked),
                Err(answer) => *answer,
            }
        }
        Asked::Passkeys { page, mut asked } => {
            asked.allowed.truncate(MOST_CREDENTIALS);
            match ask(
                &mut client,
                Request::BrowserPasskeys { page, asked },
                |reply| reply.passkeys(),
            ) {
                Ok(passkeys) => Answer {
                    passkeys: Some(passkeys),
                    ..Answer::of(State::Unlocked)
                },
                Err(answer) => *answer,
            }
        }
        Asked::PasskeyGet {
            page,
            mut asked,
            credential_id,
        } => {
            asked.allowed.truncate(MOST_CREDENTIALS);
            match ask(
                &mut client,
                Request::BrowserPasskeyGet {
                    page,
                    asked,
                    credential_id,
                },
                |reply| reply.page_assertion(),
            ) {
                Ok(assertion) => Answer {
                    assertion: Some(assertion),
                    ..Answer::of(State::Unlocked)
                },
                Err(answer) => *answer,
            }
        }
        Asked::PasskeyHomes {
            page,
            mut asked,
            search,
        } => {
            asked.excluded.truncate(MOST_CREDENTIALS);
            match ask(
                &mut client,
                Request::BrowserPasskeyHomes {
                    page,
                    asked,
                    search,
                },
                |reply| reply.page_logins(),
            ) {
                Ok(told) => Answer {
                    logins: Some(told.logins.into_iter().map(Login::from).collect()),
                    ..Answer::of(State::Unlocked)
                },
                Err(answer) => *answer,
            }
        }
        Asked::PasskeyCreate {
            page,
            mut asked,
            home,
        } => {
            asked.excluded.truncate(MOST_CREDENTIALS);
            match ask(
                &mut client,
                Request::BrowserPasskeyCreate { page, asked, home },
                |reply| reply.page_registration(),
            ) {
                Ok(registration) => Answer {
                    registration: Some(registration),
                    ..Answer::of(State::Unlocked)
                },
                Err(answer) => *answer,
            }
        }
        Asked::Open | Asked::Stands => Answer::of(State::Unlocked),
    }
}

/// Connects to the running agent and queries its state without starting a new agent (a
/// CLI-started agent has no UI to unlock the vault).
fn stands() -> Result<(Client, State), State> {
    let paths = nw_agent::default_paths().map_err(|_| State::NotRunning)?;
    let mut client = Client::connect(&paths).map_err(|_| State::NotRunning)?;
    if !client.is_compatible() {
        return Err(State::Incompatible);
    }
    let status = client
        .call(Request::Status)
        .map_err(|_| State::NotRunning)?
        .status()
        .map_err(|_| State::Incompatible)?;
    let state = match status.state {
        VaultState::LoggedOut => State::LoggedOut,
        VaultState::Locked => State::Locked,
        VaultState::Unlocked => {
            // Browser integration is a signed setting, verified once the vault is unlocked. The
            // core also enforces this setting independently.
            let settings = client
                .call(Request::Settings)
                .map_err(|_| State::NotRunning)?
                .settings()
                .map_err(|_| State::Incompatible)?;
            if settings.browser {
                State::Unlocked
            } else {
                State::Off
            }
        }
    };
    Ok((client, state))
}

/// Sends a request to the agent and maps errors into extension-facing [`Answer`] responses.
fn ask<T>(
    client: &mut Client,
    request: Request,
    take: impl FnOnce(nw_agent::protocol::Reply) -> Result<T, NotThat>,
) -> Result<T, Box<Answer>> {
    let reply = client
        .call(request)
        .map_err(|_| Box::new(Answer::of(State::NotRunning)))?;
    take(reply).map_err(|not_that| {
        Box::new(match not_that {
            // The vault may have locked between the initial status check and this request.
            NotThat::Failed(failure) if failure.code == nw_core::ErrorCode::Locked => {
                Answer::of(State::Locked)
            }
            NotThat::Failed(failure) if failure.code == nw_core::ErrorCode::NotLoggedIn => {
                Answer::of(State::LoggedOut)
            }
            NotThat::Failed(failure) => Answer::refused(failure),
            NotThat::Unexpected => Answer::of(State::Incompatible),
        })
    })
}

/// Launches or focuses the bundled desktop app, returning whether an app binary was found.
///
/// Unlocking always happens inside the app (via master password or system biometrics). This
/// never triggers an unlock prompt automatically, because any local process can invoke `nw`
/// with browser arguments and spoof a native messaging caller.
fn open_the_app() -> bool {
    let Some(mut command) = std::env::current_exe()
        .ok()
        .and_then(|this| app_command(&this))
    else {
        return false;
    };
    command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // Browsers terminate child processes in their job object on exit unless the child breaks
        // away from the job. Fall back without BREAKAWAY if the job disallows it.
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
        command.creation_flags(
            DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB,
        );
        if command.spawn().is_ok() {
            return true;
        }
        command.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    }
    command.spawn().is_ok()
}

/// Builds the command to launch the companion desktop app based on this binary's location
/// (inside `.app/Contents/MacOS/` on macOS, or `bin/` on Windows). Returns `None` for
/// standalone CLI installs.
fn app_command(this: &std::path::Path) -> Option<std::process::Command> {
    if cfg!(target_os = "macos") {
        // NativeWarden.app/Contents/MacOS/nw
        let bundle = this.parent()?.parent()?.parent()?;
        let is_bundle = bundle.extension().is_some_and(|it| it == "app")
            && this.parent()?.ends_with("Contents/MacOS");
        if !is_bundle {
            return None;
        }
        let mut command = std::process::Command::new("/usr/bin/open");
        command.arg(bundle);
        Some(command)
    } else if cfg!(windows) {
        // NativeWarden\bin\nw.exe, beside NativeWarden\NativeWarden.exe
        let folder = this.parent()?;
        if !folder.file_name()?.eq_ignore_ascii_case("bin") {
            return None;
        }
        let app = folder.parent()?.join("NativeWarden.exe");
        app.is_file().then(|| std::process::Command::new(app))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn framed(text: &str) -> Vec<u8> {
        let mut message = (text.len() as u32).to_ne_bytes().to_vec();
        message.extend_from_slice(text.as_bytes());
        message
    }

    #[test]
    fn messages_are_read_by_their_length_and_answers_written_with_theirs() {
        let mut sent = framed(r#"{"ask":"open"}"#);
        sent.extend(framed("second"));
        let mut input = &sent[..];
        assert_eq!(
            read(&mut input).unwrap().unwrap().as_slice(),
            br#"{"ask":"open"}"#
        );
        assert_eq!(read(&mut input).unwrap().unwrap().as_slice(), b"second");
        // EOF returns Ok(None).
        assert!(read(&mut input).unwrap().is_none());
        // Truncated frames and oversized lengths are rejected.
        let mut short = &framed("cut off")[..6];
        assert!(read(&mut short).is_err());
        let mut endless = &(LONGEST_ASKED + 1).to_ne_bytes()[..];
        let refused = read(&mut endless).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::InvalidData);

        let mut written = Vec::new();
        write(&mut written, &Answer::of(State::Locked)).unwrap();
        let length = u32::from_ne_bytes(written[..4].try_into().unwrap()) as usize;
        assert_eq!(length, written.len() - 4);
        let said: serde_json::Value = serde_json::from_slice(&written[4..]).unwrap();
        assert_eq!(
            said,
            serde_json::json!({
                "protocol": SPOKEN,
                "version": nw_core::VERSION,
                "state": "locked",
            })
        );
    }

    #[test]
    fn what_the_extension_says_is_read_and_nothing_else_is() {
        let read = |text: &str| serde_json::from_str::<Message>(text);
        let message =
            read(r#"{"protocol":1,"ask":"logins","page":"https://example.com/"}"#).unwrap();
        assert_eq!(message.protocol, 1);
        // Omitting `called` defaults to `Page`, never `Browser`.
        assert!(matches!(
            message.asked,
            Asked::Logins { page, search, called: CalledBy::Page, filled_before: false }
                if page == "https://example.com/" && search.is_empty()
        ));
        // With a search query.
        let message =
            read(r#"{"protocol":1,"ask":"logins","page":"https://example.com/","search":"mail"}"#)
                .unwrap();
        assert!(matches!(message.asked, Asked::Logins { search, .. } if search == "mail"));
        // Invoked by the browser action/shortcut on a page already auto-filled before.
        let message = read(
            r#"{"protocol":1,"ask":"logins","page":"https://example.com/","called":"browser","filled_before":true}"#,
        )
        .unwrap();
        assert!(matches!(
            message.asked,
            Asked::Logins {
                called: CalledBy::Browser,
                filled_before: true,
                ..
            }
        ));
        // Unknown `called` values fall back to `Page`.
        let message = read(
            r#"{"protocol":1,"ask":"logins","page":"https://example.com/","called":"a page's script"}"#,
        )
        .unwrap();
        assert!(matches!(
            message.asked,
            Asked::Logins {
                called: CalledBy::Page,
                ..
            }
        ));
        assert!(matches!(
            read(r#"{"protocol":1,"ask":"stands"}"#).unwrap().asked,
            Asked::Stands
        ));
        // Page fields with optional attributes defaulted and unknown fields ignored.
        let message = read(
            r#"{"protocol":1,"ask":"fill","page":"https://example.com/","id":"an id",
                "fields":[{"field":4,"kind":"password","shown":true,"editable":true,"new":1,
                           "screen":{"x":700,"y":340,"width":200,"height":24}},{}]}"#,
        )
        .unwrap();
        let Asked::Fill {
            id,
            fields,
            elsewhere,
            ..
        } = message.asked
        else {
            panic!("expected Asked::Fill");
        };
        assert_eq!(id, "an id");
        // Omitting `elsewhere` defaults to false (cross-site fill not confirmed).
        assert!(!elsewhere);
        let message = read(
            r#"{"protocol":1,"ask":"fill","page":"https://example.com/","id":"an id","elsewhere":true}"#,
        )
        .unwrap();
        assert!(matches!(
            message.asked,
            Asked::Fill {
                elsewhere: true,
                ..
            }
        ));
        assert_eq!(fields.len(), 2);
        assert_eq!((fields[0].field, fields[0].kind.as_str()), (4, "password"));
        // Screen coordinates used by the desktop app to position prompts beside the field.
        assert_eq!(
            fields[0].screen.map(|at| (at.x, at.y, at.width, at.height)),
            Some((700, 340, 200, 24))
        );
        assert_eq!(fields[1].screen, None);
        assert!(fields[0].shown && !fields[1].shown);
        assert!(matches!(
            read(r#"{"protocol":1,"ask":"open"}"#).unwrap().asked,
            Asked::Open
        ));
        // Submitted form values (`typed`) and post-navigation check (`landed`). Omitting `asks`
        // defaults to false (page no longer prompts for a password).
        let message = read(
            r#"{"protocol":1,"ask":"typed","tab":7,"page":"https://example.com/login",
                "fields":[{"field":0,"kind":"email","form":0,"shown":true,"editable":true,"value":"me@example.com"},
                          {"field":1,"kind":"password","form":0,"shown":true,"editable":true,"value":"typed"}]}"#,
        )
        .unwrap();
        let Asked::Typed { tab, page, fields } = message.asked else {
            panic!("expected Asked::Typed");
        };
        assert_eq!((tab, page.as_str()), (7, "https://example.com/login"));
        assert_eq!(
            fields
                .iter()
                .map(|held| (held.field.kind.as_str(), held.value.as_str()))
                .collect::<Vec<_>>(),
            [("email", "me@example.com"), ("password", "typed")]
        );
        assert!(matches!(
            read(r#"{"protocol":1,"ask":"landed","tab":7,"asks":true}"#)
                .unwrap()
                .asked,
            Asked::Landed { tab: 7, asks: true }
        ));
        assert!(matches!(
            read(r#"{"protocol":1,"ask":"landed","tab":7}"#)
                .unwrap()
                .asked,
            Asked::Landed {
                tab: 7,
                asks: false
            }
        ));
        // Both `typed` and `landed` require a tab ID.
        assert!(read(r#"{"protocol":1,"ask":"typed","page":"https://example.com/"}"#).is_err());
        assert!(read(r#"{"protocol":1,"ask":"landed"}"#).is_err());
        // Missing `protocol` defaults to 0 (treated as an outdated extension).
        assert_eq!(read(r#"{"ask":"open"}"#).unwrap().protocol, 0);
        // Arbitrary vault commands are not part of the native messaging protocol.
        for other in [
            r#"{"protocol":1,"ask":"get","id":"an id"}"#,
            r#"{"protocol":1,"ask":"list"}"#,
            r#"{"protocol":1,"ask":"unlock","password":"x"}"#,
            r#"{"protocol":1}"#,
            r#"[]"#,
        ] {
            assert!(read(other).is_err(), "{other}");
        }
    }

    #[test]
    fn an_extension_and_a_command_line_that_speak_differently_say_which_is_behind() {
        let asked = |protocol: u32| Message {
            protocol,
            asked: Asked::Logins {
                page: "https://example.com/".into(),
                search: String::new(),
                called: CalledBy::Browser,
                filled_before: false,
            },
        };
        let newer = answer(asked(SPOKEN + 1));
        assert_eq!(
            (newer.state, newer.update),
            (State::Incompatible, Some(Outdated::App))
        );
        let older = answer(asked(SPOKEN - 1));
        assert_eq!(
            (older.state, older.update),
            (State::Incompatible, Some(Outdated::Extension))
        );
        assert!(older.logins.is_none() && older.fills.is_none());
    }

    #[test]
    fn the_app_is_the_one_the_command_line_came_with() {
        use std::path::Path;
        if cfg!(target_os = "macos") {
            let command = app_command(Path::new(
                "/Applications/NativeWarden.app/Contents/MacOS/nw",
            ))
            .unwrap();
            assert_eq!(command.get_program(), "/usr/bin/open");
            assert_eq!(
                command.get_args().collect::<Vec<_>>(),
                ["/Applications/NativeWarden.app"]
            );
        }
        // Standalone CLI installs have no companion desktop app to launch.
        for alone in ["/usr/local/bin/nw", "/Users/somebody/nw", "/nw"] {
            assert!(app_command(Path::new(alone)).is_none(), "{alone}");
        }
    }
}
