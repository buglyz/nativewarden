//! Integration tests for the restricted AutoFill socket and `FillClient`.
//!
//! Runs against a logged-out core to test socket binding, permissions, peer checks, and
//! request-scope enforcement. End-to-end AutoFill against unlocked vaults is covered in
//! `nw-core` and `nw-ffi` tests.
#![cfg(unix)]

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use nw_agent::{
    Client, FillClient, FillPeer, FillPeerCheck, FillState, Unanswered,
    protocol::{PROTOCOL, Reply, Request},
};
use nw_core::{Core, ErrorCode, FillTarget, FillWanted, Paths, VaultState};

struct Served {
    socket: PathBuf,
    runtime: tokio::runtime::Runtime,
    core: Arc<Core>,
    _directory: tempfile::TempDir,
}

fn serve() -> Served {
    let directory = tempfile::tempdir().unwrap();
    let core = Arc::new(Core::open(Paths::in_dir(directory.path().join("profile"))).unwrap());
    // Separate path outside the profile directory, like a macOS app-group container.
    let socket = directory.path().join("fills.sock");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let listener = nw_agent::listen_for_fills(&socket).unwrap();
    runtime.spawn(nw_agent::serve_fills(core.clone(), listener, None));
    Served {
        socket,
        runtime,
        core,
        _directory: directory,
    }
}

/// Polls until the socket accepts a connection.
fn connect(socket: &Path) -> Client {
    let started = Instant::now();
    loop {
        match Client::connect_for_fills(socket, None) {
            Ok(client) => return client,
            Err(error) if started.elapsed() > Duration::from_secs(10) => {
                panic!("nothing listening at {}: {error}", socket.display())
            }
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
}

/// Every request that signs in with a passkey or makes one as an authenticator does: for a
/// relying party the caller names, with client data the caller wrote.
fn passkey_requests() -> Vec<Request> {
    // In base64url: a credential ID of sixteen bytes and a hash of thirty-two.
    let credential_id = "AQEBAQEBAQEBAQEBAQEBAQ".to_owned();
    let hash = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI".to_owned();
    vec![
        Request::Passkeys {
            rp_id: "example.com".into(),
            allowed: Vec::new(),
        },
        Request::PasskeyAssert {
            asked: nw_core::PasskeyAsked {
                rp_id: "example.com".into(),
                credential_id,
                client_data_hash: hash.clone(),
            },
            password: None,
        },
        Request::PasskeyHomes {
            rp_id: "example.com".into(),
            search: String::new(),
        },
        Request::PasskeyCreate {
            new: nw_core::NewPasskey {
                rp_id: "example.com".into(),
                rp_name: None,
                user_handle: "c29tZW9uZQ".into(),
                user_name: "someone".into(),
                user_display_name: None,
                client_data_hash: hash,
                algorithms: vec![-7],
                excluded: Vec::new(),
                home: None,
            },
            password: None,
        },
    ]
}

fn refusal(reply: Reply) -> (ErrorCode, String) {
    match reply {
        Reply::Failure(failure) => (failure.code, failure.message),
        _ => panic!("expected Failure reply"),
    }
}

#[test]
fn the_socket_for_filling_in_answers_what_filling_in_takes_and_nothing_else() {
    let served = serve();
    let mut client = connect(&served.socket);
    assert_eq!(client.greeting().protocol, PROTOCOL);
    assert!(client.is_compatible());
    // Socket file must be owner-only (0600).
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&served.socket)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);

    // Status succeeds.
    match client.call(Request::Status).unwrap() {
        Reply::Status(status) => assert_eq!(status.state, VaultState::LoggedOut),
        _ => panic!("expected Status reply"),
    }
    // Allowed AutoFill requests reach `Core`, which returns `NotLoggedIn`.
    let asked = client
        .call(Request::FillCandidates {
            targets: vec![FillTarget::Domain("example.com".into())],
            search: String::new(),
        })
        .unwrap();
    assert_eq!(refusal(asked).0, ErrorCode::NotLoggedIn);
    let asked = client
        .call(Request::FillCredential {
            id: "an id".into(),
            password: None,
            wanted: None,
        })
        .unwrap();
    assert_eq!(refusal(asked).0, ErrorCode::NotLoggedIn);
    let asked = client
        .call(Request::Unlock {
            password: "a password".to_owned().into(),
        })
        .unwrap();
    assert_eq!(refusal(asked).0, ErrorCode::NotLoggedIn);
    let asked = client.call(Request::AskDeviceUnlock).unwrap();
    assert_eq!(refusal(asked).0, ErrorCode::NotLoggedIn);
    // Passkeys are asked for here too, by the system's own WebAuthn client.
    for request in passkey_requests() {
        assert_eq!(
            refusal(client.call(request).unwrap()).0,
            ErrorCode::NotLoggedIn
        );
    }

    // All non-AutoFill requests are rejected on this socket.
    for request in [
        Request::List {
            trash: true,
            address: None,
        },
        Request::Sync,
        Request::Lock,
        Request::Logout,
        Request::Stop,
        Request::Sends,
    ] {
        let (code, message) = refusal(client.call(request).unwrap());
        assert_eq!(code, ErrorCode::InvalidInput);
        assert!(
            message.contains("only accepts AutoFill requests"),
            "{message}"
        );
    }
    // Connection remains usable after rejected requests.
    assert!(matches!(
        client.call(Request::Status).unwrap(),
        Reply::Status(_)
    ));
}

#[test]
fn the_client_for_filling_in_says_how_things_stand_and_why_it_got_nothing() {
    // Unreachable socket fails immediately without blocking.
    let nowhere = tempfile::tempdir().unwrap();
    let mut alone = FillClient::new(nowhere.path().join("fills.sock"), None);
    assert_eq!(alone.state(), FillState::Unreachable);
    assert_eq!(alone.unlock("anything"), Err(Unanswered::Unreachable));
    assert_eq!(alone.account(), None);

    // Already-running host responds immediately with LoggedOut.
    let served = serve();
    drop(connect(&served.socket));
    let mut client = FillClient::new(&served.socket, None);
    client.add_target(FillTarget::Domain("example.com".into()));
    assert_eq!(client.wait_for_app(), FillState::LoggedOut);
    assert_eq!(client.account(), None);
    assert!(!client.offers_device_unlock());
    // Core errors propagate with their ErrorCode and message.
    assert_eq!(
        client.candidates("", false).map(|logins| logins.len()),
        Err(Unanswered::Failed(ErrorCode::NotLoggedIn))
    );
    assert!(client.message().is_some());
    assert_eq!(
        client
            .credential("an id", None, FillWanted::Password)
            .map(|_| ()),
        Err(Unanswered::Failed(ErrorCode::NotLoggedIn))
    );
    assert_eq!(
        client.ask_device_unlock(),
        Err(Unanswered::Failed(ErrorCode::NotLoggedIn))
    );
    // Subsequent successful call clears the previous error message.
    assert_eq!(client.state(), FillState::LoggedOut);
    assert_eq!(client.message(), None);

    // Failed peer check returns Untrusted without sending requests.
    let nobody: FillPeerCheck = Arc::new(|_: &FillPeer| false);
    let mut wary = FillClient::new(&served.socket, Some(nobody));
    assert_eq!(wary.state(), FillState::Untrusted);
    assert_eq!(
        wary.unlock("the master password"),
        Err(Unanswered::Untrusted)
    );

    // Dropping the server makes the client report Unreachable.
    drop(served);
    assert_eq!(client.state(), FillState::Unreachable);
}

#[test]
fn whatever_is_where_the_host_listens_makes_way_for_it() {
    // Stale socket file left by an earlier process is replaced cleanly.
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("fills.sock");
    drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
    assert!(socket.exists());
    let served = serve();
    let listener = nw_agent::listen_for_fills(&socket).unwrap();
    let first = served
        .runtime
        .spawn(nw_agent::serve_fills(served.core.clone(), listener, None));
    let mut client = connect(&socket);
    assert!(matches!(
        client.call(Request::Status).unwrap(),
        Reply::Status(_)
    ));

    // A new host binding the same path takes over cleanly even while an older listener exists.
    let squatter = std::os::unix::net::UnixListener::bind(directory.path().join("other.sock"));
    drop(squatter);
    let listener = nw_agent::listen_for_fills(&socket).unwrap();
    let second = served
        .runtime
        .spawn(nw_agent::serve_fills(served.core.clone(), listener, None));
    // Dropping the replaced listener does not delete the new listener's socket file.
    first.abort();
    let _ = served.runtime.block_on(first);
    assert!(
        socket.exists(),
        "new listener's socket file should still exist"
    );
    let mut client = connect(&socket);
    assert!(matches!(
        client.call(Request::Status).unwrap(),
        Reply::Status(_)
    ));

    // Dropping the active listener removes the socket file.
    second.abort();
    let _ = served.runtime.block_on(second);
    assert!(!socket.exists());
    // Binding in a non-existent directory fails immediately.
    let nowhere = directory.path().join("no such folder").join("fills.sock");
    assert!(nw_agent::listen_for_fills(&nowhere).is_err());
}

#[test]
fn each_end_asks_whether_the_other_is_its_own_before_a_word_is_said() {
    use std::sync::Mutex;

    let directory = tempfile::tempdir().unwrap();
    let core = Arc::new(Core::open(Paths::in_dir(directory.path().join("profile"))).unwrap());
    let socket = directory.path().join("fills.sock");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    // Server-side peer check receives OS peer identity metadata.
    let seen: Arc<Mutex<Vec<FillPeer>>> = Arc::default();
    let welcome = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let check: FillPeerCheck = {
        let (seen, welcome) = (seen.clone(), welcome.clone());
        Arc::new(move |peer: &FillPeer| {
            seen.lock().unwrap().push(peer.clone());
            welcome.load(std::sync::atomic::Ordering::SeqCst)
        })
    };
    let listener = nw_agent::listen_for_fills(&socket).unwrap();
    runtime.spawn(nw_agent::serve_fills(core.clone(), listener, Some(check)));

    let mut client = connect(&socket);
    assert!(matches!(
        client.call(Request::Status).unwrap(),
        Reply::Status(_)
    ));
    let peer = seen
        .lock()
        .unwrap()
        .last()
        .cloned()
        .expect("peer check was invoked");
    #[cfg(target_os = "macos")]
    {
        // On macOS, both PID and 32-byte audit token are populated.
        assert_eq!(peer.process_id, Some(std::process::id()));
        assert_eq!(peer.audit_token.as_ref().map(Vec::len), Some(32));
    }
    #[cfg(not(target_os = "macos"))]
    assert_eq!(peer.audit_token, None);

    // Rejected peer is disconnected immediately without receiving a greeting.
    welcome.store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(Client::connect_for_fills(&socket, None).is_err());
    welcome.store(true, std::sync::atomic::Ordering::SeqCst);

    // Client-side peer check also rejects untrusted servers before sending data.
    let stranger = |_: &FillPeer| false;
    let refused = Client::connect_for_fills(&socket, Some(&stranger))
        .err()
        .unwrap();
    assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
    let asked: Mutex<Option<FillPeer>> = Mutex::default();
    let own = |peer: &FillPeer| {
        *asked.lock().unwrap() = Some(peer.clone());
        true
    };
    let mut client = Client::connect_for_fills(&socket, Some(&own)).unwrap();
    assert!(matches!(
        client.call(Request::Status).unwrap(),
        Reply::Status(_)
    ));
    #[cfg(target_os = "macos")]
    assert_eq!(
        asked
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|peer| peer.process_id),
        Some(std::process::id())
    );
}

#[test]
fn the_agents_own_socket_says_it_is_in_an_app_and_does_not_ask_the_device_for_anyone() {
    use std::io::{BufRead, BufReader, Write};

    let directory = tempfile::tempdir().unwrap();
    let paths = Paths::in_dir(directory.path());
    let core = Arc::new(Core::open(paths.clone()).unwrap());
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    // Hosted as an embedded GUI app agent.
    runtime.spawn(nw_agent::serve(core));
    let started = Instant::now();
    let mut client = loop {
        match Client::connect(&paths) {
            Ok(client) => break client,
            Err(error) if started.elapsed() > Duration::from_secs(10) => {
                panic!("agent not listening: {error}")
            }
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    };
    // Embedded app agents advertise `in_app = true` so clients don't forcibly kill them.
    assert!(client.greeting().in_app);

    // `AskDeviceUnlock` is rejected on the general agent socket (only allowed on the AutoFill socket).
    let (code, message) = refusal(client.call(Request::AskDeviceUnlock).unwrap());
    assert_eq!(code, ErrorCode::InvalidInput);
    assert!(
        message.contains("only allowed on the AutoFill socket"),
        "{message}"
    );
    // Nor does it sign in with a passkey or make one for whoever asks: here that takes the
    // browser requests, where the core checks which page is asking.
    for request in passkey_requests() {
        let (code, message) = refusal(client.call(request).unwrap());
        assert_eq!(code, ErrorCode::InvalidInput);
        assert!(
            message.contains("only allowed on the AutoFill socket"),
            "{message}"
        );
    }
    assert!(matches!(
        client.call(Request::Status).unwrap(),
        Reply::Status(_)
    ));

    // Oversized unterminated request closes that connection while other clients keep working.
    let mut raw = std::os::unix::net::UnixStream::connect(paths.socket_file()).unwrap();
    raw.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut answers = BufReader::new(raw.try_clone().unwrap());
    let mut greeting = String::new();
    answers.read_line(&mut greeting).unwrap();
    assert!(greeting.contains("\"protocol\""), "{greeting}");
    let chunk = vec![b'x'; 1024 * 1024];
    let mut closed = false;
    for _ in 0..16 {
        if raw.write_all(&chunk).is_err() {
            closed = true;
            break;
        }
    }
    let mut rest = String::new();
    let answered = answers.read_line(&mut rest);
    assert!(
        closed || matches!(answered, Ok(0) | Err(_)),
        "oversized 16 MiB line was not rejected: {rest}"
    );
    assert!(matches!(
        client.call(Request::Status).unwrap(),
        Reply::Status(_)
    ));
}
