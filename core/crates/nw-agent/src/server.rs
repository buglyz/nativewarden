//! Cross-platform agent server: dispatches incoming IPC requests to `Core`.
//!
//! Platform-specific transport listeners live in `unix.rs` (Unix domain sockets) and
//! `windows.rs` (named pipes).

use std::{fs, io, sync::Arc};

use nw_core::{Core, ErrorCode, Paths, VERSION, create_private_dir};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::Notify,
};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    platform,
    protocol::{Envelope, Failure, Greeting, PROTOCOL, Reply, Request},
};

/// Error returned when starting or running the agent fails.
#[derive(Debug)]
pub enum ServeError {
    /// Another agent is already serving this profile. Callers can connect to it instead.
    AlreadyRunning,
    /// Transport setup or I/O failed.
    Io(io::Error),
}

impl std::fmt::Display for ServeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServeError::AlreadyRunning => write!(f, "an agent is already running"),
            ServeError::Io(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for ServeError {}

impl From<io::Error> for ServeError {
    fn from(error: io::Error) -> Self {
        ServeError::Io(error)
    }
}

/// OS-reported identity of a peer connected to the AutoFill socket (see [`FillPeerCheck`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FillPeer {
    /// Peer process ID, when reported by the OS.
    pub process_id: Option<u32>,
    /// macOS `audit_token_t` bytes for code-signing identity verification.
    pub audit_token: Option<Vec<u8>>,
}

/// Callback verifying whether a connected AutoFill peer should be trusted.
///
/// Same-user UID verification runs first. On macOS, because any process run by the same user
/// shares the UID, the host app and AutoFill extension use this callback to verify each
/// other's code signature before exchanging passwords or master passwords.
pub type FillPeerCheck = Arc<dyn Fn(&FillPeer) -> bool + Send + Sync>;

/// Bound AutoFill Unix domain socket listener. Dropping it stops listening and removes the
/// socket file.
pub struct FillListener(#[cfg(unix)] platform::FillListener);

/// Binds an AutoFill socket at `socket` so a sandboxed AutoFill extension (such as on macOS)
/// can reach the host app via a shared app-group directory.
///
/// Any existing file at `socket` is replaced so the host app always claims the path. Pass the
/// returned listener to [`serve_fills`] to begin accepting connections. Only supported on Unix.
pub fn listen_for_fills(socket: &std::path::Path) -> io::Result<FillListener> {
    #[cfg(unix)]
    {
        platform::listen_for_fills(socket).map(FillListener)
    }
    #[cfg(not(unix))]
    {
        let _ = socket;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Unix domain sockets are not supported on this platform",
        ))
    }
}

/// Serves restricted AutoFill requests on `listener` until the future is dropped.
///
/// Enforces same-user credentials and, when `peers` is provided, closes untrusted connections
/// immediately without sending a greeting. Only permits requests allowed by
/// [`Request::is_for_filling`].
pub async fn serve_fills(
    core: Arc<Core>,
    listener: FillListener,
    peers: Option<FillPeerCheck>,
) -> io::Result<()> {
    #[cfg(unix)]
    {
        platform::serve_fills(core, listener.0, peers).await
    }
    #[cfg(not(unix))]
    {
        let _ = (core, listener, peers);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Unix domain sockets are not supported on this platform",
        ))
    }
}

/// Serves `core` until a client sends [`Request::Stop`] or the future is dropped.
///
/// Enforces single-instance exclusivity per profile with an OS file lock (released
/// automatically if the process crashes). Access is restricted to the current user.
///
/// Intended for GUI apps hosting the agent alongside their UI, so OS signals are left
/// untouched. Standalone agent processes should use [`serve_standalone`].
pub async fn serve(core: Arc<Core>) -> Result<(), ServeError> {
    serve_until(core, std::future::pending(), Host::App).await
}

/// Like [`serve`], but also installs `SIGTERM`/`SIGINT` (Unix) or Ctrl-C (Windows) handlers
/// so a standalone agent cleans up its socket before exiting.
///
/// Do not call this inside a GUI app, as taking over termination signals prevents normal
/// signal exit.
pub async fn serve_standalone(core: Arc<Core>) -> Result<(), ServeError> {
    let asked_to_end = platform::asked_to_end()?;
    serve_until(core, asked_to_end, Host::Agent).await
}

async fn serve_until(
    core: Arc<Core>,
    ended: impl Future<Output = ()> + Send,
    host: Host,
) -> Result<(), ServeError> {
    let paths = core.paths().clone();
    create_private_dir(&paths.runtime_dir).map_err(io::Error::other)?;
    let _lock = lock(&paths)?;
    // Run background vault housekeeping (auto-lock timer, periodic sync).
    let _housekeeping = AbortOnDrop(tokio::spawn(nw_core::keep_house(core.clone())));
    // Serve the SSH agent socket/pipe while enabled in settings.
    let _ssh_agent = AbortOnDrop(tokio::spawn(serve_ssh_while_wanted(core.clone())));
    // Keep browser native messaging manifests synced with settings.
    let _browsers = AbortOnDrop(tokio::spawn(crate::browsers::keep_browsers_told(
        core.clone(),
    )));
    tokio::select! {
        served = platform::serve(core, host) => served?,
        () = ended => {}
    }
    Ok(())
}

/// Starts and stops the SSH agent listener dynamically as the `ssh_agent` setting changes.
async fn serve_ssh_while_wanted(core: Arc<Core>) {
    let mut changes = core.subscribe();
    loop {
        if core.settings().ssh_agent {
            let turned_off = async {
                loop {
                    if changes.changed().await.is_err() {
                        return false;
                    }
                    if !core.settings().ssh_agent {
                        return true;
                    }
                }
            };
            tokio::select! {
                served = platform::serve_ssh(core.clone()) => {
                    if let Err(error) = served {
                        eprintln!("SSH agent failed to listen: {error}");
                    }
                    // Wait for a state or settings change before retrying to avoid a tight failure loop.
                    if changes.changed().await.is_err() {
                        return;
                    }
                }
                turned_off = turned_off => {
                    if !turned_off {
                        return;
                    }
                }
            }
        } else if changes.changed().await.is_err() {
            return;
        }
    }
}

/// Aborts a spawned Tokio task when dropped.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Acquires the exclusive agent lock file for `paths`; released when the file is dropped.
fn lock(paths: &Paths) -> Result<fs::File, ServeError> {
    let mut options = fs::OpenOptions::new();
    options.create(true).truncate(false).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let lock = options.open(paths.agent_lock_file())?;
    match lock.try_lock() {
        Ok(()) => Ok(lock),
        Err(fs::TryLockError::WouldBlock) => Err(ServeError::AlreadyRunning),
        Err(fs::TryLockError::Error(error)) => Err(error.into()),
    }
}

/// Allowed request scope for a connection.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scope {
    /// Full CLI/agent request set on the main agent socket.
    Everything,
    /// Restricted AutoFill request set (see [`Request::is_for_filling`]).
    #[cfg_attr(not(unix), allow(dead_code))]
    Filling,
}

/// Process hosting the agent.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Host {
    /// Standalone background agent process (may be terminated to stop serving).
    Agent,
    /// Embedded inside a GUI app (must not be terminated to stop serving).
    App,
}

/// Maximum accepted request line length (well above any legitimate vault item payload).
const LONGEST_REQUEST: u64 = 4 * 1024 * 1024;

/// Async line reader that zeroizes consumed bytes and old buffers on growth so master
/// passwords in requests do not linger in the long-lived agent's heap.
struct Requests<R> {
    stream: R,
    /// Buffered bytes not yet returned as a complete line.
    pending: Zeroizing<Vec<u8>>,
    /// Prefix length already scanned for `\n`.
    searched: usize,
}

impl<R: AsyncRead + Unpin> Requests<R> {
    fn new(stream: R) -> Self {
        Self {
            stream,
            pending: Zeroizing::new(Vec::new()),
            searched: 0,
        }
    }

    /// Reads the next line up to `longest` bytes (excluding `\n`). Returns `Ok(None)` at EOF
    /// and `InvalidData` if the line exceeds `longest` bytes.
    async fn next(&mut self, longest: u64) -> io::Result<Option<Zeroizing<String>>> {
        let mut chunk = Zeroizing::new([0_u8; 8 * 1024]);
        loop {
            let ends = self.pending[self.searched..]
                .iter()
                .position(|byte| *byte == b'\n')
                .map(|found| self.searched + found);
            self.searched = self.pending.len();
            if ends.unwrap_or(self.pending.len()) as u64 > longest {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "request exceeds maximum allowed length",
                ));
            }
            if let Some(end) = ends {
                let line = self.pending[..end].to_vec();
                // Shift remaining bytes forward and zeroize the vacated tail.
                let rest = self.pending.len() - (end + 1);
                self.pending.copy_within(end + 1.., 0);
                self.pending[rest..].zeroize();
                self.pending.truncate(rest);
                self.searched = 0;
                return text(line).map(Some);
            }
            let read = self.stream.read(&mut chunk[..]).await?;
            if read == 0 {
                // Treat any trailing bytes before EOF as a final line.
                if self.pending.is_empty() {
                    return Ok(None);
                }
                let line = self.pending.to_vec();
                self.pending.zeroize();
                self.searched = 0;
                return text(line).map(Some);
            }
            // Reallocate explicitly into a fresh `Zeroizing` buffer so the old buffer is
            // zeroized before being freed.
            if self.pending.capacity() - self.pending.len() < read {
                let wanted = (self.pending.len() + read).next_power_of_two();
                let mut larger = Zeroizing::new(Vec::with_capacity(wanted));
                larger.extend_from_slice(&self.pending);
                self.pending = larger;
            }
            self.pending.extend_from_slice(&chunk[..read]);
        }
    }
}

/// Converts raw line bytes into a zeroizing UTF-8 string, wiping the bytes on UTF-8 failure.
fn text(line: Vec<u8>) -> io::Result<Zeroizing<String>> {
    String::from_utf8(line)
        .map(Zeroizing::new)
        .map_err(|error| {
            error.into_bytes().zeroize();
            io::Error::new(io::ErrorKind::InvalidData, "request is not valid UTF-8")
        })
}

/// Zeroizing write buffer that wipes old allocations on growth (used for replies that may
/// contain decrypted secrets).
struct Outgoing(Zeroizing<Vec<u8>>);

impl io::Write for Outgoing {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.0.capacity() - self.0.len() < bytes.len() {
            let wanted = (self.0.len() + bytes.len()).next_power_of_two().max(1024);
            let mut larger = Zeroizing::new(Vec::with_capacity(wanted));
            larger.extend_from_slice(&self.0);
            self.0 = larger;
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Serves one client connection until disconnect: sends [`Greeting`], then handles requests.
pub(crate) async fn connection<S>(
    stream: S,
    core: Arc<Core>,
    stop: Arc<Notify>,
    scope: Scope,
    host: Host,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (read, mut write) = tokio::io::split(stream);
    let greeting = Greeting {
        version: VERSION.to_owned(),
        protocol: PROTOCOL,
        pid: std::process::id(),
        in_app: host == Host::App,
    };
    send(&mut write, &greeting).await?;

    let mut requests = Requests::new(read);
    // Request lines (which may contain the master password) are zeroized on drop each iteration.
    while let Some(line) = requests.next(LONGEST_REQUEST).await? {
        let reply = match serde_json::from_str::<Envelope>(&line) {
            Ok(envelope)
                if envelope.protocol == PROTOCOL
                    && scope == Scope::Filling
                    && !envelope.request.is_for_filling() =>
            {
                Failure::new(
                    ErrorCode::InvalidInput,
                    "this connection only accepts AutoFill requests",
                )
                .into()
            }
            Ok(envelope)
                if envelope.protocol == PROTOCOL
                    && scope != Scope::Filling
                    && envelope.request.is_for_filling_only() =>
            {
                Failure::new(
                    ErrorCode::InvalidInput,
                    "this request is only allowed on the AutoFill socket",
                )
                .into()
            }
            Ok(envelope) if envelope.protocol == PROTOCOL => {
                handle(envelope.request, &core, &stop).await
            }
            Ok(envelope) => Failure::new(
                ErrorCode::InvalidInput,
                format!(
                    "protocol version mismatch: agent uses {PROTOCOL}, client sent {}",
                    envelope.protocol
                ),
            )
            .into(),
            Err(error) => {
                Failure::new(ErrorCode::InvalidInput, format!("invalid request: {error}")).into()
            }
        };
        send(&mut write, &reply).await?;
    }
    Ok(())
}

async fn handle(request: Request, core: &Core, stop: &Notify) -> Reply {
    let result = match request {
        Request::Status => Ok(Reply::Status(core.status())),
        Request::Login(login) => core.login(login).await.map(Reply::Status),
        Request::RequestEmailCode {
            server,
            email,
            password,
        } => core
            .request_email_code(&server, &email, &password)
            .await
            .map(|()| Reply::Done),
        Request::Unlock { password } => core.unlock(&password).await.map(Reply::Status),
        Request::Lock => {
            core.lock();
            Ok(Reply::Done)
        }
        Request::Sync => core.sync().await.map(Reply::Status),
        Request::List { trash, address } => core
            .list_matching(trash, address.as_deref())
            .map(Reply::Items),
        Request::Get(query) => core.get(&query).map(|item| Reply::Item(Box::new(item))),
        Request::GetField { query, field } => core.get_field(&query, &field).map(Reply::Value),
        Request::CreateItem(new) => core.create_item(new).await.map(Reply::Summary),
        Request::Edit { query, changes } => core.edit(&query, changes).await.map(Reply::Summary),
        Request::Trash(query) => core.trash(&query).await.map(Reply::Summary),
        Request::Restore(query) => core.restore(&query).await.map(Reply::Summary),
        Request::Delete(query) => core.delete(&query).await.map(Reply::Summary),
        Request::SaveAttachment {
            query,
            attachment,
            destination,
            overwrite,
        } => core
            .save_attachment(
                &query,
                &attachment,
                std::path::Path::new(&destination),
                overwrite,
            )
            .await
            .map(Reply::Saved),
        Request::Attach { query, path } => core
            .attach(&query, std::path::Path::new(&path))
            .await
            .map(Reply::Summary),
        Request::RemoveAttachment { query, attachment } => core
            .remove_attachment(&query, &attachment)
            .await
            .map(Reply::Summary),
        Request::Sends => core.sends().map(Reply::Sends),
        Request::GetSend(which) => core.get_send(&which).map(one_send),
        Request::SendLink(which) => core.send_link(&which).map(Reply::Value),
        Request::CreateSend(new) => core.create_send(new).await.map(one_send),
        Request::EditSend { send, changes } => core.edit_send(&send, changes).await.map(one_send),
        Request::RemoveSendPassword(which) => core.remove_send_password(&which).await.map(one_send),
        Request::DeleteSend(which) => core.delete_send(&which).await.map(one_send),
        Request::SshAgent { enabled, ask } => core.set_ssh_agent(enabled, ask).map(Reply::SshAgent),
        Request::Settings => Ok(Reply::Settings(Box::new(core.settings()))),
        Request::SetSettings(settings) => core
            .set_settings(*settings)
            .map(|()| Reply::Settings(Box::new(core.settings()))),
        Request::SettingsResetTold => {
            core.settings_reset_was_told();
            Ok(Reply::Done)
        }
        Request::FillCandidates { targets, search } => core
            .fill_candidates(&targets, &search)
            .map(Reply::Candidates),
        Request::FillCredential {
            id,
            password,
            wanted,
        } => core
            .fill_credential(&id, password.as_ref().map(|password| password.as_str()))
            .await
            .map(|credential| {
                // Notify the core what was filled so the host can offer or clear any follow-up TOTP code.
                if let Some(wanted) = wanted {
                    core.note_filled(&id, wanted);
                }
                Reply::Credential(credential)
            }),
        Request::Passkeys { rp_id, allowed } => core
            .passkey_candidates(&rp_id, &allowed)
            .map(Reply::Passkeys),
        Request::PasskeyAssert { asked, password } => core
            .passkey_assert(&asked, password.as_ref().map(|password| password.as_str()))
            .await
            .map(Reply::Assertion),
        Request::PasskeyHomes { rp_id, search } => {
            core.passkey_homes(&rp_id, &search).map(Reply::Candidates)
        }
        Request::PasskeyCreate { new, password } => core
            .passkey_create(&new, password.as_ref().map(|password| password.as_str()))
            .await
            .map(Reply::PasskeyCreated),
        Request::BrowserPasskeys { page, asked } => {
            core.browser_passkeys(&page, &asked).map(Reply::Passkeys)
        }
        Request::BrowserPasskeyGet {
            page,
            asked,
            credential_id,
        } => core
            .browser_passkey_get(&page, &asked, &credential_id)
            .await
            .map(Reply::PageAssertion),
        Request::BrowserPasskeyHomes {
            page,
            asked,
            search,
        } => core
            .browser_passkey_homes(&page, &asked, &search)
            .map(|logins| {
                Reply::PageLogins(nw_core::PageLogins {
                    logins,
                    at_once: None,
                })
            }),
        Request::BrowserPasskeyCreate { page, asked, home } => core
            .browser_passkey_create(&page, &asked, home.as_deref())
            .await
            .map(Reply::PageRegistration),
        Request::BrowserLogins {
            page,
            search,
            called,
            filled_before,
        } => core
            .browser_logins(&page, &search, called, filled_before)
            .map(Reply::PageLogins),
        Request::BrowserFill {
            id,
            page,
            fields,
            elsewhere,
        } => core
            .browser_fill(&id, &page, &fields, elsewhere)
            .await
            .map(Reply::PageFills),
        Request::BrowserTyped { tab, page, fields } => {
            core.browser_typed(tab, &page, &fields).map(Reply::Waits)
        }
        Request::BrowserLanded { tab, asks } => {
            core.browser_landed(tab, asks).map(|()| Reply::Done)
        }
        Request::Browser { enabled } => browser(core, enabled),
        Request::AskDeviceUnlock => core.ask_device_unlock().map(Reply::Status),
        Request::Logout => core.logout().map(|()| Reply::Done),
        Request::Stop => {
            stop.notify_one();
            Ok(Reply::Done)
        }
    };
    result.unwrap_or_else(|error| Failure::from(error).into())
}

/// Optionally toggles browser integration, immediately syncs native messaging manifests,
/// and returns the resulting [`BrowserStatus`].
fn browser(core: &Core, enabled: Option<bool>) -> nw_core::Result<Reply> {
    use crate::browsers;

    let paths = core.paths();
    let reachable = browsers::is_what_browsers_reach(paths);
    let told = |error: io::Error| {
        nw_core::Error::Storage(format!(
            "failed to update browser native messaging hosts: {error}"
        ))
    };
    if let Some(enabled) = enabled {
        // Fail before persisting the setting if this build cannot register browser manifests.
        if enabled && reachable {
            browsers::can_tell_browsers(paths).map_err(told)?;
        }
        let mut settings = core.settings();
        settings.browser = enabled;
        core.set_settings(settings)?;
    }
    let enabled = core.settings().browser;
    let program = browsers::browser_program();
    // Skip manifest updates on unsupported builds while still returning status.
    if reachable && browsers::can_tell_browsers(paths).is_ok() {
        let done = match (&program, enabled) {
            (Some(program), true) => browsers::tell_browsers(paths, program).map(|_| ()),
            (None, true) => Ok(()),
            (_, false) => browsers::untell_browsers(paths),
        };
        done.map_err(told)?;
    }
    Ok(Reply::Browser(crate::protocol::BrowserStatus {
        enabled,
        reachable,
        program: program.map(|program| program.to_string_lossy().into_owned()),
        told: if reachable {
            browsers::browsers_told(paths)
                .into_iter()
                .map(str::to_owned)
                .collect()
        } else {
            Vec::new()
        },
    }))
}

fn one_send(send: nw_core::SendView) -> Reply {
    Reply::Send(Box::new(send))
}

async fn send<T: serde::Serialize>(
    write: &mut (impl AsyncWriteExt + Unpin),
    message: &T,
) -> io::Result<()> {
    let mut line = Outgoing(Zeroizing::new(Vec::new()));
    serde_json::to_writer(&mut line, message).map_err(io::Error::other)?;
    io::Write::write_all(&mut line, b"\n")?;
    write.write_all(&line.0).await?;
    write.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn requests_are_read_a_line_at_a_time_and_nothing_of_them_is_left_behind() {
        // Two newline-terminated lines plus a final unterminated line before EOF.
        let sent = b"{\"unlock\":\"the master password\"}\nsecond\nlast".to_vec();
        let mut requests = Requests::new(&sent[..]);
        let mut read = Vec::new();
        while let Some(line) = requests.next(LONGEST_REQUEST).await.unwrap() {
            read.push(line.to_string());
            // Previously read lines must not remain in the pending buffer.
            let kept = String::from_utf8_lossy(&requests.pending).into_owned();
            assert!(!kept.contains("master password"), "{kept}");
        }
        assert_eq!(
            read,
            ["{\"unlock\":\"the master password\"}", "second", "last"]
        );
        assert!(requests.pending.is_empty());
        assert!(requests.next(LONGEST_REQUEST).await.unwrap().is_none());

        // Chunked writes assemble into complete lines.
        let (mut far, near) = tokio::io::duplex(8);
        let writing = tokio::spawn(async move {
            for piece in [&b"a line in "[..], b"three ", b"pieces\nand the next\n"] {
                far.write_all(piece).await.unwrap();
            }
        });
        let mut requests = Requests::new(near);
        assert_eq!(
            requests.next(64).await.unwrap().unwrap().as_str(),
            "a line in three pieces"
        );
        assert_eq!(
            requests.next(64).await.unwrap().unwrap().as_str(),
            "and the next"
        );
        writing.await.unwrap();
        assert!(requests.next(64).await.unwrap().is_none());

        // Oversized lines and invalid UTF-8 are rejected without echoing contents in errors.
        let endless = [b'x'; 100];
        let refused = Requests::new(&endless[..]).next(16).await.unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::InvalidData);
        let mut requests = Requests::new(&b"sixteen of them.\nseventeen of them\n"[..]);
        assert_eq!(requests.next(16).await.unwrap().unwrap().len(), 16);
        let refused = requests.next(16).await.unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::InvalidData);
        let not_text = b"a secret \xff\xfe\n".to_vec();
        let refused = Requests::new(&not_text[..]).next(64).await.unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::InvalidData);
        assert!(!refused.to_string().contains("secret"));
    }

    #[test]
    fn what_goes_out_is_written_whole_however_it_grows() {
        let mut outgoing = Outgoing(Zeroizing::new(Vec::new()));
        let message: Vec<String> = (0..500).map(|number| format!("value {number}")).collect();
        serde_json::to_writer(&mut outgoing, &message).unwrap();
        io::Write::write_all(&mut outgoing, b"\n").unwrap();
        assert_eq!(
            outgoing.0.as_slice(),
            [serde_json::to_vec(&message).unwrap(), b"\n".to_vec()].concat()
        );
    }
}
