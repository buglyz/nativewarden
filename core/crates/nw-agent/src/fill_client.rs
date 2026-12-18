//! Client for the restricted AutoFill socket served by [`serve_fills`](crate::serve_fills).
//!
//! Used by separate AutoFill extension processes (such as macOS's AutoFill Credential
//! Provider extension) that hold no vault or keys of their own and query the host app for
//! status, unlock, matching logins, and selected credentials.
//!
//! Connects lazily and reconnects automatically if the host app restarts. When a peer check
//! is configured, the host's identity is verified before sending any requests (including the
//! master password).

use std::{
    io,
    path::PathBuf,
    thread,
    time::{Duration, Instant},
};

use nw_core::{
    ErrorCode, FillCandidate, FillCredential, FillTarget, FillWanted, NewPasskey, PasskeyAsked,
    PasskeyAssertion, PasskeyCandidate, PasskeyCreated, Status, VaultState,
};

use crate::{
    Client, FillPeerCheck,
    protocol::{NotThat, Reply, Request},
};

/// Timeout and polling interval when waiting for the host app to launch.
const APP_AWAITED_FOR: Duration = Duration::from_secs(10);
const APP_LOOKED_FOR_EVERY: Duration = Duration::from_millis(250);

/// Connection and vault state observed by an AutoFill client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FillState {
    /// Host app is not running or cannot be reached.
    Unreachable,
    /// Host app speaks an incompatible protocol version (mid-update mismatch).
    Incompatible,
    /// Socket peer failed the trust check; nothing was sent to it.
    Untrusted,
    /// No account is logged in.
    LoggedOut,
    /// Vault is locked.
    Locked,
    /// Vault is unlocked.
    Unlocked,
}

/// Error returned when an AutoFill request does not succeed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unanswered {
    /// Host app is unreachable.
    Unreachable,
    /// Host app speaks an incompatible protocol version.
    Incompatible,
    /// Socket peer failed the trust check.
    Untrusted,
    /// Host app rejected the request with this error code; see [`FillClient::message`] for
    /// the human-readable error message.
    Failed(ErrorCode),
    /// Host app returned an unexpected reply type.
    Unexpected,
}

/// AutoFill client communicating with the host app over its dedicated fill socket.
pub struct FillClient {
    socket: PathBuf,
    /// Optional peer-verification callback to confirm the socket belongs to the host app.
    peers: Option<FillPeerCheck>,
    client: Option<Client>,
    targets: Vec<FillTarget>,
    /// Human-readable message from the last failed request.
    message: Option<String>,
    /// Email address of the currently open account, as last reported by the host.
    account: Option<String>,
    /// Whether biometric/device unlock is available, as last reported by the host.
    device_unlock: bool,
}

impl FillClient {
    /// Creates a new `FillClient` targeting `socket`. Does not connect until the first call.
    /// When `peers` is provided, verifies the peer identity before sending any request.
    pub fn new(socket: impl Into<PathBuf>, peers: Option<FillPeerCheck>) -> Self {
        Self {
            socket: socket.into(),
            peers,
            client: None,
            targets: Vec::new(),
            message: None,
            account: None,
            device_unlock: false,
        }
    }

    /// Adds a target URL or app domain used to filter AutoFill candidates.
    pub fn add_target(&mut self, target: FillTarget) {
        self.targets.push(target);
    }

    /// Returns the account email address last reported by the host app.
    pub fn account(&self) -> Option<&str> {
        self.account.as_deref()
    }

    /// Returns whether the host app currently supports device/biometric unlock.
    pub fn offers_device_unlock(&self) -> bool {
        self.device_unlock
    }

    /// Returns the human-readable error message from the last failed request, if any.
    pub fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }

    /// Queries the current vault and connection state from the host app.
    pub fn state(&mut self) -> FillState {
        match self.status(|| Request::Status) {
            Ok(state) => state,
            Err(Unanswered::Incompatible) => FillState::Incompatible,
            Err(Unanswered::Untrusted) => FillState::Untrusted,
            Err(_) => FillState::Unreachable,
        }
    }

    /// Polls until the host app is reachable and trusted (e.g., right after launching it),
    /// or until the startup timeout expires. Blocks the calling thread.
    pub fn wait_for_app(&mut self) -> FillState {
        let started = Instant::now();
        loop {
            let state = self.state();
            let waiting = matches!(state, FillState::Unreachable | FillState::Untrusted);
            if !waiting || started.elapsed() >= APP_AWAITED_FOR {
                return state;
            }
            thread::sleep(APP_LOOKED_FOR_EVERY);
        }
    }

    /// Requests the host app to initiate device/biometric unlock. Returns immediately once
    /// the request is accepted; the vault may still be locked until the user completes the
    /// system prompt.
    pub fn ask_device_unlock(&mut self) -> Result<(), Unanswered> {
        self.status(|| Request::AskDeviceUnlock).map(|_| ())
    }

    /// Unlocks the host app's vault with the master password.
    pub fn unlock(&mut self, password: &str) -> Result<(), Unanswered> {
        self.status(|| Request::Unlock {
            password: password.to_owned().into(),
        })
        .map(|_| ())
    }

    /// Queries AutoFill candidates matching the added targets, or across the whole vault when
    /// `search` is non-empty. When `with_code` is `true`, only returns logins with a TOTP key.
    pub fn candidates(
        &mut self,
        search: &str,
        with_code: bool,
    ) -> Result<Vec<FillCandidate>, Unanswered> {
        let targets = self.targets.clone();
        let candidates = self
            .ask(|| Request::FillCandidates {
                targets: targets.clone(),
                search: search.to_owned(),
            })?
            .candidates()
            .map_err(unexpected)?;
        Ok(candidates
            .into_iter()
            // When filling a verification code, exclude logins that have no TOTP secret.
            .filter(|candidate| candidate.has_code || !with_code)
            .collect())
    }

    /// Fetches the decrypted credential for `id`. Pass `password` when master password
    /// reprompt is required. `wanted` notifies the host whether a password or TOTP code was
    /// filled so it can offer or dismiss any follow-up verification code notification.
    pub fn credential(
        &mut self,
        id: &str,
        password: Option<&str>,
        wanted: FillWanted,
    ) -> Result<FillCredential, Unanswered> {
        self.ask(|| Request::FillCredential {
            id: id.to_owned(),
            password: password.map(|password| password.to_owned().into()),
            wanted: Some(wanted),
        })?
        .credential()
        .map_err(unexpected)
    }

    /// Queries the passkeys that can answer a sign-in request for the relying party `rp_id`:
    /// those among `allowed` (credential IDs in base64url), or with none named, those that
    /// need no naming.
    pub fn passkeys(
        &mut self,
        rp_id: &str,
        allowed: &[String],
    ) -> Result<Vec<PasskeyCandidate>, Unanswered> {
        self.ask(|| Request::Passkeys {
            rp_id: rp_id.to_owned(),
            allowed: allowed.to_vec(),
        })?
        .passkeys()
        .map_err(unexpected)
    }

    /// Signs in with a passkey. Pass `password` when the login requires master password
    /// reprompt.
    pub fn passkey_assert(
        &mut self,
        asked: &PasskeyAsked,
        password: Option<&str>,
    ) -> Result<PasskeyAssertion, Unanswered> {
        self.ask(|| Request::PasskeyAssert {
            asked: asked.clone(),
            password: password.map(|password| password.to_owned().into()),
        })?
        .assertion()
        .map_err(unexpected)
    }

    /// Queries the logins a new passkey for the relying party `rp_id` could be kept in, or
    /// with `search` the logins it finds anywhere in the vault.
    pub fn passkey_homes(
        &mut self,
        rp_id: &str,
        search: &str,
    ) -> Result<Vec<FillCandidate>, Unanswered> {
        self.ask(|| Request::PasskeyHomes {
            rp_id: rp_id.to_owned(),
            search: search.to_owned(),
        })?
        .candidates()
        .map_err(unexpected)
    }

    /// Creates a passkey and saves it where `new` says. Pass `password` when that is a login
    /// that requires master password reprompt.
    pub fn passkey_create(
        &mut self,
        new: &NewPasskey,
        password: Option<&str>,
    ) -> Result<PasskeyCreated, Unanswered> {
        self.ask(|| Request::PasskeyCreate {
            new: new.clone(),
            password: password.map(|password| password.to_owned().into()),
        })?
        .passkey_created()
        .map_err(unexpected)
    }

    /// Sends a status-returning request and updates cached account/device-unlock state.
    fn status(&mut self, request: impl Fn() -> Request) -> Result<FillState, Unanswered> {
        let status = self.ask(request)?.status().map_err(unexpected)?;
        Ok(self.note(&status))
    }

    /// Sends a request over the cached connection, reconnecting once if the connection was
    /// dropped (for example after the host app restarted).
    fn ask(&mut self, request: impl Fn() -> Request) -> Result<Reply, Unanswered> {
        self.message = None;
        for attempt in 0..2 {
            if self.client.is_none() {
                let peers = self.peers.as_ref().map(|check| check.as_ref());
                match Client::connect_for_fills(&self.socket, peers) {
                    Ok(client) if client.is_compatible() => self.client = Some(client),
                    Ok(_) => return Err(Unanswered::Incompatible),
                    Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                        return Err(Unanswered::Untrusted);
                    }
                    Err(_) => return Err(Unanswered::Unreachable),
                }
            }
            let Some(client) = &mut self.client else {
                return Err(Unanswered::Unreachable);
            };
            match client.call(request()) {
                Ok(Reply::Failure(failure)) => {
                    self.message = Some(failure.message);
                    return Err(Unanswered::Failed(failure.code));
                }
                Ok(reply) => return Ok(reply),
                Err(_) if attempt == 0 => self.client = None,
                Err(_) => {
                    self.client = None;
                    return Err(Unanswered::Unreachable);
                }
            }
        }
        Err(Unanswered::Unreachable)
    }

    fn note(&mut self, status: &Status) -> FillState {
        self.account = status.email.clone();
        self.device_unlock = status.device_unlock;
        match status.state {
            VaultState::LoggedOut => FillState::LoggedOut,
            VaultState::Locked => FillState::Locked,
            VaultState::Unlocked => FillState::Unlocked,
        }
    }
}

/// Maps unexpected reply mismatches; `Reply::Failure` is already handled inside `ask`.
fn unexpected(_: NotThat) -> Unanswered {
    Unanswered::Unexpected
}
