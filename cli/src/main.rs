//! `nw`, the NativeWarden command-line interface.
//!
//! A thin client of the local agent in `nw-agent`. Every subcommand except `agent` connects to
//! the running agent (starting one in the background if needed), sends one or two IPC requests,
//! and formats the result. All vault logic lives in `nw-core`.
//!
//! When launched by a web browser for the NativeWarden extension, `nw` switches to native
//! messaging host mode (see `browser`).

mod agent;
mod browser;
mod send;
mod terminal;

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use nw_agent::{
    Client,
    protocol::{Failure, NotThat, Reply, Request},
};
use nw_core::{
    Change, ErrorCode, FieldInput, FieldSelector, ItemKind, ItemQuery, ItemSummary, LoginRequest,
    NewItem, PasswordWishes, Property, ServerUrls, Settings, TwoFactorAnswer, TwoFactorProvider,
    UriInput,
};

/// Binary name read from Cargo so renaming the executable is a manifest-only change.
const NAME: &str = env!("CARGO_BIN_NAME");

const EXIT_CODES: &str = "\
Exit codes:
  0  Success
  1  Server error or internal failure
  2  Invalid command-line arguments or input
  3  No matching item or field found
  4  Multiple items matched (ambiguous query)
  5  Vault is locked and cannot prompt for the master password
  6  Not logged in, or session expired
  7  Invalid password/code, or authentication step still required
  8  Could not reach the server

Only the requested value is written to stdout. Prompts go to the terminal and
diagnostics to stderr, so `VALUE=$(nw get ITEM)` captures only the value.";

#[derive(Parser)]
#[command(
    name = NAME,
    version,
    about = "An unofficial command-line client for Bitwarden and Vaultwarden",
    after_help = EXIT_CODES
)]
struct Cli {
    /// Never prompt on the terminal; exit with a non-zero status instead
    #[arg(long, global = true)]
    no_prompt: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Log in to a server, sync the vault, and unlock it
    Login {
        /// Server URL [default: Bitwarden cloud]
        #[arg(long)]
        server: Option<String>,
        /// Account email address
        #[arg(long)]
        email: Option<String>,
        /// Read the master password from the first line of stdin
        #[arg(long)]
        password_stdin: bool,
        /// Two-step login code (for non-interactive use)
        #[arg(long)]
        code: Option<String>,
        /// Two-step login method to use when multiple are enabled
        #[arg(long, value_enum)]
        method: Option<Method>,
        /// Allow logging in over plain HTTP (sends credentials unencrypted; not needed for localhost)
        #[arg(long)]
        allow_unencrypted: bool,
    },
    /// Log out and remove local account data
    Logout,
    /// Unlock the vault with your master password
    Unlock {
        /// Read the master password from the first line of stdin
        #[arg(long)]
        password_stdin: bool,
    },
    /// Lock the vault
    Lock,
    /// Sync the vault with the server
    Sync,
    /// Show login account and vault lock status
    Status {
        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// List items in the vault
    List {
        /// Output as JSON
        #[arg(long)]
        json: bool,
        /// Include items in the trash
        #[arg(long)]
        trash: bool,
        /// Only list logins matching this URL (using each login's URI match rules)
        #[arg(long = "for", value_name = "ADDRESS", conflicts_with = "trash")]
        address: Option<String>,
    },
    /// Print a field from an item (defaults to its password)
    ///
    /// ITEM matches an item's exact name, ID, or one of its URI hosts. If multiple items match,
    /// nothing is printed and the command exits with code 4 so scripts never receive the wrong
    /// secret.
    Get {
        /// Item name, ID, or URI host
        item: String,
        /// Field to print: password, username, totp, uri, notes, or a custom, card, identity, or
        /// SSH key field name
        #[arg(long, short)]
        field: Option<String>,
        /// Output the full item as JSON
        #[arg(long, conflicts_with = "field")]
        json: bool,
        /// Filter logins by exact username
        #[arg(long)]
        username: Option<String>,
        /// Filter items by exact folder name
        #[arg(long)]
        folder: Option<String>,
    },
    /// Add a new item to the vault
    ///
    /// Command-line arguments may be visible to other local processes and saved in your shell
    /// history. Passwords cannot be passed as arguments—use --password-stdin or --generate
    /// instead. Pass other secrets (TOTP keys, card security codes, hidden fields) via
    /// --values-stdin.
    Add {
        /// Name for the new item
        name: String,
        /// Item type
        #[arg(long = "type", value_enum, default_value_t = Kind::Login)]
        kind: Kind,
        /// Card or identity field as NAME=VALUE (repeatable).
        /// Card fields: cardholder, brand, number, exp-month, exp-year, code.
        /// Identity fields: title, first-name, middle-name, last-name, username, company, ssn,
        /// passport, license, email, phone, address1, address2, address3, city, state,
        /// postal-code, country
        #[arg(long = "set", value_name = "NAME=VALUE")]
        parts: Vec<String>,
        /// Read the card number from the first line of stdin
        #[arg(long, group = "from_stdin")]
        number_stdin: bool,
        /// Read an SSH private key from stdin instead of generating a new key
        #[arg(long, group = "from_stdin")]
        private_key_stdin: bool,
        /// Read notes from stdin
        #[arg(long, group = "from_stdin", conflicts_with = "notes")]
        notes_stdin: bool,
        /// Read NAME=VALUE lines from stdin to keep secrets off the command line.
        /// Supported names: `password`, `totp`, any --set field name, `field:NAME`, or
        /// `hidden-field:NAME`
        #[arg(long, group = "from_stdin")]
        values_stdin: bool,
        /// Require master password reprompt before apps show this item's secrets
        #[arg(long)]
        ask_again: bool,
        /// Login username
        #[arg(long)]
        username: Option<String>,
        /// Read the password from the first line of stdin
        #[arg(long, group = "from_stdin", conflicts_with = "generate")]
        password_stdin: bool,
        /// Generate a random password
        #[arg(long)]
        generate: bool,
        #[command(flatten)]
        generator: GeneratorOptions,
        /// Login URL or URI (repeatable)
        #[arg(long = "uri")]
        uris: Vec<String>,
        /// Authenticator key (base32 secret or otpauth:// URI)
        #[arg(long)]
        totp: Option<String>,
        /// Item notes
        #[arg(long)]
        notes: Option<String>,
        /// Existing folder name to place the item in
        #[arg(long)]
        folder: Option<String>,
        /// Mark the item as a favorite
        #[arg(long)]
        favorite: bool,
        /// Custom text field as NAME=VALUE (repeatable)
        #[arg(long = "field", value_name = "NAME=VALUE")]
        fields: Vec<String>,
        /// Custom hidden field as NAME=VALUE (repeatable)
        #[arg(long = "hidden-field", value_name = "NAME=VALUE")]
        hidden_fields: Vec<String>,
    },
    /// Edit an existing item
    ///
    /// Only the options you specify are updated. All other fields—including data this version
    /// does not recognize—are preserved when saving to the server.
    Edit {
        /// Item name, ID, or URI host
        item: String,
        /// Rename the item
        #[arg(long)]
        name: Option<String>,
        /// Set the username
        #[arg(long, conflicts_with = "no_username")]
        username: Option<String>,
        /// Clear the username
        #[arg(long)]
        no_username: bool,
        /// Read a new password from the first line of stdin
        #[arg(long, conflicts_with_all = ["generate", "no_password"])]
        password_stdin: bool,
        /// Generate a new password
        #[arg(long, conflicts_with = "no_password")]
        generate: bool,
        /// Clear the password
        #[arg(long)]
        no_password: bool,
        #[command(flatten)]
        generator: GeneratorOptions,
        /// Set the authenticator key
        #[arg(long, conflicts_with = "no_totp")]
        totp: Option<String>,
        /// Clear the authenticator key
        #[arg(long)]
        no_totp: bool,
        /// Set notes
        #[arg(long, conflicts_with = "no_notes")]
        notes: Option<String>,
        /// Clear notes
        #[arg(long)]
        no_notes: bool,
        /// Set a card or identity field as NAME=VALUE (repeatable; see `add --help` for names)
        #[arg(long = "set", value_name = "NAME=VALUE")]
        parts: Vec<String>,
        /// Clear a card or identity field (repeatable)
        #[arg(long = "unset", value_name = "NAME")]
        no_parts: Vec<String>,
        /// Read a new card number from the first line of stdin
        #[arg(long, conflicts_with = "password_stdin")]
        number_stdin: bool,
        /// Read NAME=VALUE lines from stdin to keep secrets off the command line.
        /// Supported names: `password`, `totp`, any --set field name, `field:NAME`, or
        /// `hidden-field:NAME`
        #[arg(long, conflicts_with_all = ["password_stdin", "number_stdin"])]
        values_stdin: bool,
        /// Require master password reprompt before apps show this item's secrets
        #[arg(long, conflicts_with = "no_ask_again")]
        ask_again: bool,
        /// Disable master password reprompt for this item
        #[arg(long)]
        no_ask_again: bool,
        /// Add a URI (repeatable)
        #[arg(long = "add-uri", value_name = "URI")]
        add_uris: Vec<String>,
        /// Remove a URI (repeatable)
        #[arg(long = "remove-uri", value_name = "URI")]
        remove_uris: Vec<String>,
        /// Move the item to an existing folder
        #[arg(long, conflicts_with = "no_folder")]
        folder: Option<String>,
        /// Remove the item from its folder
        #[arg(long)]
        no_folder: bool,
        /// Mark the item as a favorite
        #[arg(long, conflicts_with = "no_favorite")]
        favorite: bool,
        /// Remove from favorites
        #[arg(long)]
        no_favorite: bool,
        /// Add or update a custom text field as NAME=VALUE
        #[arg(long = "field", value_name = "NAME=VALUE")]
        fields: Vec<String>,
        /// Add or update a custom hidden field as NAME=VALUE
        #[arg(long = "hidden-field", value_name = "NAME=VALUE")]
        hidden_fields: Vec<String>,
        /// Remove a custom field by name
        #[arg(long = "remove-field", value_name = "NAME")]
        remove_fields: Vec<String>,
        /// Remove the login's passkey (the website keeps its half, so signing in there with a
        /// passkey stops working until you create a new one)
        #[arg(long)]
        remove_passkey: bool,
    },
    /// Move an item to the trash (or delete it permanently)
    Rm {
        /// Item name, ID, or URI host
        item: String,
        /// Permanently delete the item instead of moving it to the trash (cannot be undone)
        #[arg(long)]
        permanent: bool,
        /// Match an item in the trash for permanent deletion
        #[arg(long, requires = "permanent")]
        trash: bool,
    },
    /// Restore an item from the trash
    Restore {
        /// Name or ID of an item in the trash
        item: String,
    },
    /// List, download, upload, or remove item attachments
    Attachment {
        /// Item name, ID, or URI host
        item: String,
        /// Attachment filename or ID to download (omit to list attachments)
        file: Option<String>,
        /// Attach a file to the item (encrypted locally before upload)
        #[arg(long, value_name = "FILE", conflicts_with_all = ["file", "output", "force", "remove"])]
        add: Option<std::path::PathBuf>,
        /// Permanently remove an attachment by filename or ID
        #[arg(long, value_name = "ATTACHMENT", conflicts_with_all = ["file", "output", "force"])]
        remove: Option<String>,
        /// Output file or directory [default: current directory]
        #[arg(long, short)]
        output: Option<std::path::PathBuf>,
        /// Overwrite the output file if it already exists
        #[arg(long)]
        force: bool,
    },
    /// Generate and print a random password
    Generate {
        #[command(flatten)]
        generator: GeneratorOptions,
    },
    /// Create and manage Bitwarden Sends (encrypted text or file links)
    ///
    /// Anyone with a Send link can open it without an account. Content is encrypted locally with
    /// a key stored only in the link, and deleted by the server on the scheduled date (7 days by
    /// default).
    Send {
        #[command(subcommand)]
        action: send::Action,
    },
    /// Expose SSH keys from the vault to ssh and git
    ///
    /// With no subcommand, shows SSH agent status and setup instructions. Private keys never
    /// leave the vault: ssh receives public keys and per-request signatures. Manage keys as
    /// vault items with `add` and `rm` rather than `ssh-add`.
    SshAgent {
        #[command(subcommand)]
        action: Option<SshAgentAction>,
        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Configure browser extension integration
    ///
    /// With no subcommand, shows whether browser integration is enabled and which browsers are
    /// configured. The extension stores no vault data; browsers launch `nw` to query the running
    /// agent for logins matching the active page.
    Browser {
        #[command(subcommand)]
        action: Option<BrowserAction>,
        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// View or update settings
    ///
    /// With no subcommand, lists all settings and their current values. The settings file is
    /// signed with your vault key, so changes must be made through `nw` or the app while
    /// unlocked—external edits reset all settings to their defaults on the next unlock.
    Settings {
        #[command(subcommand)]
        action: Option<SettingsAction>,
        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Run the background agent in the foreground, or stop it
    ///
    /// The agent holds the unlocked vault between commands and starts automatically on demand.
    /// Use this subcommand only to run it in the foreground or stop it manually.
    Agent {
        #[command(subcommand)]
        action: Option<AgentAction>,
        /// Detach from the terminal (internal flag used for auto-start)
        #[arg(long, hide = true)]
        detach: bool,
    },
}

/// Password generator overrides. Unspecified options fall back to saved generator settings.
#[derive(clap::Args)]
struct GeneratorOptions {
    /// Password length [default: from settings, 20]
    #[arg(long)]
    length: Option<usize>,
    /// Include lowercase letters
    #[arg(long, conflicts_with = "no_lowercase")]
    lowercase: bool,
    /// Exclude lowercase letters
    #[arg(long)]
    no_lowercase: bool,
    /// Include uppercase letters
    #[arg(long, conflicts_with = "no_uppercase")]
    uppercase: bool,
    /// Exclude uppercase letters
    #[arg(long)]
    no_uppercase: bool,
    /// Include digits
    #[arg(long, conflicts_with = "no_digits")]
    digits: bool,
    /// Exclude digits
    #[arg(long)]
    no_digits: bool,
    /// Include symbols
    #[arg(long, conflicts_with = "no_symbols")]
    symbols: bool,
    /// Exclude symbols
    #[arg(long)]
    no_symbols: bool,
    /// Allow ambiguous characters (l, I, O, 1, 0)
    #[arg(long, conflicts_with = "no_ambiguous")]
    ambiguous: bool,
    /// Exclude ambiguous characters (l, I, O, 1, 0)
    #[arg(long)]
    no_ambiguous: bool,
}

impl GeneratorOptions {
    /// Generates a password by applying CLI overrides on top of saved generator settings.
    fn generate(&self, settings: &Settings) -> Result<String, Problem> {
        // Explicit opt-in, explicit opt-out, or inherit from settings.
        let said = |yes: bool, no: bool| match (yes, no) {
            (true, _) => Some(true),
            (_, true) => Some(false),
            _ => None,
        };
        let wishes = PasswordWishes {
            length: self.length,
            lowercase: said(self.lowercase, self.no_lowercase),
            uppercase: said(self.uppercase, self.no_uppercase),
            digits: said(self.digits, self.no_digits),
            symbols: said(self.symbols, self.no_symbols),
            avoid_ambiguous: said(self.no_ambiguous, self.ambiguous),
        };
        Ok(nw_core::generate_password(
            &settings.generator.with(&wishes),
        )?)
    }
}

/// Supported two-step login methods.
#[derive(Clone, Copy, clap::ValueEnum)]
enum Method {
    /// Authenticator app (TOTP)
    Authenticator,
    /// Verification code sent by email
    Email,
    /// YubiKey OTP
    Yubikey,
}

impl Method {
    fn provider(self) -> TwoFactorProvider {
        match self {
            Method::Authenticator => TwoFactorProvider::Authenticator,
            Method::Email => TwoFactorProvider::Email,
            Method::Yubikey => TwoFactorProvider::Yubikey,
        }
    }
}

#[derive(Subcommand)]
enum SettingsAction {
    /// Update a setting
    Set {
        /// Setting name as shown by `nw settings`
        name: String,
        /// New value (number, true/false, or keyword depending on the setting)
        value: String,
    },
}

#[derive(Subcommand)]
enum BrowserAction {
    /// Enable browser integration and register native messaging manifests for installed browsers
    On,
    /// Disable browser integration and remove registered native messaging manifests
    Off,
    /// Print the native messaging host manifest for manual browser setup
    ///
    /// Chromium-based browsers look for `app.nativewarden.json` in their NativeMessagingHosts
    /// directory (or via the Windows registry).
    Manifest {
        /// Print the Firefox manifest format instead of Chromium's
        #[arg(long)]
        firefox: bool,
    },
}

#[derive(Subcommand)]
enum SshAgentAction {
    /// Enable the SSH agent
    On {
        /// When to prompt before signing with a key (prompts require the desktop app; use
        /// `never` for CLI-only use)
        #[arg(long, value_enum)]
        ask: Option<Ask>,
    },
    /// Disable the SSH agent
    Off,
}

/// SSH key usage confirmation policy.
#[derive(Clone, Copy, clap::ValueEnum)]
enum Ask {
    /// Prompt before every signing request
    Always,
    /// Prompt once per key after each unlock
    UntilLocked,
    /// Never prompt while the vault is unlocked
    Never,
}

#[derive(Subcommand)]
enum AgentAction {
    /// Stop the running agent and lock the vault
    Stop,
}

/// Command failure carrying an error code, user-facing message, and optional ambiguous matches.
pub(crate) struct Problem {
    pub(crate) code: ErrorCode,
    pub(crate) message: String,
    pub(crate) candidates: Vec<ItemSummary>,
}

impl From<Failure> for Problem {
    fn from(failure: Failure) -> Self {
        Self {
            code: failure.code,
            message: failure.message,
            candidates: failure.candidates,
        }
    }
}

impl From<NotThat> for Problem {
    fn from(not_that: NotThat) -> Self {
        match not_that {
            NotThat::Failed(failure) => failure.into(),
            NotThat::Unexpected => unexpected(),
        }
    }
}

impl From<nw_core::Error> for Problem {
    fn from(error: nw_core::Error) -> Self {
        Failure::from(error).into()
    }
}

pub(crate) fn internal(message: String) -> Problem {
    Problem {
        code: ErrorCode::Internal,
        message,
        candidates: Vec::new(),
    }
}

fn invalid(message: impl Into<String>) -> Problem {
    Problem {
        code: ErrorCode::InvalidInput,
        message: message.into(),
        candidates: Vec::new(),
    }
}

fn exit_code(code: ErrorCode) -> u8 {
    match code {
        ErrorCode::Server | ErrorCode::Unsupported | ErrorCode::Internal => 1,
        ErrorCode::InvalidInput => 2,
        ErrorCode::NotFound | ErrorCode::NoSuchField => 3,
        ErrorCode::Ambiguous => 4,
        ErrorCode::Locked => 5,
        ErrorCode::NotLoggedIn | ErrorCode::SessionExpired => 6,
        ErrorCode::InvalidCredentials
        | ErrorCode::WrongPassword
        | ErrorCode::PasswordRequired
        | ErrorCode::TwoFactorRequired
        | ErrorCode::DeviceVerificationRequired
        | ErrorCode::InvalidCode => 7,
        ErrorCode::Network => 8,
    }
}

fn main() -> ExitCode {
    // Prevent core dumps since this process handles master passwords and printed secrets.
    nw_agent::keep_memory_out_of_core_files();
    // When launched by a browser for native messaging, switch to browser host mode instead of
    // parsing CLI arguments.
    let arguments: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();
    if nw_core::browser_caller(&arguments).is_some() {
        return browser::run();
    }
    if nw_core::looks_like_a_browser(&arguments) {
        eprintln!("{NAME}: unrecognized browser extension; refusing connection.");
        return ExitCode::from(2);
    }
    #[cfg(unix)]
    end_quietly_when_output_is_closed();
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(problem) => {
            eprintln!("{NAME}: {}", problem.message);
            for candidate in &problem.candidates {
                eprintln!("  {}", terminal::describe(candidate));
            }
            match problem.code {
                // List ambiguous matches and show how to disambiguate them.
                ErrorCode::Ambiguous if !problem.candidates.is_empty() => {
                    eprintln!("Specify an ID, or filter with --username or --folder.")
                }
                ErrorCode::NotLoggedIn => eprintln!("Log in with `{NAME} login`."),
                _ => {}
            }
            ExitCode::from(exit_code(problem.code))
        }
    }
}

/// Restores default SIGPIPE handling so closing stdout exits cleanly like standard Unix tools.
///
/// Rust ignores SIGPIPE by default and turns closed-pipe writes into errors, which would print
/// a panic message in pipelines like `nw list | head -1`. The agent overrides this back to
/// `SIG_IGN` so a disconnected client does not terminate the daemon.
#[cfg(unix)]
fn end_quietly_when_output_is_closed() {
    // SAFETY: called once at startup on the main thread; restores default SIGPIPE disposition.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

fn run(cli: Cli) -> Result<ExitCode, Problem> {
    let prompting = !cli.no_prompt;
    match cli.command {
        Command::Agent {
            action: None,
            detach,
        } => agent::run(detach),
        Command::Agent {
            action: Some(AgentAction::Stop),
            ..
        } => agent::stop(&nw_agent::default_paths()?),
        Command::Login {
            server,
            email,
            password_stdin,
            code,
            method,
            allow_unencrypted,
        } => login(
            server,
            email,
            password_stdin,
            code,
            method,
            allow_unencrypted,
            prompting,
        ),
        Command::Logout => {
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            done(call(&mut client, Request::Logout)?)?;
            println!("Logged out.");
            Ok(ExitCode::SUCCESS)
        }
        Command::Unlock { password_stdin } => {
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            if password_stdin {
                let password = terminal::line_from_stdin()?;
                let password = password.into();
                let now = status(call(&mut client, Request::Unlock { password })?)?;
                tell_of_reset(&mut client, &now);
            } else {
                // Check status first to avoid prompting if already unlocked or logged out.
                let current = status(call(&mut client, Request::Status)?)?;
                match current.state {
                    nw_core::VaultState::Unlocked => {}
                    nw_core::VaultState::LoggedOut => {
                        return Err(nw_core::Error::NotLoggedIn.into());
                    }
                    nw_core::VaultState::Locked => unlock_interactively(&mut client, prompting)?,
                }
            }
            println!("The vault is unlocked.");
            Ok(ExitCode::SUCCESS)
        }
        Command::Lock => {
            // If no agent is running, no keys are in memory.
            if let Some(mut client) = agent::connect_if_running(&nw_agent::default_paths()?)? {
                done(call(&mut client, Request::Lock)?)?;
            }
            println!("The vault is locked.");
            Ok(ExitCode::SUCCESS)
        }
        Command::Sync => {
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            status(call(&mut client, Request::Sync)?)?;
            println!("The vault is up to date.");
            Ok(ExitCode::SUCCESS)
        }
        Command::SshAgent { action, json } => {
            let (enabled, ask) = match action {
                None => (None, None),
                Some(SshAgentAction::Off) => (Some(false), None),
                Some(SshAgentAction::On { ask }) => (
                    Some(true),
                    ask.map(|ask| match ask {
                        Ask::Always => nw_core::SshAsk::Always,
                        Ask::UntilLocked => nw_core::SshAsk::UntilLocked,
                        Ask::Never => nw_core::SshAsk::Never,
                    }),
                ),
            };
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            // Changing SSH agent settings requires an unlocked vault; checking status does not.
            let agent = call_unlocked(&mut client, prompting, || Request::SshAgent {
                enabled,
                ask,
            })?
            .ssh_agent()?;
            let setup = nw_core::SshSetup::at(&agent.address);
            if json {
                print_json(&serde_json::json!({
                    "enabled": agent.enabled,
                    "ask": agent.ask,
                    "address": agent.address,
                    "can_ask": agent.can_ask,
                    "keys": agent.keys,
                    "shell": setup.shell,
                    "config": setup.config,
                }))?;
            } else {
                terminal::print_ssh_agent(&agent, &setup);
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Browser {
            action: Some(BrowserAction::Manifest { firefox }),
            ..
        } => {
            let program = nw_agent::browser_program()
                .ok_or_else(|| internal("cannot locate current executable".into()))?;
            let kind = if firefox {
                nw_core::BrowserKind::Firefox
            } else {
                nw_core::BrowserKind::Chromium
            };
            print!(
                "{}",
                nw_core::browser_manifest(kind, &program.to_string_lossy())
            );
            Ok(ExitCode::SUCCESS)
        }
        Command::Browser { action, json } => {
            let enabled = match action {
                None => None,
                Some(BrowserAction::On) => Some(true),
                Some(BrowserAction::Off) => Some(false),
                Some(BrowserAction::Manifest { .. }) => None,
            };
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            // Enabling or disabling browser integration modifies settings and requires an unlocked
            // vault; checking status does not.
            let browser = call_unlocked(&mut client, prompting, || Request::Browser { enabled })?
                .browser()?;
            if json {
                print_json(&browser)?;
            } else {
                terminal::print_browser(&browser);
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Status { json } => {
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            let current = status(call(&mut client, Request::Status)?)?;
            if json {
                print_json(&current)?;
            } else {
                terminal::print_status(&current);
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::List {
            json,
            trash,
            address,
        } => {
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            // Filtering by trash state and URL matching is handled by nw-core.
            let reply = call_unlocked(&mut client, prompting, || Request::List {
                trash,
                address: address.clone(),
            })?;
            let items = reply.items()?;
            if json {
                print_json(&items)?;
            } else {
                for item in &items {
                    println!(
                        "{}\t{}\t{}",
                        item.name,
                        item.username.as_deref().unwrap_or_default(),
                        item.folder.as_deref().unwrap_or_default()
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Attachment {
            item,
            file,
            add,
            remove,
            output,
            force,
        } => {
            let query = ItemQuery {
                text: item,
                ..ItemQuery::default()
            };
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            if let Some(path) = add {
                // Resolve to an absolute path because the agent runs in a different working
                // directory.
                let path = std::path::absolute(&path)
                    .map_err(|error| invalid(format!("cannot resolve file path: {error}")))?;
                let reply = call_unlocked(&mut client, prompting, || Request::Attach {
                    query: query.clone(),
                    path: path.to_string_lossy().into_owned(),
                })?;
                return changed("Attached to", reply);
            }
            if let Some(attachment) = remove {
                let reply = call_unlocked(&mut client, prompting, || Request::RemoveAttachment {
                    query: query.clone(),
                    attachment: attachment.clone(),
                })?;
                return changed("Removed from", reply);
            }
            let Some(file) = file else {
                let reply = call_unlocked(&mut client, prompting, || Request::Get(query.clone()))?;
                let item = reply.item()?;
                for attachment in &item.attachments {
                    let size = attachment
                        .size
                        .map(|size| size.to_string())
                        .unwrap_or_default();
                    println!("{}\t{size}\t{}", attachment.file_name, attachment.id);
                }
                return Ok(ExitCode::SUCCESS);
            };
            // Resolve to an absolute path because the agent runs in a different working directory.
            let destination = std::path::absolute(output.unwrap_or_else(|| ".".into()))
                .map_err(|error| invalid(format!("cannot resolve destination path: {error}")))?;
            let reply = call_unlocked(&mut client, prompting, || Request::SaveAttachment {
                query: query.clone(),
                attachment: file.clone(),
                destination: destination.to_string_lossy().into_owned(),
                overwrite: force,
            })?;
            let saved = reply.saved()?;
            println!("{}", saved.path);
            Ok(ExitCode::SUCCESS)
        }
        Command::Generate { generator } => {
            // Use saved generator settings only when an unlocked vault has verified their
            // signature. Otherwise fall back to defaults without prompting for the master
            // password.
            let paths = nw_agent::default_paths()?;
            let settings = match agent::connect_if_running(&paths)? {
                Some(mut client) => {
                    let current = status(call(&mut client, Request::Status)?)?;
                    if current.state == nw_core::VaultState::Unlocked {
                        Some(*call(&mut client, Request::Settings)?.settings()?)
                    } else {
                        None
                    }
                }
                None => None,
            };
            let settings = settings.unwrap_or_else(|| {
                if Settings::are_written(&paths) {
                    eprintln!(
                        "{NAME}: vault is not unlocked; using default password generator \
                         settings. Unlock the vault first to use your saved settings."
                    );
                }
                Settings::default()
            });
            println!("{}", generator.generate(&settings)?);
            Ok(ExitCode::SUCCESS)
        }
        Command::Settings { action, json } => {
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            // Reading or updating settings requires an unlocked vault to verify and sign them.
            let settings = settings_of_open_vault(&mut client, prompting)?;
            let settings = match action {
                None => settings,
                Some(SettingsAction::Set { name, value }) => {
                    let wanted = with_setting(&settings, &name, &value)?;
                    let now = *call_unlocked(&mut client, prompting, || {
                        Request::SetSettings(Box::new(wanted.clone()))
                    })?
                    .settings()?;
                    if !json {
                        let listed = listed_settings(&now)?;
                        if let Some((name, value)) =
                            listed.iter().find(|(listed, _)| *listed == name)
                        {
                            println!("{name} = {value}");
                        }
                        return Ok(ExitCode::SUCCESS);
                    }
                    now
                }
            };
            if json {
                print_json(&settings)?;
            } else {
                for (name, value) in listed_settings(&settings)? {
                    println!("{name} = {value}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Send { action } => send::run(action, prompting),
        Command::Add {
            name,
            kind,
            parts,
            number_stdin,
            private_key_stdin,
            notes_stdin,
            ask_again,
            username,
            password_stdin,
            generate,
            generator,
            uris,
            totp,
            notes,
            folder,
            favorite,
            fields,
            hidden_fields,
            values_stdin,
        } => {
            let given = if values_stdin {
                StdinValues::read()?
            } else {
                StdinValues::default()
            };
            let (parts, fields, hidden_fields) = given.added_to(parts, fields, hidden_fields);
            let totp = given.totp.or(totp);
            let password = if password_stdin {
                Some(terminal::line_from_stdin()?)
            } else if generate {
                if given.password.is_some() {
                    return Err(invalid("cannot both supply a password and use --generate"));
                }
                let mut client = agent::connect(&nw_agent::default_paths()?)?;
                Some(generator.generate(&settings_of_open_vault(&mut client, prompting)?)?)
            } else {
                given.password
            };
            let mut properties = parts_named(&parts)?;
            if number_stdin {
                let number = terminal::line_from_stdin_as("the card number")?;
                properties.push((Property::CardNumber, number));
            }
            // Use the provided private key if --private-key-stdin is set; otherwise nw-core
            // generates a new key.
            let ssh_key = match (kind, private_key_stdin) {
                (Kind::SshKey, true) => Some(nw_core::read_ssh_key(&terminal::all_of_stdin()?)?),
                (_, true) => return Err(invalid("only an SSH key item can have a private key")),
                (_, false) => None,
            };
            let notes = if notes_stdin {
                Some(terminal::all_of_stdin()?)
            } else {
                notes
            };
            // nw-core validates that all provided fields match the item type.
            let new = NewItem {
                notes,
                folder,
                favorite,
                fields: field_inputs(&fields, &hidden_fields)?,
                username,
                password,
                totp,
                reprompt: ask_again,
                uris: uris
                    .iter()
                    .map(|uri| UriInput::from(uri.as_str()))
                    .collect(),
                properties,
                ssh_key,
                ..NewItem::named(kind.into(), &name)
            };
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            let reply = call_unlocked(&mut client, prompting, || Request::CreateItem(new.clone()))?;
            changed("Added", reply)
        }
        Command::Edit {
            item,
            name,
            username,
            no_username,
            password_stdin,
            generate,
            no_password,
            generator,
            totp,
            no_totp,
            notes,
            no_notes,
            parts,
            no_parts,
            number_stdin,
            ask_again,
            no_ask_again,
            add_uris,
            remove_uris,
            folder,
            no_folder,
            favorite,
            no_favorite,
            fields,
            hidden_fields,
            remove_fields,
            remove_passkey,
            values_stdin,
        } => {
            // Maps an optional new value and a clear flag into Some(Some(val)), Some(None), or None.
            let set_or_clear = |value: Option<String>, clear: bool| match (value, clear) {
                (Some(value), _) => Some(Some(value)),
                (None, true) => Some(None),
                (None, false) => None,
            };
            let given = if values_stdin {
                StdinValues::read()?
            } else {
                StdinValues::default()
            };
            let (parts, fields, hidden_fields) = given.added_to(parts, fields, hidden_fields);
            let totp = given.totp.or(totp);
            if given.password.is_some() && (generate || no_password) {
                return Err(invalid(
                    "cannot supply a password together with --generate or --no-password",
                ));
            }
            let new_password = if password_stdin {
                Some(terminal::line_from_stdin()?)
            } else if generate {
                let mut client = agent::connect(&nw_agent::default_paths()?)?;
                Some(generator.generate(&settings_of_open_vault(&mut client, prompting)?)?)
            } else {
                given.password
            };

            let mut changes = Vec::new();
            changes.extend(name.map(Change::Name));
            changes.extend(set_or_clear(username, no_username).map(Change::Username));
            changes.extend(set_or_clear(new_password, no_password).map(Change::Password));
            changes.extend(set_or_clear(totp, no_totp).map(Change::Totp));
            changes.extend(set_or_clear(notes, no_notes).map(Change::Notes));
            for (property, value) in parts_named(&parts)? {
                changes.push(Change::Set(property, Some(value)));
            }
            for name in &no_parts {
                changes.push(Change::Set(part_named(name)?, None));
            }
            if number_stdin {
                let number = terminal::line_from_stdin_as("the card number")?;
                changes.push(Change::Set(Property::CardNumber, Some(number)));
            }
            if ask_again || no_ask_again {
                changes.push(Change::Reprompt(ask_again));
            }
            if remove_passkey {
                changes.push(Change::RemovePasskey);
            }
            changes.extend(remove_uris.into_iter().map(Change::RemoveUri));
            changes.extend(add_uris.into_iter().map(Change::AddUri));
            changes.extend(set_or_clear(folder, no_folder).map(Change::Folder));
            if favorite || no_favorite {
                changes.push(Change::Favorite(favorite));
            }
            changes.extend(remove_fields.into_iter().map(Change::RemoveField));
            changes.extend(
                field_inputs(&fields, &hidden_fields)?
                    .into_iter()
                    .map(Change::SetField),
            );
            if changes.is_empty() {
                return Err(invalid(
                    "nothing to change; see `nw edit --help` for available options",
                ));
            }

            let query = ItemQuery {
                text: item,
                ..ItemQuery::default()
            };
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            let reply = call_unlocked(&mut client, prompting, || Request::Edit {
                query: query.clone(),
                changes: changes.clone(),
            })?;
            changed("Updated", reply)
        }
        Command::Rm {
            item,
            permanent,
            trash,
        } => {
            let query = ItemQuery {
                text: item,
                in_trash: trash,
                ..ItemQuery::default()
            };
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            let reply = call_unlocked(&mut client, prompting, || {
                if permanent {
                    Request::Delete(query.clone())
                } else {
                    Request::Trash(query.clone())
                }
            })?;
            changed(
                if permanent {
                    "Deleted"
                } else {
                    "Moved to trash:"
                },
                reply,
            )
        }
        Command::Restore { item } => {
            let query = ItemQuery {
                text: item,
                in_trash: true,
                ..ItemQuery::default()
            };
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            let reply = call_unlocked(&mut client, prompting, || Request::Restore(query.clone()))?;
            changed("Restored", reply)
        }
        Command::Get {
            item,
            field,
            json,
            username,
            folder,
        } => {
            let query = ItemQuery {
                text: item,
                username,
                folder,
                in_trash: false,
            };
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            if json {
                let reply = call_unlocked(&mut client, prompting, || Request::Get(query.clone()))?;
                let item = reply.item()?;
                print_json(&item)?;
            } else {
                let field = field
                    .as_deref()
                    .map_or(FieldSelector::Password, FieldSelector::parse);
                let reply = call_unlocked(&mut client, prompting, || Request::GetField {
                    query: query.clone(),
                    field: field.clone(),
                })?;
                let value = reply.value()?;
                println!("{value}");
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn login(
    server: Option<String>,
    email: Option<String>,
    password_stdin: bool,
    code: Option<String>,
    method: Option<Method>,
    allow_unencrypted: bool,
    prompting: bool,
) -> Result<ExitCode, Problem> {
    // When stdin carries the password, disable interactive prompts for other fields.
    let interactive = prompting && !password_stdin;
    let need = |what: &str, flag: &str| invalid(format!("{what} is required; pass it with {flag}"));

    let server = match server {
        Some(server) => server,
        None if interactive => {
            let answer = terminal::ask(&format!("Server [{}]: ", ServerUrls::DEFAULT))?;
            if answer.is_empty() {
                ServerUrls::DEFAULT.to_owned()
            } else {
                answer
            }
        }
        None => ServerUrls::DEFAULT.to_owned(),
    };
    // Validate the server URL before prompting for a password, and require --allow-unencrypted
    // for non-local plain HTTP. nw-core enforces this too, but failing early avoids typing a
    // password first.
    if ServerUrls::from_base(&server)?.is_unencrypted() {
        if !allow_unencrypted {
            return Err(invalid(format!(
                "{server} uses plain HTTP, which would send your login unencrypted; \
                 use https:// or pass --allow-unencrypted to proceed"
            )));
        }
        eprintln!("{NAME}: warning: {server} uses plain HTTP; your login will be sent unencrypted");
    }
    let email = match email {
        Some(email) => email,
        None if interactive => terminal::ask("Email: ")?,
        None => return Err(need("email address", "--email")),
    };
    let password = if password_stdin {
        terminal::line_from_stdin()?
    } else if prompting {
        terminal::password("Master password: ")?
    } else {
        return Err(need("master password", "--password-stdin"));
    };

    let mut client = agent::connect(&nw_agent::default_paths()?)?;
    let mut request = LoginRequest {
        server: server.clone(),
        email: email.clone(),
        password: password.clone().into(),
        allow_unencrypted,
        two_factor: None,
        device_verification_code: None,
    };
    let mut code = code;
    loop {
        let failure = match call(&mut client, Request::Login(request.clone()))? {
            Reply::Status(current) => {
                tell_of_reset(&mut client, &current);
                println!(
                    "Logged in as {}. The vault is unlocked and has {} items.",
                    current.email.as_deref().unwrap_or(&email),
                    current.items.unwrap_or_default()
                );
                return Ok(ExitCode::SUCCESS);
            }
            Reply::Failure(failure) => failure,
            _ => return Err(unexpected()),
        };

        match failure.code {
            ErrorCode::TwoFactorRequired if request.two_factor.is_none() => {
                // Filter to two-step methods supported by nw-core.
                let offered = TwoFactorProvider::usable(&failure.two_factor_providers)?;
                let provider = choose_method(&offered, method, interactive && code.is_none())?;
                let answer = match code.take() {
                    Some(code) => code,
                    None => {
                        // Explicitly request an email code when none was supplied. Modern servers
                        // do not send one automatically, and requesting a new one would invalidate
                        // a code passed via --code.
                        if provider == TwoFactorProvider::Email {
                            done(call(
                                &mut client,
                                Request::RequestEmailCode {
                                    server: server.clone(),
                                    email: email.clone(),
                                    password: password.clone().into(),
                                },
                            )?)?;
                        }
                        let (prompt, next_step) = match provider {
                            TwoFactorProvider::Email => (
                                "Email verification code: ",
                                "a verification code has been emailed to you; run again with --code",
                            ),
                            TwoFactorProvider::Yubikey => (
                                "Touch your YubiKey: ",
                                "run again with --code and a YubiKey OTP",
                            ),
                            _ => (
                                "Authenticator code: ",
                                "run again with --code and a code from your authenticator app",
                            ),
                        };
                        if !interactive {
                            return Err(Problem {
                                code: ErrorCode::TwoFactorRequired,
                                message: format!("two-step login is required; {next_step}"),
                                candidates: Vec::new(),
                            });
                        }
                        terminal::ask(prompt)?
                    }
                };
                request.two_factor = Some(TwoFactorAnswer {
                    provider,
                    code: answer,
                });
            }
            ErrorCode::DeviceVerificationRequired if request.device_verification_code.is_none() => {
                let answer = match code.take() {
                    Some(code) => code,
                    None if interactive => terminal::ask(
                        "New device verification required. Enter the code sent to your email: ",
                    )?,
                    None => return Err(failure.into()),
                };
                request.device_verification_code = Some(answer);
            }
            _ => return Err(failure.into()),
        }
    }
}

/// Selects a two-step login method: the requested one, the sole option, or via prompt.
fn choose_method(
    offered: &[TwoFactorProvider],
    wanted: Option<Method>,
    may_ask: bool,
) -> Result<TwoFactorProvider, Problem> {
    let name = |provider: &TwoFactorProvider| match provider {
        TwoFactorProvider::Email => "email",
        TwoFactorProvider::Yubikey => "yubikey",
        _ => "authenticator",
    };
    let Some(first) = offered.first().copied() else {
        return Err(internal(
            "no supported two-step login method available".to_owned(),
        ));
    };
    if let Some(wanted) = wanted {
        let wanted = wanted.provider();
        if offered.contains(&wanted) {
            return Ok(wanted);
        }
        let names: Vec<&str> = offered.iter().map(name).collect();
        return Err(invalid(format!(
            "two-step login method \"{}\" is not enabled on this account; available methods: {}",
            name(&wanted),
            names.join(", ")
        )));
    }
    if offered.len() == 1 || !may_ask {
        return Ok(first);
    }

    let mut prompt = String::from("Two-step login methods:\n");
    for (number, provider) in offered.iter().enumerate() {
        prompt.push_str(&format!("  {}. {}\n", number + 1, name(provider)));
    }
    prompt.push_str("Choose a method [1]: ");
    let answer = terminal::ask(&prompt)?;
    if answer.is_empty() {
        return Ok(first);
    }
    answer
        .parse::<usize>()
        .ok()
        .and_then(|number| offered.get(number.checked_sub(1)?).copied())
        .ok_or_else(|| invalid(format!("\"{answer}\" is not a valid choice")))
}

/// Sends a request that needs the vault unlocked. If it is locked and prompting is allowed,
/// asks for the master password and sends the request again.
fn call_unlocked(
    client: &mut Client,
    prompting: bool,
    request: impl Fn() -> Request,
) -> Result<Reply, Problem> {
    match call(client, request())? {
        Reply::Failure(failure) if failure.code == ErrorCode::Locked => {
            unlock_interactively(client, prompting)?;
            ok(call(client, request())?)
        }
        reply => ok(reply),
    }
}

/// Warns once if the settings file was reset due to an invalid signature, and acknowledges
/// the warning with the agent.
fn tell_of_reset(client: &mut Client, status: &nw_core::Status) {
    if status.settings_reset {
        eprintln!(
            "{NAME}: warning: the settings file was modified externally, so all settings have \
             been reset to their defaults. Settings can only be changed via {NAME} or the app \
             while the vault is unlocked. Run `{NAME} settings` to view them or \
             `{NAME} settings set` to change one."
        );
        let _ = client.call(Request::SettingsResetTold);
    }
}

/// Returns verified settings from an unlocked vault, prompting to unlock if necessary.
fn settings_of_open_vault(client: &mut Client, prompting: bool) -> Result<Settings, Problem> {
    match status(call(client, Request::Status)?)?.state {
        nw_core::VaultState::Unlocked => {}
        nw_core::VaultState::LoggedOut => return Err(nw_core::Error::NotLoggedIn.into()),
        nw_core::VaultState::Locked => unlock_interactively(client, prompting)?,
    }
    Ok(*call(client, Request::Settings)?.settings()?)
}

/// Flattens settings into sorted `key = value` pairs using dot-separated nested names.
fn listed_settings(settings: &Settings) -> Result<Vec<(String, String)>, Problem> {
    fn list(value: &serde_json::Value, under: &str, listed: &mut Vec<(String, String)>) {
        match value {
            serde_json::Value::Object(parts) => {
                for (name, part) in parts {
                    let name = if under.is_empty() {
                        name.clone()
                    } else {
                        format!("{under}.{name}")
                    };
                    list(part, &name, listed);
                }
            }
            serde_json::Value::String(text) => listed.push((under.to_owned(), text.clone())),
            other => listed.push((under.to_owned(), other.to_string())),
        }
    }
    let all = serde_json::to_value(settings)
        .map_err(|error| internal(format!("cannot serialize settings: {error}")))?;
    let mut listed = Vec::new();
    list(&all, "", &mut listed);
    listed.sort();
    Ok(listed)
}

/// Returns a copy of `settings` with `name` updated to `value`, parsing booleans and numbers
/// according to the existing field type and delegating validation to `nw-core`.
fn with_setting(settings: &Settings, name: &str, value: &str) -> Result<Settings, Problem> {
    let no_such = || {
        invalid(format!(
            "unknown setting \"{name}\"; run `{NAME} settings` to list available settings"
        ))
    };
    let mut all = serde_json::to_value(settings)
        .map_err(|error| internal(format!("cannot read settings: {error}")))?;
    let mut place = &mut all;
    for part in name.split('.') {
        place = place
            .as_object_mut()
            .and_then(|parts| parts.get_mut(part))
            .ok_or_else(no_such)?;
    }
    *place = match place {
        serde_json::Value::Object(_) => return Err(no_such()),
        serde_json::Value::Bool(_) => match value {
            "true" | "yes" | "on" => true.into(),
            "false" | "no" | "off" => false.into(),
            _ => return Err(invalid(format!("{name} must be true or false"))),
        },
        serde_json::Value::Number(_) => value
            .parse::<u64>()
            .map_err(|_| invalid(format!("{name} must be a number")))?
            .into(),
        _ => value.into(),
    };
    serde_json::from_value(all)
        .map_err(|error| invalid(format!("invalid value \"{value}\" for {name}: {error}")))
}

fn unlock_interactively(client: &mut Client, prompting: bool) -> Result<(), Problem> {
    if !prompting {
        return Err(nw_core::Error::Locked.into());
    }
    const ATTEMPTS: usize = 3;
    for attempt in 1..=ATTEMPTS {
        // Without a terminal we cannot prompt for the master password; exit with the Locked code
        // and point the caller to `unlock --password-stdin`.
        let password = terminal::password("Master password: ").map_err(|_| Problem {
            code: ErrorCode::Locked,
            message: format!(
                "the vault is locked and no terminal is available to prompt for the master \
                 password; unlock it first with `{NAME} unlock --password-stdin`"
            ),
            candidates: Vec::new(),
        })?;
        let password = password.into();
        match call(client, Request::Unlock { password })? {
            Reply::Failure(failure)
                if failure.code == ErrorCode::WrongPassword && attempt < ATTEMPTS =>
            {
                eprintln!("{NAME}: {}", failure.message);
            }
            reply => {
                let now = status(reply)?;
                tell_of_reset(client, &now);
                return Ok(());
            }
        }
    }
    unreachable!("the last attempt always returns")
}

fn call(client: &mut Client, request: Request) -> Result<Reply, Problem> {
    client
        .call(request)
        .map_err(|error| internal(format!("lost connection to agent: {error}")))
}

/// Turns a failure reply into an error and passes every other reply through.
fn ok(reply: Reply) -> Result<Reply, Problem> {
    match reply {
        Reply::Failure(failure) => Err(failure.into()),
        reply => Ok(reply),
    }
}

fn done(reply: Reply) -> Result<(), Problem> {
    Ok(reply.done()?)
}

fn status(reply: Reply) -> Result<nw_core::Status, Problem> {
    Ok(reply.status()?)
}

/// Prints a confirmation message for a modified item.
fn changed(what: &str, reply: Reply) -> Result<ExitCode, Problem> {
    let item = reply.summary()?;
    println!("{what} {}", terminal::describe(&item));
    Ok(ExitCode::SUCCESS)
}

/// Item type accepted by `nw add --type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum Kind {
    Login,
    Card,
    Identity,
    Note,
    SshKey,
}

impl From<Kind> for ItemKind {
    fn from(kind: Kind) -> Self {
        match kind {
            Kind::Login => ItemKind::Login,
            Kind::Card => ItemKind::Card,
            Kind::Identity => ItemKind::Identity,
            Kind::Note => ItemKind::SecureNote,
            Kind::SshKey => ItemKind::SshKey,
        }
    }
}

/// Looks up a card or identity property by CLI name (defined in `nw-core`).
fn part_named(name: &str) -> Result<Property, Problem> {
    Property::named(name).ok_or_else(|| {
        let known: Vec<&str> = Property::ALL.iter().map(|part| part.name()).collect();
        invalid(format!(
            "unknown card or identity field \"{name}\"; valid fields are: {}",
            known.join(", ")
        ))
    })
}

/// Parses `NAME=VALUE` arguments into card or identity properties.
fn parts_named(arguments: &[String]) -> Result<Vec<(Property, String)>, Problem> {
    arguments
        .iter()
        .map(|argument| {
            let (name, value) = named_value(argument, "--set")?;
            Ok((part_named(name)?, value.to_owned()))
        })
        .collect()
}

/// Splits a `NAME=VALUE` argument. Never echoes malformed values in errors in case the caller
/// mistyped a secret.
fn named_value<'a>(argument: &'a str, option: &str) -> Result<(&'a str, &'a str), Problem> {
    argument
        .split_once('=')
        .filter(|(name, _)| !name.is_empty())
        .ok_or_else(|| invalid(format!("value for {option} must be in NAME=VALUE format")))
}

/// Values parsed from `--values-stdin` to keep secrets off the command line.
#[derive(Default)]
struct StdinValues {
    password: Option<String>,
    totp: Option<String>,
    parts: Vec<String>,
    fields: Vec<String>,
    hidden_fields: Vec<String>,
}

impl StdinValues {
    /// Reads `NAME=VALUE` lines from stdin, skipping blank lines.
    fn read() -> Result<Self, Problem> {
        let mut values = Self::default();
        for (number, line) in terminal::all_of_stdin()?.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let (name, value) = line
                .split_once('=')
                .map(|(name, value)| (name.trim(), value))
                .filter(|(name, _)| !name.is_empty())
                .ok_or_else(|| {
                    invalid(format!(
                        "line {} of standard input must be in NAME=VALUE format",
                        number + 1
                    ))
                })?;
            if name == "password" {
                values.password = Some(value.to_owned());
            } else if name == "totp" {
                values.totp = Some(value.to_owned());
            } else if let Some(field) = name.strip_prefix("hidden-field:") {
                values.hidden_fields.push(format!("{field}={value}"));
            } else if let Some(field) = name.strip_prefix("field:") {
                values.fields.push(format!("{field}={value}"));
            } else if Property::named(name).is_some() {
                values.parts.push(format!("{name}={value}"));
            } else {
                // Never echo the unrecognized key in case a secret containing `=` landed on its
                // own line.
                let parts: Vec<&str> = Property::ALL.iter().map(|part| part.name()).collect();
                return Err(invalid(format!(
                    "line {} of standard input has an unknown field name; valid names are \
                     password, totp, field:NAME, hidden-field:NAME, or a card/identity field: {}",
                    number + 1,
                    parts.join(", ")
                )));
            }
        }
        Ok(values)
    }

    /// Appends stdin-provided fields after any CLI option values.
    fn added_to(
        &self,
        mut parts: Vec<String>,
        mut fields: Vec<String>,
        mut hidden_fields: Vec<String>,
    ) -> (Vec<String>, Vec<String>, Vec<String>) {
        parts.extend(self.parts.iter().cloned());
        fields.extend(self.fields.iter().cloned());
        hidden_fields.extend(self.hidden_fields.iter().cloned());
        (parts, fields, hidden_fields)
    }
}

/// Parses `NAME=VALUE` arguments into custom fields.
fn field_inputs(plain: &[String], hidden: &[String]) -> Result<Vec<FieldInput>, Problem> {
    let parse = |argument: &String, hidden: bool| {
        let option = if hidden { "--hidden-field" } else { "--field" };
        let (name, value) = named_value(argument, option)?;
        Ok(FieldInput {
            name: name.to_owned(),
            value: value.to_owned(),
            hidden: Some(hidden),
            ..FieldInput::default()
        })
    };
    plain
        .iter()
        .map(|argument| parse(argument, false))
        .chain(hidden.iter().map(|argument| parse(argument, true)))
        .collect()
}

fn unexpected() -> Problem {
    internal("agent returned an unexpected reply".to_owned())
}

fn print_json<T: serde::Serialize>(value: &T) -> Result<(), Problem> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|error| internal(format!("cannot encode JSON output: {error}")))?;
    println!("{text}");
    Ok(())
}
