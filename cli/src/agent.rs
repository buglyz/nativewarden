//! Discovering, starting, running, and stopping the background agent.

use std::{
    fs,
    process::{Command, ExitCode, Stdio},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use nw_agent::{Client, ServeError};
use nw_core::{Core, Paths, create_private_dir};

use crate::{Problem, internal};

/// Maximum time to wait for a newly spawned agent to start listening. Startup normally takes
/// a few milliseconds; the extra margin accommodates busy machines.
const START_TIMEOUT: Duration = Duration::from_secs(10);

/// Connects to the agent, starting one in the background first if none is running.
pub(crate) fn connect(paths: &Paths) -> Result<Client, Problem> {
    if let Ok(client) = Client::connect(paths) {
        return compatible(client);
    }
    start_in_background(paths)?;

    let deadline = Instant::now() + START_TIMEOUT;
    loop {
        match Client::connect(paths) {
            Ok(client) => return compatible(client),
            Err(error) if Instant::now() >= deadline => {
                return Err(internal(format!(
                    "agent failed to start ({error}); see log at {}",
                    paths.agent_log_file().display()
                )));
            }
            Err(_) => thread::sleep(Duration::from_millis(20)),
        }
    }
}

/// Connects to the agent only if one is already running.
pub(crate) fn connect_if_running(paths: &Paths) -> Result<Option<Client>, Problem> {
    match Client::connect(paths) {
        Ok(client) => compatible(client).map(Some),
        Err(_) => Ok(None),
    }
}

fn compatible(client: Client) -> Result<Client, Problem> {
    if client.is_compatible() {
        return Ok(client);
    }
    let greeting = client.greeting();
    // An in-app agent is hosted by the desktop app itself and cannot be stopped from the CLI.
    Err(internal(if greeting.in_app {
        format!(
            "this profile is in use by a different version of NativeWarden ({}), \
             which is incompatible with this CLI; quit or update that app and try again",
            greeting.version
        )
    } else {
        format!(
            "the running agent is version {} and is incompatible with this CLI; \
             stop it with `{} agent stop` and try again",
            greeting.version,
            crate::NAME
        )
    }))
}

fn start_in_background(paths: &Paths) -> Result<(), Problem> {
    create_private_dir(&paths.data_dir)?;
    let mut options = fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let log = options
        .open(paths.agent_log_file())
        .map_err(|error| internal(format!("cannot open agent log: {error}")))?;
    let log_copy = log
        .try_clone()
        .map_err(|error| internal(format!("cannot open agent log: {error}")))?;
    let program = std::env::current_exe()
        .map_err(|error| internal(format!("cannot locate current executable: {error}")))?;

    let mut command = Command::new(program);
    command
        .args(["agent", "--detach"])
        .stdin(Stdio::null())
        .stdout(log)
        .stderr(log_copy);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // Detach from the caller's console so the agent runs without a window and ignores Ctrl+C.
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        command.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
        keep_standard_handles_from_the_agent();
    }
    command
        .spawn()
        .map_err(|error| internal(format!("cannot start agent: {error}")))?;
    Ok(())
}

/// Prevents this process's standard handles from being inherited by the spawned agent.
///
/// On Windows, a child process inherits every inheritable handle from its parent, not just its
/// own standard handles. If this command's stdout or stderr is piped, an agent that inherits
/// the write end would keep the reader blocked for as long as the agent runs.
#[cfg(windows)]
fn keep_standard_handles_from_the_agent() {
    use windows_sys::Win32::{
        Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation},
        System::Console::{GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE},
    };
    for which in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        // SAFETY: both calls take a handle by value and accept an invalid or missing one,
        // in which case they fail and change nothing.
        unsafe {
            SetHandleInformation(GetStdHandle(which), HANDLE_FLAG_INHERIT, 0);
        }
    }
}

/// Runs the agent in the current process until it is stopped.
pub(crate) fn run(detach: bool) -> Result<ExitCode, Problem> {
    // Unlike CLI commands, which exit quietly on a closed pipe, the agent ignores SIGPIPE so a
    // client disconnecting mid-reply only fails that single write.
    #[cfg(unix)]
    // SAFETY: called at startup on the main thread; only sets SIGPIPE to be ignored.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    #[cfg(unix)]
    if detach {
        close_inherited_descriptors();
        // Detach into a new session so closing the terminal does not terminate the agent, and
        // switch to `/` so we do not hold the caller's working directory open.
        let _ = rustix::process::setsid();
        let _ = std::env::set_current_dir("/");
    }

    // Prevent core dumps while the agent holds unlocked vault keys in memory.
    nw_agent::keep_memory_out_of_core_files();

    let core = Arc::new(Core::open(nw_agent::default_paths()?)?);
    // The Mac App Store's nw runs sandboxed and can only open files picked in the app.
    core.set_sandboxed(nw_agent::is_sandboxed());
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|error| internal(format!("cannot start agent runtime: {error}")))?;

    // Standalone agent processes exit cleanly on termination signals.
    match runtime.block_on(nw_agent::serve_standalone(core)) {
        Ok(()) => Ok(ExitCode::SUCCESS),
        // Two commands can race to start the agent; the loser exits cleanly.
        Err(ServeError::AlreadyRunning) if detach => Ok(ExitCode::SUCCESS),
        Err(error) => Err(internal(format!("agent failed: {error}"))),
    }
}

/// Closes all file descriptors above stderr.
///
/// A background agent outlives the command that started it. Any inherited file descriptor—such
/// as the write end of a caller's pipe—would stay open for the lifetime of the agent and block
/// readers waiting for EOF.
#[cfg(unix)]
fn close_inherited_descriptors() {
    use std::os::fd::RawFd;

    // Collect the descriptor numbers first: reading `/dev/fd` opens a descriptor of its own,
    // which appears in the listing and is closed once `entries` is dropped.
    let Ok(entries) = fs::read_dir("/dev/fd") else {
        return;
    };
    let inherited: Vec<RawFd> = entries
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .filter(|descriptor| *descriptor > 2)
        .collect();
    for descriptor in inherited {
        // SAFETY: this runs at startup on the single thread before opening any files. Every
        // descriptor above stderr was inherited and is not owned by anything in this process.
        // Closing a descriptor that is already closed (such as the `/dev/fd` handle) fails
        // harmlessly.
        unsafe { libc::close(descriptor) };
    }
}

/// Stops the running agent, regardless of its version.
///
/// An agent from an incompatible version cannot be asked to shut down over IPC, so we terminate
/// its process instead—unless it is an in-app agent, which would kill the user's desktop app.
/// Older app versions did not set `in_app`, so we also verify that the target PID is running
/// this same CLI binary.
pub(crate) fn stop(paths: &Paths) -> Result<ExitCode, Problem> {
    let stopped = nw_agent::stop_serving(paths, |greeting| {
        // If the OS cannot identify the executable for this PID, fall back to the greeting.
        !greeting.in_app && nw_agent::runs_this_program(greeting.pid).unwrap_or(true)
    });
    match stopped {
        Ok(nw_agent::Stopped::Nothing) => println!("No agent is running."),
        Ok(nw_agent::Stopped::Agent) => println!("Agent stopped."),
        Err(error) => return Err(internal(error.to_string())),
    }
    Ok(ExitCode::SUCCESS)
}
