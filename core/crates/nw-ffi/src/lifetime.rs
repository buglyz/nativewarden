//! Lifecycle functions: creating and freeing an app instance, freeing strings, and stateless
//! queries available before an app is created.

use std::{
    ffi::{CString, c_char},
    ptr,
    sync::{Arc, Condvar, LazyLock, Mutex},
    time::Duration,
};

use nw_agent::ServeError;
use nw_core::{App, Core, Paths, ServerUrls, keep_house};
use zeroize::Zeroize;

use super::{Hooks, NwApp, NwAppOptions, guard, str_from, text};

/// Returns the core version as a NUL-terminated UTF-8 string.
///
/// The string is owned by the library and remains valid for the lifetime of the process. Do not
/// free it.
#[unsafe(no_mangle)]
pub extern "C" fn nw_version() -> *const c_char {
    static VERSION: LazyLock<CString> = LazyLock::new(|| text(nw_core::VERSION));
    VERSION.as_ptr()
}

/// Returns the default Bitwarden server URL (`https://vault.bitwarden.com`).
///
/// The string is owned by the library and remains valid for the lifetime of the process. Do not
/// free it.
#[unsafe(no_mangle)]
pub extern "C" fn nw_default_server() -> *const c_char {
    static SERVER: LazyLock<CString> = LazyLock::new(|| text(ServerUrls::DEFAULT));
    SERVER.as_ptr()
}

/// Returns whether logging in to `server` would send credentials over unencrypted HTTP to a
/// non-local host. Shells should warn the user before proceeding.
///
/// Returns false if `server` is null or not a valid URL (logging in to an invalid URL fails on
/// its own).
///
/// # Safety
///
/// `server` must be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_server_is_unencrypted(server: *const c_char) -> bool {
    guard(false, || {
        // SAFETY: the caller promises `server` is null or a NUL-terminated string.
        unsafe { str_from(server) }
            .and_then(|server| ServerUrls::from_base(server).ok())
            .is_some_and(|urls| urls.is_unencrypted())
    })
}

/// Creates and starts a new `NwApp` instance.
///
/// Returns null on failure. If `error` is non-null on failure, it receives a newly allocated
/// error message that the caller must free with `nw_string_free`. Passing null for `options`
/// uses the default data directory with no local agent and no change callbacks.
///
/// # Safety
///
/// `options`, if non-null, must point to a valid `NwAppOptions` whose `data_dir` is null or a
/// NUL-terminated UTF-8 string. `error`, if non-null, must point to writable storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_new(
    options: *const NwAppOptions,
    error: *mut *mut c_char,
) -> *mut NwApp {
    let created = guard(Err("core panicked during startup".to_owned()), || {
        // SAFETY: Caller guarantees `options` is null or valid.
        let options = unsafe { options.as_ref() };
        // SAFETY: Caller guarantees `data_dir` is null or a NUL-terminated string.
        let data_dir = options.and_then(|options| unsafe { str_from(options.data_dir) });
        let paths = match data_dir {
            Some(dir) => Paths::in_dir(dir),
            None => nw_agent::default_paths().map_err(|error| error.to_string())?,
        };
        // Keep decrypted vault keys out of core dumps if the process crashes.
        nw_agent::keep_memory_out_of_core_files();
        let core = Arc::new(Core::open(paths).map_err(|error| error.to_string())?);
        // A Mac App Store build runs sandboxed and can only open files picked in the app.
        core.set_sandboxed(nw_agent::is_sandboxed());
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("nativewarden")
            .enable_all()
            .build()
            .map_err(|error| format!("failed to start background runtime: {error}"))?;

        let hooks = Arc::new(Hooks {
            on_change: options.and_then(|options| options.on_change),
            dispatch: options.and_then(|options| options.dispatch),
            context: options.map_or(ptr::null_mut(), |options| options.context),
            calls: Mutex::default(),
            returned: Condvar::new(),
        });
        let app = App::new(core.clone(), runtime.handle().clone(), {
            let hooks = hooks.clone();
            move || hooks.changed()
        });
        if options.is_some_and(|options| options.host_agent) {
            runtime.spawn(host_agent(core.clone()));
        } else {
            runtime.spawn(keep_house(core.clone()));
        }
        Ok(NwApp {
            app,
            core,
            fills: Mutex::default(),
            hooks,
            runtime: Some(runtime),
        })
    });
    match created {
        Ok(app) => Box::into_raw(Box::new(app)),
        Err(message) => {
            if !error.is_null() {
                // SAFETY: the caller promises `error` points to writable storage.
                unsafe { *error = text(&message).into_raw() };
            }
            ptr::null_mut()
        }
    }
}

/// Declares whether this build of the app may type into other apps: Auto-Type, and typing a
/// verification code from the code panel. It may unless told otherwise.
///
/// A build distributed where typing into other apps is not allowed, such as a Mac App Store
/// build, passes false right after `nw_app_new`. Auto-Type then reads as off
/// (`NW_SETTING_AUTOTYPE` is 0), turning it on is refused by the app and by `nw settings` alike,
/// the code panel never offers to type, and no request to type is accepted.
///
/// # Safety
///
/// `app` must be null or a valid pointer returned by `nw_app_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_set_types_into_apps(app: *const NwApp, types: bool) {
    guard((), || {
        // SAFETY: the caller promises `app` is null or valid.
        if let Some(app) = unsafe { app.as_ref() } {
            app.core.set_types_into_apps(types);
        }
    });
}

/// Stops the app and frees its resources. Null is ignored.
///
/// After this function returns, neither `on_change` nor `dispatch` will be called again, so the
/// shell may safely release `context`. This waits for any in-flight callback on another thread
/// to finish, but does not block on background network tasks. It may be called from any thread,
/// including from inside `on_change`. Previously taken snapshots remain valid.
///
/// # Safety
///
/// `app` must be null or a valid, unfreed pointer returned by `nw_app_new`, and must not be used
/// after this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_free(app: *mut NwApp) {
    guard((), || {
        if app.is_null() {
            return;
        }
        // SAFETY: Caller guarantees `app` came from `nw_app_new` and won't be used again.
        let mut app = unsafe { Box::from_raw(app) };
        app.hooks.close();
        if let Some(runtime) = app.runtime.take() {
            // Shut down in the background since dropping the runtime blocks on worker threads,
            // and this function may be called on the UI thread.
            runtime.shutdown_background();
        }
    });
}

/// Frees an owned string returned by this library. Null is ignored.
///
/// Because returned strings may contain secrets (such as revealed fields, generated passwords, or
/// TOTP codes), the buffer is zeroed before being freed. Free strings promptly and manage the
/// lifetime of any copies made in shell code.
///
/// # Safety
///
/// `string` must be null or an unfreed pointer returned by a function documented to require
/// `nw_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_string_free(string: *mut c_char) {
    guard((), || {
        if !string.is_null() {
            // SAFETY: Caller guarantees `string` came from `CString::into_raw` in this library.
            let mut bytes = unsafe { CString::from_raw(string) }.into_bytes();
            bytes.zeroize();
        }
    });
}

/// Hosts the local CLI agent in this process and runs periodic housekeeping.
///
/// If a standalone background agent is already serving this profile, it is asked to stop so only
/// one process holds the unlocked vault. Another GUI app instance is never forcibly stopped; if
/// one is already serving, this instance logs an error and continues without hosting the agent.
async fn host_agent(core: Arc<Core>) {
    // Wait briefly for an existing standalone agent to release the profile socket.
    for _ in 0..50 {
        match nw_agent::serve(core.clone()).await {
            Err(ServeError::AlreadyRunning) => {
                let paths = core.paths().clone();
                let stopped = tokio::task::spawn_blocking(move || {
                    nw_agent::stop_serving(&paths, |agent| !agent.in_app)
                })
                .await;
                if let Ok(Err(error)) = stopped {
                    eprintln!("failed to host CLI agent: {error}");
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(error) => {
                eprintln!("failed to host CLI agent: {error}");
                break;
            }
            // Stopped via `nw agent stop`; keep the app running without hosting the agent.
            Ok(()) => break,
        }
    }
    keep_house(core).await;
}
