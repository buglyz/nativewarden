# The Windows app

NativeWarden for Windows is a native WinUI 3 desktop client with full vault read/write support: login (including two-step verification), lock, unlock, and logout. The unlocked window uses a navigation pane of categories and folders with item counts, a filterable item list, and a detail pane showing grouped fields, attachments, password history, and organization collections. Concealed fields reveal on request with color-coded digits and symbols (so `0` is clearly distinct from `O`). Live authenticator codes show a countdown ring and remaining seconds. Each field has a copy button, and website URLs open in your default browser. Logins display website favicons (fetched and cached by the core unless disabled in Settings), falling back to a color-coded category icon tile so logins, cards, notes, and SSH keys are easy to scan.

A login that holds a passkey shows it with the date it was created, and the editor shows the website it is for and lets you remove it; see [passkeys](../docs/passkeys.md#passkeys) for where passkeys can be used.

Items of any type are created and edited in a core-driven form with grouped fields, native controls per field type, dynamic URI and custom field rows, inline password and SSH key generation, folder assignment, favorite toggle, and master password reprompt toggle. The password generator uses a Windows split button—clicking the main half generates a password immediately, while the dropdown half opens the same generator options control used on the Password Generator page. When a website shows the authenticator key for two-step login only as a QR code, the scan button beside the key's field reads it off the screen: the monitors dim and the pointer becomes a crosshair, as in Snipping Tool, and you drag over the code (Escape or a right click cancels). NativeWarden's own windows are out of sight while you select (cloaked, which takes them off the screen without closing anything), so the page with the code can be underneath them. Only the area you select is captured; the core finds the code in it and reads the key, which is then shown in the open so you can see which account it is for. Nothing is uploaded until you click Save. You can mark favorites, trash/restore/permanently delete items, attach/save/remove files, create/rename/delete folders, and create, share, edit, remove passwords from, and delete Sends.

**SSH agent:** When enabled in Settings, the app serves vault SSH keys to `ssh` and `git` over Windows named pipes. Signing requests bring NativeWarden forward with a native confirmation dialog showing the requesting process and purpose, with Deny as the default button. When the vault is locked, the lock screen displays pending SSH requests. Settings displays the pipe path and copies the `~/.ssh/config` snippet; each SSH key item provides buttons to export its public key (defaulting to `~/.ssh`) and copy a host-specific config snippet. All policy, snippets, and paths come from the core.

**Single-instance and system tray:** Launching a second instance brings the existing window to the front. With the system tray icon enabled (default), closing the window minimizes NativeWarden to the notification area so it continues serving `nw`, `ssh`, and browser requests; its tray menu lets you reopen the window, lock the vault, or quit. Pending SSH requests automatically restore the window when confirmation is needed. Passing `--quit` exits the running instance cleanly.

**Auto-Type:** Types login fields into other Windows apps one field at a time, from the keyboard button above a login (**Type into another app**) or from a configurable global shortcut (`Ctrl+Alt+B` by default; see [Auto-Type](../docs/typing.md#auto-type)). Auto-Type is on by default; its shortcut stays off until you turn it on in Settings, so it never takes `AltGr` combinations from other apps unasked. **Type into another app** brings back the app window that was in front before NativeWarden, which the app keeps track of with a foreground event hook while Auto-Type is on. If another program already claims the chosen shortcut, Settings notifies you. The floating field panel uses `WS_EX_NOACTIVATE` so clicking buttons never steals focus from the target app. Due to Windows UIPI restrictions, Auto-Type cannot type into elevated (Administrator) windows and displays an error when attempted.

Characters are injected as Unicode events (`KEYEVENTF_UNICODE`) so they arrive accurately regardless of keyboard layout or IME state. Because fast bursts of Unicode events can race inside apps like Windows 11 Notepad (producing garbled text like `test@example.cmm`), NativeWarden waits for UI Automation `TextChanged` notifications between characters (observing only that text changed, never reading field contents). For inputs that do not emit UIA events—such as many password fields—it falls back to a 45 ms per-character pacing delay.

Because releasing `Alt` from a global shortcut can activate the target window's menu bar (even with `Ctrl` held in Windows 11 Notepad, causing subsequent keystrokes to trigger menu accelerators), NativeWarden injects a harmless dummy keystroke (`VK_NONE`/unassigned virtual key) while briefly lifting `Ctrl` as soon as a shortcut fires, canceling menu activation. It also checks UI Automation focus before typing and refuses to type if a menu currently has keyboard focus.

**Launch at startup:** Optional toggle in Settings. Unpackaged installs register under the user's Windows Run registry key, appearing in **Windows Settings → Apps → Startup** and Task Manager. If you disable NativeWarden there, NativeWarden respects that decision—Settings reports that Windows disabled startup and links to Windows Settings rather than overriding your choice. Moving the executable invalidates the path and resets the toggle. When launched at Windows sign-in with the tray icon enabled, the app starts silently in the notification area; without the tray icon, it opens its window (decided by the core, matching macOS).

Packaged (MSIX) builds declare a `StartupTask` in their manifest and query/toggle it via Windows Runtime APIs instead of modifying the Registry (which Windows virtualizes for MSIX packages), providing the same user experience and respecting Windows Settings overrides.

## Distribution formats

`windows/package.ps1` builds three app distributions (each bundling `nw.exe`) plus a standalone CLI archive from the same source build:

- **Portable zip:** Extract and run anywhere on a machine with the Windows App Runtime installed (see below).
- **Installer (Inno Setup):** Per-user install into `%LOCALAPPDATA%` with Start menu shortcuts and no administrator elevation required. Checks for the Windows App Runtime and installs it automatically if missing, cleanly closes any running instance via `--quit` on upgrade, and optionally adds the dedicated `bin` subfolder containing `nw.exe` to the user `PATH`. Uninstalling cleans up startup entries and `PATH` while preserving user vault data and settings (use Log Out inside the app to remove local account data).
- **MSIX package:** Built unsigned for Microsoft Store submission (using Store product identity secrets when configured; otherwise built with a local test identity). Exposes `nw` via an App Execution Alias and uses a four-part version (`X.Y.Z.0`; see [the version](../docs/development.md#the-version)).
- **Standalone `nw` zip:** Single self-contained executable with no external runtime dependencies.

All three app builds run the exact same binary, detecting packaged vs. unpackaged mode at runtime:

- **Data directory:** Unpackaged builds use `%LOCALAPPDATA%\nativewarden` (shared with standalone `nw`). Packaged builds use `%LOCALAPPDATA%\Packages\<package>\LocalState` because Windows silently virtualizes writes elsewhere under `%LOCALAPPDATA%` while reading existing directories unvirtualized, which would split account state. The core handles path resolution consistently for both the app and bundled `nw`.
- **Startup registration:** Registry Run key for unpackaged builds; MSIX `StartupTask` for packaged builds.
- **Visual C++ Runtime:** Shipped app-local alongside the unpackaged executable; declared as a Store framework dependency for MSIX packages; statically linked into `nw.exe`.
- **Windows App Runtime:** All three app distributions rely on the system-installed Windows App Runtime (2.7+ in the 2.x line) rather than bundling a private self-contained copy—shrinking the app from 96 MB (259 files) to 30 MB (28 files), the installer from 23 MB to 8 MB, and the package from 34 MB to 9 MB. Windows 11 includes or updates it through the Store; MSIX packages declare it as a framework dependency; and the Inno Setup installer checks for a compatible version, downloading Microsoft's official runtime installer (~125 MB), verifying its SHA-256 against `windows/installer/runtime.psd1`, and installing it silently if needed (aborting cleanly if unavailable, and leaving the shared runtime on uninstall). Running the portable zip on a machine without the runtime prompts Windows to offer downloading it. `nw.exe` does not use the Windows App Runtime. For local development and CI, `windows/runtime.ps1` checks for and installs the runtime from restored NuGet packages.

`windows/tests/Packaging.ps1` tests every distribution end-to-end: installs the Inno Setup build, runs the offline UI test suite and `nw` `PATH` checks, and uninstalls it; signs the MSIX with a temporary self-signed certificate, installs, tests, and uninstalls it; and extracts and runs standalone `nw`. It refuses to run if NativeWarden is already installed on the machine.

**Updates:** A copy from GitHub Releases checks for a newer version about 30 seconds after starting and once a day, and when you click **Check for updates** in Settings → General, which also shows the running version. A newer version appears in a bar at the top of the window with **Update now**, **What's new**, and **Skip this version**; closing the bar puts it off until the next check, and a skipped version is offered again only by a check by hand. Nothing is downloaded until you choose **Update now**: the app then downloads the installer named in the signed update list, discards it unless its size and SHA-256 match the list, keeps the file open so nothing can change it, runs it silently, and quits; the installer replaces the app and starts it again. A copy unpacked from the portable zip is only told of the new version and offered its download page, and an MSIX package from the Microsoft Store has no updater. See [updates](../docs/development.md#updates).

**Native Windows UI idioms:** Settings live inside the navigation pane rather than a separate window, following Windows 11 Settings conventions: a top-level hub (Account, General, Security, Browsers, Auto-Type, SSH Agent) navigating into subpages with a clickable breadcrumb header, title-bar back button, `Alt+Left` support, and WinUI slide transitions (honoring Windows' reduced-motion setting). Each setting row pairs an icon, label, description, and control. Password Generator sits as its own pane item above Settings since it is a tool rather than a preference, sharing its options control with the item editor's split button. Navigating to Settings or Password Generator while editing an item keeps your draft open until you return. Settings are hidden while locked or logged out, and tampering with `settings.json` resets defaults with a dialog on unlock (see [Files](../cli/README.md#files)).

Copied secrets are excluded from Windows Clipboard History and Cloud Clipboard, and cleared after the configured timeout (or on app exit) if unchanged. Search lives in the title bar aligned over the item list (hidden on Settings and Generator views; `Ctrl+F` jumps back to search), alongside Sync and Lock icon buttons. Account details and Log Out live under Settings → Account. Escape deselects the active item (or cancels menus, dialogs, and editing). Status appears at the bottom of the navigation pane, errors appear in an inline `InfoBar`, and the vault locks automatically on sleep, screen lock, or session switch when enabled.

Master password reprompt and destructive-action confirmations are driven entirely by the core and rendered using native WinUI `ContentDialog`s.

**Windows Hello:** Unlock with face, fingerprint, or PIN once enabled in Settings (requires confirming your master password). Prompts automatically once when opening or foregrounding a locked vault, and approves local SSH signing requests (showing the Hello prompt directly over your terminal without bringing the main window forward). On a locked vault, unlocking with Hello also approves a waiting local SSH request. Disabling Hello deletes the stored key immediately without prompting.

Internally, Hello uses two Windows APIs: `KeyCredentialManager` generates a Hello-protected key whose deterministic signature over a fixed challenge serves as the wrapping secret passed to the core (never stored on disk); and `UserConsentVerifier` handles open-vault SSH approvals. Because any process running as your user can trigger a Hello prompt, only approve Hello prompts that you initiated.

Because Windows blocks background apps from stealing foreground focus (flashing the taskbar instead) when `ssh` requests a key or Windows Hello opens a prompt, NativeWarden synthesizes a zero-delta mouse input (`SendInput`) so Windows allows bringing the approval dialog or Hello prompt cleanly to the front without moving the cursor or clicking anything.

See [what is missing](../docs/what-is-missing.md#what-is-missing) for unsupported features.

The UI follows WinUI 3 and Fluent Design conventions throughout: Mica/system backdrop with custom title bar, NavigationView, settings cards, top-aligned form labels, `InfoBar` banners, native dialogs, light/dark themes, and full High Contrast theme support (declaring explicit high-contrast resources so Windows uses system selection/text colors instead of forcing black-box backplates). All user-facing copy lives in `.resw` string resources for localization.

- **Stack:** C++/WinRT and WinUI 3 (Windows App SDK) with XAML UI, linking the Rust core static library (`nw-ffi`) via `windows/build-core.ps1` invoked automatically by MSBuild (which also enforces that all required native static libraries are linked).
- **Architectures:** Built and tested natively for both x64 and ARM64 in CI (developed on ARM64). Artifacts are currently unsigned.

To build locally, install Visual Studio 2026 with the **Desktop development with C++** and **WinUI application development** workloads (including optional C++ WinUI and UWP C++ tools, plus **C++ Clang tools for Windows** for ARM64; see [building and testing](../docs/development.md#building-and-testing)). Open `windows/NativeWarden.slnx` or build from a command prompt:

```
cd windows
msbuild NativeWarden.slnx -t:Restore -p:RestorePackagesConfig=true
msbuild NativeWarden.slnx -p:Configuration=Release -p:Platform=x64
.\tests\Offline.ps1 -Platform x64
.\package.ps1 -Platform x64                       # builds zip, installer, MSIX package, and standalone nw into .\dist
.\tests\Packaging.ps1 -Platform x64 -Dist dist    # installs, tests, and uninstalls each package
```

Building the installer requires Inno Setup 6 (omit it with `-Make Zip, Package, Cli`). Versions come from `core/Cargo.toml` (see [the version](../docs/development.md#the-version)). On machines lacking the Windows App Runtime, run `. .\runtime.ps1; Install-NwRuntime -Platform x64` after NuGet restore.

**Use a 64-bit `msbuild`:** Visual Studio ships 32-bit, x64, and ARM64 `MSBuild.exe` binaries. The 32-bit MSBuild invokes a 32-bit compiler that runs out of virtual memory on generated XAML/WinRT precompiled headers (`C3859`/`C1076`), even on ARM64 hosts. Always use the native 64-bit Visual Studio Developer Command Prompt or the path returned by `.\msbuild.ps1` (used automatically by `package.ps1` and CI).

**Testing:** `Offline.ps1` launches the built app against an isolated profile and drives it via UI Automation (no real mouse/keyboard input required, though an interactive desktop session is needed). Full live integration tests run against the Docker Vaultwarden server from [building and testing](../docs/development.md#building-and-testing) (bind `NW_TEST_BIND` to an address reachable from Windows):

```
$env:NW_TEST_SERVER = 'http://192.168.64.1:8181'
.\live-tests.ps1 -Platform ARM64
```

Live tests exercise two-step login, vault operations, master password reprompt, attachments, lock/unlock, logout, foreground focus behavior, a login's passkey (shown by its creation date, and removed in the editor), and scanning an authenticator key from a QR code on the screen (using real mouse and keyboard input only to verify focus stealing and to select the area to scan). Note that live tests temporarily overwrite the clipboard and use system file dialogs.

Because Windows Hello requires live biometric or PIN input, `tests\Hello.ps1` runs against a separate stand-in build (`Release-standins`, never shipped) that substitutes a file-based mock for Hello while testing all real UI and core logic:

```
msbuild NativeWarden.slnx -p:Configuration=Release -p:Platform=ARM64 -p:NwStandIns=true
```

`tests\Typing.ps1` (run by `live-tests.ps1`) creates a real test target window, presses Auto-Type and row shortcuts with real keyboard/mouse input, types a login chosen with **Type into another app** into the window that was in front before, tests window remembering, and exercises the floating TOTP code and browser save-login panels via `nw`.

`tests\Browser.ps1` (run standalone against the test server) launches headless Microsoft Edge with an isolated profile and a test copy of the extension, verifies the full Edge → `nw` → agent → core → page-fill pipeline, temporarily points Edge's native messaging registry key at the test `nw` (restoring it afterward), tests keyboard menu navigation (including with `-BrowserArguments --disable-blink-features=Focusgroup` to exercise the fallback navigation path used by Firefox), tests both optional in-page features (inline field button and typed-login save detection), and tests passkeys: a page creates one into a login chosen in the popup, signs in with it and checks the signature, and is refused a second one the vault already holds.

`tests\Startup.ps1` runs against the `Release-standins` build using a test-scoped Registry key so it never modifies real user startup entries, while quiet startup behavior is covered by `Offline.ps1`.

Set `NW_RENDER_DIR` to capture screenshots during test runs. Like `nw`, the app stores local data in `%LOCALAPPDATA%\nativewarden` unless overridden via `NW_DATA_DIR`.
