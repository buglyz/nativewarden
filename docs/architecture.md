# Architecture

## Layout

```
core/                 Rust workspace (run cargo from here)
  include/            nativewarden.h, generated C header, committed to the repo
  crates/
    nw-core/          All application logic: API protocol, vault, sync, storage, session state,
                      and UI presentation state
    nw-crypto/        Bitwarden's encryption scheme: key derivation, wrapping, and cipher formats
    nw-agent/         Local background agent and its IPC wire protocol
    nw-ffi/           C ABI; builds the static library linked by the desktop shells
    nw-testkit/       Integration test helpers for creating accounts and items on a test server
  reference/          Wrapper around Bitwarden's official crypto crate for cross-check tests
macos/                Swift + AppKit: Xcode project and a script that builds the Rust core
windows/              C++/WinRT + WinUI 3: Visual Studio solution and a script that builds the core
linux/                Vala + GTK 4 (not started)
cli/                  The `nw` command-line client, a member of the core/ workspace
browser/              Browser extension for Chrome, Firefox, and Chromium-based browsers
icons/                App icons: one source SVG and generated assets for every platform
docs/                 Developer documentation (README.md at the root is user-facing)
```

There is intentionally no `Cargo.toml` at the repository root. Each desktop client is a standard project in its own platform toolchain, and the only artifacts it consumes from `core/` are a static library and a C header.

## How the pieces fit

- **The core owns all logic**, including presentation state such as the active screen, the filtered item list, and form validation. A shell renders state and dispatches commands—and this separation goes deep. The core determines what each item field represents, whether clicking copies it, and what URL a browser should open; how fields are grouped and which input control edits each one; which commands are currently enabled and which apply to the selected item; login form state, including whether a server URL triggers an unencrypted-HTTP warning and which two-step verification method is active; when to require master password reprompt and whether the last attempt failed; how an SSH signing prompt should be presented (biometric or confirmation dialog) and what the response means; what the status bar displays; and lookup tables such as item types and setting options. A shell provides localized strings, icons, and native layout, with no duplicated business rules that could diverge across platforms.
- **Shells implement platform mechanisms**: Keychain, Touch ID, Windows Hello, Secret Service, and the clipboard. The core owns the policy—what gets stored, when to prompt, and when to lock.
- **Desktop shells link the core statically** through the C ABI in `nw-ffi`.
- **The CLI is the fourth shell.** `nw` is a thin client over the local agent; prompting for the master password on a terminal is its platform mechanism.
- **All application code is our own, including the cryptography wrapper.** `nw-crypto` implements Bitwarden's encryption formats on top of the [RustCrypto](https://github.com/RustCrypto) libraries—the same underlying primitives Bitwarden's own Rust code uses. It contains no custom ciphers, only the rules for which key encrypts what and how ciphertexts are encoded. See [the cryptography](cryptography.md#the-cryptography).

## The C library

`cargo build -p nw-ffi --release` produces `core/target/release/libnativewarden.a` (`nativewarden.lib` on Windows). Together with `core/include/nativewarden.h`, that is everything a desktop shell needs from `core/`. The header documents every function; here is the basic usage pattern:

```c
static void on_change(void *context) {      /* runs on the main thread via dispatch */
  MyApp *my = context;
  NwSnapshot *snapshot = nw_app_snapshot(my->core);
  if (nw_snapshot_screen(snapshot) == NW_SCREEN_UNLOCKED) {
    for (size_t i = 0; i < nw_snapshot_item_count(snapshot); i++) {
      show_row(my, nw_snapshot_item_id(snapshot, i), nw_snapshot_item_name(snapshot, i));
    }
  }
  nw_snapshot_free(snapshot);
}

static void dispatch(void *context, void (*function)(void *), void *argument) {
  /* Platform main-thread scheduler: dispatch_async_f, g_idle_add,
     or DispatcherQueue.TryEnqueue. */
}

NwAppOptions options = {0};
options.host_agent = true;                  /* also serve the `nw` CLI */
options.on_change = on_change;
options.dispatch = dispatch;
options.context = my;
my->core = nw_app_new(&options, &error);

nw_app_unlock(my->core, password);          /* returns immediately; on_change follows */
```

- **Commands never block.** `nw_app_login`, `nw_app_unlock`, `nw_app_sync`, and other commands return immediately. Results arrive as state updates, including errors (reported as a problem code and message in the snapshot).
- **State is read from snapshots.** A snapshot is an immutable view of everything a shell needs to render: active screen, busy state, filtered item list, and selected item. Its strings remain valid until the snapshot is freed, and snapshots can be read from any thread.
- **Changes are signaled, not pushed.** `on_change` notifies the shell that state has changed; the shell then pulls a fresh snapshot. Separate revision counters for the list and detail view tell the shell which regions need redrawing.
- **Snapshots contain no secrets.** Concealed fields such as passwords have no value in a snapshot. `nw_app_reveal` retrieves a secret when the user asks to view or copy it, and `nw_app_totp` computes the current verification code.
- **Item editing lives in the core.** `nw_app_edit_selected` or `nw_app_new_item` opens an editor session; the snapshot reports whether an editor is open, whether it has unsaved changes, and whether it can be saved. Because the draft contains secrets, it is kept out of snapshots—`nw_app_draft` returns a copy used to build form controls. The shell forwards user edits via `nw_app_draft_set_value` and related functions, adds or removes dynamic rows, and calls `nw_app_save`. It only rebuilds controls when the snapshot's draft revision increments (ordinary typing does not increment it). The draft specifies each control type via `nw_draft_field_control` (text line, secret, multiline text, picker, checkbox, file, or read-only display), field grouping and headings, where dynamic rows can be added, and whether the item supports folders, favorites, and master password reprompt (which Sends do not).
- **A QR code is captured by the shell and read by the core.** A website usually shows the authenticator key for two-step login as a QR code. `nw_draft_field_scans` marks the draft field that can be scanned (a login's authenticator key), and the shell offers a button beside it. Selecting an area of the screen and capturing it are platform mechanisms, so the shell does them the way its platform selects part of the screen for a screenshot, with its own windows out of sight meanwhile, as they are likely to be covering the code. It captures only the selected area and passes the raw pixels to `nw_app_draft_scan_totp`; the core finds the QR codes in them, decides which one holds a key, and writes it into the draft, which the snapshot reports as a new draft revision. If no code in the area holds a key, or more than one does, the snapshot carries a problem instead and the draft is left alone. The core looks for upright codes, which is what a page draws, and measures them to a fraction of a pixel, because a page may draw the squares of a code only two or three pixels wide. It does that search itself and gives the QR library only the squares of each code found to decode: the library's own search is made for photographs, misses many codes that small, and can be kept busy for minutes by a picture of many things that look like the corner of a code.
- **Command availability is decided by the core.** `nw_snapshot_can` reports whether a command is currently enabled (for disabling menu items), and `nw_snapshot_offers` reports whether the selected item supports that action at all (for deciding which buttons to show). For example, `NW_COMMAND_DESELECT` (bound to Escape, executed by calling `nw_app_select` with no item) is available only when an item is selected and no editor is open; otherwise the library ignores it.
- **Navigation categories come from the core.** A snapshot provides the sidebar list—All Items, Favorites, each item type, each folder, Sends, and Trash—along with item counts. The shell supplies localized labels and icons and reports user selection.
- **Sends reuse the same item APIs.** Sends are listed, inspected, and edited through the same functions as vault items, identified by kind and field roles. A Send's share link is treated as a concealed field generated on demand by `nw_app_reveal`.
- **Login form rules live in the core.** As the user types a server URL (`nw_app_set_login_server`), the snapshot indicates whether to warn about unencrypted HTTP and whether the user has acknowledged the risk (an acknowledgment applies only to that specific URL and login attempt and is cleared automatically by the core). During two-step login, the snapshot reports the active verification method, whether alternative methods are available, whether an email code can be requested, and whether code entry is supported; `nw_app_answer_code` handles whichever verification step is active. The shell simply forwards input and renders state.
- **Master password reprompt is enforced by the core.** Before a shell reveals, copies, or saves any field of an item—or edits, removes an attachment from, trashes, or deletes it—it calls `nw_app_ready_for` with the intended action and proceeds if approved. If reprompt is required, the core records the pending action and updates the snapshot with the reprompt state, target item, wrong-password flag, and verification status. The shell displays the prompt and submits the password. Once verified, `nw_app_take_granted` returns the pending action for the shell to execute; if the prompt is canceled or the user navigates away, it is discarded. Until reprompt succeeds, the core refuses to reveal secrets or perform destructive actions on that item, so a buggy shell cannot bypass the check. Verification lasts while viewing the item; moving an item to the trash requires reprompting again before permanent deletion, while restoring from the trash does not.
- **Destructive actions require confirmation enforced by the core.** Logging out, permanently deleting an item, Send, or folder, removing an attachment, and discarding unsaved editor changes do not execute immediately when called. Instead, the command sets a pending confirmation (`nw_snapshot_confirm`) with the target's name. The shell displays a native confirmation dialog and calls `nw_app_answer_confirm` with the user's choice. Confirmations clear automatically if the underlying target disappears, and actions that cannot be performed fail immediately instead of prompting.
- **SSH agent prompts are directed by the core.** `nw_snapshot_ssh_question` specifies whether no prompt is pending, biometric verification should be attempted, or a confirmation dialog should be shown. After a biometric check, the shell reports the outcome via `nw_app_device_answered`: success unlocks a locked vault and approves the request where permitted, cancellation denies it, and failure falls back to a confirmation dialog.
- **Automatic biometric unlock prompts are controlled by the core.** When the user brings the app to the foreground, the shell calls `nw_app_note_present` and triggers biometric unlock only when `nw_snapshot_asks_device` is true—once per lock cycle for a locked vault with device unlock enabled, and never immediately after locking. The result is reported via `nw_app_device_answered`.
- **Post-autofill verification code offers are managed by the core.** When a login with a TOTP code is filled (via `nw_filler_credential` or the browser extension) and no code field was populated, the snapshot exposes a code offer (`nw_snapshot_code_offer`). The shell fetches the live code with `nw_app_offered_code` and displays it in a floating, non-activating panel. Calling `nw_app_take_code` retrieves the code for typing or copying and ends the offer; `nw_app_dismiss_code` closes it. While shown, the shell listens for the shortcuts returned by `nw_app_code_shortcut`. Expiration and dismissal rules live in the core.
- **Passkeys are used and created by the core.** A login's passkey reaches a shell as one more field of the item (`NW_FIELD_ROLE_PASSKEY`: when it was created in the detail view, its website in the editor, where it can only be removed), and `nw_app_passkey_identities` lists what the system may be told of each. Its private key is in none of them. An AutoFill extension asks the app to sign in with a passkey (`nw_filler_passkeys`, `nw_filler_passkey_assert`) or to create one (`nw_filler_passkey_homes`, `nw_filler_passkey_create`) and is handed the signature or the new passkey's public half; which passkeys answer a request, when the master password is needed, and where a new passkey may go are the core's decisions. See [passkeys](passkeys.md#passkeys).
- **Browser save-login offers are evaluated by the core.** The extension forwards submitted login form fields and the subsequent page outcome via `nw`. If the login succeeded and differs from what is in the vault, the snapshot exposes a save offer (`nw_snapshot_save_offer`) containing the site, username, action kind (`nw_snapshot_save_kind`: save new or update existing), and screen anchor coordinates. The shell displays a floating, non-activating panel, confirming with `nw_app_save_typed` or dismissing with `nw_app_dismiss_save`, and reflects busy/error states from the snapshot. Submitted passwords never appear in snapshots. Save offers are only created when a GUI shell hosts the vault. If `nw_snapshot_save_asks_password` is true (updating an item with master password reprompt), the shell renders a password field inside the offer panel (taking keyboard focus only when the user interacts with it), calls `nw_app_attend_save` while typing to pause auto-expiration, and passes the master password with the confirmation. The core verifies it, leaving `NW_PROBLEM_PASSWORD_REQUIRED` or `NW_PROBLEM_WRONG_PASSWORD` if missing or incorrect. For new logins, `nw_snapshot_save_can_edit` enables `nw_app_edit_typed` (opening the pre-filled item editor and bringing the app forward), and `nw_snapshot_save_can_never` enables `nw_app_never_save_typed` (permanently excluding the site). Settings enumerate excluded sites via `nw_app_never_saved_count` and `nw_app_never_saved_site`, and re-enable them with `nw_app_allow_saving`.
- **Settings are typed values managed by the core.** `nw_app_setting` and `nw_app_setting_choice` expose current values and valid options; `nw_app_set_setting` applies and persists changes immediately. Settings can only be modified while the vault is unlocked—changes (including `nw_app_disable_device_unlock`) are rejected when locked or logged out. `NW_COMMAND_CHANGE_SETTINGS` indicates whether settings are currently editable.
- **Auto-Type policy lives in the core; input injection lives in the shell.** The shell registers the global shortcut while `nw_app_uses_typing_shortcut`, identifies the foreground window, and calls `nw_app_type_into`. For a login chosen in the app (`NW_COMMAND_TYPE_INTO_APP`, gated by `nw_app_ready_for` like other protected actions), it calls `nw_app_type_selected`, steps aside so the app that was in front comes back, and reports that window with `nw_app_typing_target`. From there, the snapshot tracks progress via `nw_snapshot_typing_stage`: waiting for the window to type into, unlock required, login picker, master password reprompt, ready to type, or blocked (e.g., elevated window). At the typing stage, the snapshot lists available fields (`nw_snapshot_typing_field_count` and related accessors, excluding secret values), which the shell displays in a non-activating panel. When the user activates a field, the shell fetches the text with `nw_app_take_typing` and types it at the cursor. Window matching, prompting rules, field selection, shortcut validation (`nw_app_typing_shortcut`, `nw_app_set_typing_shortcut`), per-row shortcuts (`nw_app_typing_field_shortcut`), and toggling the panel off (calling `nw_app_type_into` again for the same window) are all implemented in the core. Remembering a login for a window follows the same split: the snapshot provides the suggested title substring (`nw_snapshot_typing_remember`), the shell passes the user's edited string to `nw_app_typing_choose`, and the core validates that it matches the window title, appends the `apptitle://` URI, syncs the item, and reports the result (`nw_snapshot_typing_remembered`, `nw_snapshot_typing_remember_problem`).
- **Quiet startup is decided by the core.** Only the shell knows how it was launched (by the user, automatically at OS login, or by an AutoFill extension). The shell reports its launch reason once at startup, and `nw_app_starts_quietly` returns whether to stay hidden in the menu bar or system tray without opening a window.
- **User notices stay in the snapshot until dismissed.** `nw_snapshot_notice` reports events such as settings being reset after signature verification fails on unlock. The shell displays a localized alert and clears it with `nw_app_dismiss_notice`. The settings revision counter increments when a reset occurs.
- **Website icons are delivered as raw image bytes.** `nw_app_icon` returns cached image bytes for a hostname referenced in the snapshot, or null if not yet fetched, without blocking. When an icon finishes downloading, the icon revision counter increments so the shell can re-query.
- **No callbacks fire after `nw_app_free` returns**, so the shell can safely destroy its `context` immediately afterward.
- **Defensive C ABI.** Null pointers, out-of-bounds indices, and invalid UTF-8 strings safely return null or zero rather than crashing.

The C library covers the full desktop feature set with no macOS-specific assumptions: login (with two-step and new-device verification), unlock/lock, navigation categories and search, item detail, attachments and password history, creating and editing all item types, scanning an authenticator key from a QR code on the screen, folders, collections, trash, Sends, website icons, settings, password generation, biometric device unlock, local agent hosting, and SSH agent approval UI and configuration snippets.

Any binary linking the static library must also link a small set of platform system libraries, which can be printed with:

```sh
cd core
cargo rustc -p nw-ffi --release -- --print native-static-libs
```
