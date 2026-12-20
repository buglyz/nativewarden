# The command line

```sh
nw login                       # prompts for server URL, email, and master password
nw get GitHub                  # prints the password of the item named GitHub
nw get GitHub --field totp     # prints its current authenticator code
nw get github.com -f username  # items can also be looked up by login URI or ID
nw get GitHub --json           # prints the full item as JSON
nw list
nw list --for https://example.com/login  # lists logins matching that URL
nw status
nw lock

nw add Mail --username me@example.com --generate --uri https://mail.example
nw add Visa --type card --set cardholder="A. Holder" --set exp-year=2031 --number-stdin
nw add Server --type ssh-key   # generates a new key; --private-key-stdin imports an existing one
nw ssh-agent on                # let ssh and git use vault SSH keys (see below)
nw browser on                  # enable browser extension integration (see browser/README.md)
nw edit Mail --password-stdin --add-uri https://webmail.example
nw rm Mail                     # moves to trash; `nw restore Mail` restores it
nw attachment Papers           # lists attachments; add a filename to download one
nw attachment Papers --add scan.pdf   # attaches a file; --remove NAME removes one
nw generate --length 32 --no-ambiguous
nw settings                    # lists all settings and their current values
nw settings set lock_timeout_secs 900   # updates a setting (vault must be unlocked)
```

`nw` is designed to be safe in shell startup scripts and command substitutions:

```sh
export GITHUB_TOKEN=$(nw get "GitHub token")
```

- **Only the requested value goes to stdout.** Prompts go directly to the controlling terminal and diagnostic messages go to stderr, so command substitution captures the value cleanly.
- **No ambiguous guesses.** Names must match exactly, and if multiple items match, the command fails without printing anything. Disambiguate with `--username`, `--folder`, or the item ID.
- **Fast lookups.** Each lookup is a single local IPC round trip taking a few milliseconds—no key derivation and no network call.
- **Prompt once when locked.** The first command on a locked vault prompts for the master password; subsequent commands reuse the unlocked agent. With `--no-prompt`—or when no terminal is available—a locked vault exits immediately with code 5 and advises running `nw unlock --password-stdin`.
- **Explicit opt-in for plain HTTP.** `nw login` refuses non-HTTPS server URLs that would transmit credentials unencrypted unless `--allow-unencrypted` is passed. Localhost servers are exempt.
- **Inherits password generator settings.** `nw generate` and `--generate` on `add`/`edit` start from your saved generator preferences (the same settings shown in the desktop app's Password Generator). Because the signed settings file can only be verified once unlocked, running `nw generate` while locked falls back to defaults (20 characters, all character sets) and prints a notice. CLI flags override individual options for that run: `--length` and toggle pairs such as `--symbols` / `--no-symbols`.

Run `nw --help` to see all subcommands and options.

## Installation

`nw` is bundled with the desktop apps and also distributed as a standalone binary:

- **macOS app:** Bundled at `NativeWarden.app/Contents/MacOS/nw`. Symlink it into your `PATH` to run it by name, for example `ln -s /Applications/NativeWarden.app/Contents/MacOS/nw /usr/local/bin/nw`.
- **Windows app:** Bundled at `bin\nw.exe` inside the installation folder. The installer adds this folder to your user `PATH` by default, and the Microsoft Store package exposes `nw` via an App Execution Alias automatically.
- **Standalone archive:** Available on GitHub Releases for macOS (universal binary), Windows (x64 and ARM64), and Linux (x86_64 and aarch64). Linux builds are statically linked against musl with no system library dependencies; Windows builds bundle the runtime statically and need no external DLLs.

Every build is the exact same `nw` binary sharing the desktop app's profile: logging in via one logs in the other, and when the desktop app is running, `nw` connects directly to it. The only exception is the Microsoft Store MSIX package on Windows, which uses its isolated package data directory—only the `nw` bundled inside that package shares it.

## Editing the vault

`nw add` creates an item, `nw edit` modifies one, and `nw rm` moves it to the trash. `nw rm --permanent` deletes an item permanently, and `--trash` targets an item already in the trash.

- **`nw add` creates a login by default.** Pass `--type` with `card`, `identity`, `note`, or `ssh-key` for other types. Card and identity fields are passed via `--set` (e.g., `--set first-name=Ada`; run `nw add --help` for field names), and `nw edit` supports both `--set` and `--unset`. Secure notes take content via `--notes` or `--notes-stdin`. SSH key items generate a new Ed25519 key by default, or import an unencrypted OpenSSH Ed25519 or RSA private key via `--private-key-stdin`.
- **Edits preserve unknown fields.** Before updating, the item is fetched fresh from the server, only your specified fields are modified, and everything else—including passkeys or fields added by newer clients—is sent back untouched.
- **Passkeys are shown, never exported.** `nw get ITEM --json` lists a login's passkey under `login.passkeys` (its website, account name, credential ID, and creation date) without its private key, which no command prints. `nw edit ITEM --remove-passkey` removes it; the website is not told, so sign in another way first if it is your only one. Passkeys are not created or used from the command line; see [passkeys](../docs/passkeys.md#passkeys) for where they are.
- **Password history is preserved.** Changing a login's password appends the previous password to its password history, matching official Bitwarden clients.
- **Secrets are never passed as command-line arguments.** Passwords, private keys, and card numbers (`--number-stdin`) are read from stdin or generated, preventing exposure in process listings and shell history.
- **Batch secret input via stdin.** `--values-stdin` accepts `NAME=VALUE` lines on stdin for `password`, `totp`, any `--set` field (such as a card's `code`), and custom fields (`field:NAME` or `hidden-field:NAME`). Non-secret values like usernames and URIs remain normal flags:

  ```sh
  printf 'password=%s\ntotp=%s\nhidden-field:PIN=%s\n' "$PW" "$KEY" "$PIN" |
    nw add Bank --username me --values-stdin
  ```
- **`nw` does not require master password reprompt.** Items marked with `--ask-again` (or in the desktop app) require master password reprompt in GUI apps before revealing, editing, removing attachments, trashing, or deleting. Because `nw` is designed for scripting, it executes requested operations while unlocked; vault locking protects the session.
- **Optimistic concurrency.** Updates include the item's last-seen revision timestamp so the server rejects conflicting edits instead of silently overwriting changes made on another device.

Editing requires a connection to the server; offline editing is not supported.

| Exit code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Server error or unexpected internal error |
| 2 | Invalid command-line arguments or input |
| 3 | No matching item or field found |
| 4 | Multiple items matched (ambiguous) |
| 5 | Vault is locked and cannot prompt for the master password |
| 6 | Not logged in, or session expired |
| 7 | Wrong master password, wrong verification code, or verification code required |
| 8 | Could not reach the server |

## Sends

Bitwarden Send shares text or files via an encrypted link that recipients can open in a browser without an account.

```sh
nw send text "Wifi for guests" "the password is hunter2"   # prints the share link
pbpaste | nw send text "From the clipboard" --days 1 --max-opens 1
nw send file ~/Documents/contract.pdf --password            # prompts for a Send password
nw send list
nw send show "Wifi for guests"            # shows details and access count
nw send link "Wifi for guests"            # prints the share link again
nw send edit "Wifi for guests" --disable
nw send password "Wifi for guests" --remove
nw send rm "Wifi for guests"
```

- **The link contains the encryption key.** Content is encrypted locally with a key derived from a secret stored in the URL fragment (after `#`), which is never sent to the server. Anyone with the link can decrypt the Send, so treat it as a secret. `nw send text` and `nw send file` print only the share link to stdout.
- **Sends expire and auto-delete.** By default, the server deletes a Send after 7 days (configurable with `--days`, up to 31). You can stop access earlier using `--expire-days`, `--max-opens`, or `nw send edit --disable`.
- **Optional server-side password.** Setting a password adds an extra server-checked gate before the Send can be retrieved; encryption itself is unchanged. Passwords are prompted on the terminal or read via `--password-stdin` and are never accepted as CLI arguments. Text content can be passed as an argument or omitted to read from stdin.
- **Remove a password before setting a new one.** `nw send password` refuses to overwrite an existing password because Bitwarden's server silently ignores password changes if one is already set. Run `--remove` first, then set the new password (note that the Send is briefly accessible by link alone in between).
- **Edits preserve the share link.** Updating a Send changes only the specified fields without changing its URL. Text Send content can be updated; file Send attachments cannot be replaced.
- **Files are encrypted in memory**, capped at 500 MB (matching Bitwarden's server limit). Bitwarden's hosted service restricts file Sends to paid plans and returns an error for free accounts.

Not supported: opening someone else's Send (use the link in a browser) and email-restricted Sends (Bitwarden paid feature—restricted Sends are still listed and their email lists are preserved on edit). On accounts using Bitwarden's newer encryption format, Sends can be listed, viewed (including share links), and deleted, but not created or edited.

**Verification:** Tested end-to-end against Vaultwarden (byte-for-byte text and file delivery, passwords, access limits, expiration, and disabling) and cross-checked bidirectionally with Bitwarden's official `bw` CLI (identical share links, password enforcement, and edits; file downloads are verified directly by our tests because `bw` rejects plain-HTTP test server URLs). Send test vectors (including newer encryption) and key/password derivations are cross-checked against Bitwarden's reference implementation. Against Bitwarden's hosted service, text Sends were created, edited, password-protected, disabled, and deleted via `nw` and the Windows app and opened with `bw`; file Sends on free accounts cleanly surface the server's plan error.

## The agent

The unlocked vault lives in a local background process—the agent—which `nw` launches on demand and communicates with over a user-private local endpoint (a Unix domain socket on macOS/Linux or a named pipe on Windows). Encryption keys reside only in agent memory and are discarded on `nw lock`, `nw agent stop`, reboot, or after the idle timeout (one hour by default). The idle timer tracks wall-clock/sleep time so a vault left open when closing a laptop will not remain unlocked overnight, and every incoming request checks expiration immediately rather than relying solely on a background timer. Desktop apps host the same agent in-process so the GUI and CLI share a single unlocked session. Desktop apps also lock on system sleep, screen lock, and fast user switching (controlled by `lock_when_away`); the standalone CLI agent cannot observe desktop session events and relies on the idle timeout.

`nw agent stop` shuts down the agent. If a running standalone agent belongs to an older or newer incompatible protocol version, `nw agent stop` terminates that process directly—it never kills a running desktop app, instead instructing you to quit or update the app.

## Staying up to date

The local vault cache syncs automatically when older than one hour (configurable via `sync_interval_secs`), whenever you run `nw sync` or trigger Sync Vault in the app, and after every local edit.

In addition, the vault host maintains a live notification connection to the server. When another device creates, modifies, or deletes an item, folder, or Send, the server pushes a notification identifying the change and originating device. For changes from other devices, the client triggers a full vault sync shortly after notifications settle. Notifications are treated purely as sync triggers—all vault data still comes from a normal authenticated sync, including while locked (updating the encrypted cache on disk).

Live notifications are strictly best-effort. Failed connections retry with exponential backoff, idle connections silent for over a minute are reconnected, and the periodic sync timer always acts as a fallback. Live connections bypass HTTP proxies. Push sync is tested automatically against Vaultwarden with two profiles and verified against Bitwarden's hosted notification host.

## The SSH agent

`ssh` and `git` can authenticate using SSH keys stored in your vault without exporting private keys to disk. When enabled, the vault host (desktop app or standalone agent) also acts as an SSH agent, serving public keys and producing signatures on demand.

The SSH agent is disabled by default. Enable it in the desktop app's Settings or with `nw ssh-agent on`. Both take effect immediately, show the socket/pipe path, and print the configuration snippet for `ssh`. Changing SSH agent settings requires an unlocked vault (`nw` prompts to unlock if locked, or errors if logged out). Running `nw ssh-agent` with no arguments prints current status without needing an unlocked vault:

```sh
nw ssh-agent                   # shows status, approval policy, socket path, and ssh config snippet
nw ssh-agent on --ask never    # enable without approval prompts (see below)
nw ssh-agent off
```

Point `ssh` to the agent via `SSH_AUTH_SOCK` or `IdentityAgent` in `~/.ssh/config` (which also works for GUI apps launched outside a shell):

```
Host *
    IdentityAgent "/Users/you/Library/Application Support/nativewarden/ssh-agent.sock"
```

**List and sign only.** Manage SSH keys as vault items in the app or via `nw add --type ssh-key` and `nw rm`. All mutating `ssh-add` operations (adding, removing, or locking keys) are intentionally rejected so `AddKeysToAgent` or `ssh-add -D` can never upload private keys or wipe vault items.

**Approval prompts.** Before signing with a key, NativeWarden asks for your approval according to `ssh_agent_ask`: `always` (default), `until_locked` (once per key per unlock session), or `never`. Items requiring master password reprompt always prompt on every use regardless of this setting, as do forwarded requests arriving from a remote host via `ssh -A` (whose approvals are never remembered).

- The desktop app displays the approval prompt, bringing itself to the front and showing the requested key, the operation (e.g., SSH login user, git commit signing, or generic signing), and the requesting process and parent process names (reported by the OS as hints, not cryptographic identities).
- When Touch ID or Apple Watch unlock is enabled on macOS (or Windows Hello on Windows), biometric approval acts as confirmation—approving signs and canceling denies. Otherwise, or if biometrics fail, a confirmation dialog appears with Deny/Cancel as the default button (so pressing Return accidentally while typing will not approve a request).
- Forwarded requests from remote hosts always show an explicit warning dialog and never accept biometric approval alone (since OS biometric prompts lack space for the forwarding warning). Unlocking with biometrics while a forwarded request is waiting unlocks the vault and then shows the dialog.
- Up to 8 signing requests may wait in the queue at once; additional requests are rejected.
- If only the standalone CLI agent is running (no GUI app to show prompts), any policy other than `--ask never` rejects all signing requests, which `nw ssh-agent` notes. With `never`, any process running as your user can request signatures while the vault is unlocked.
- Pending requests time out after two minutes, or sooner if the client disconnects.

**Public keys remain listed while locked**, though signing is refused until unlocked. Because `ssh` queries available public keys before requesting a signature, listing cached public keys lets `ssh` trigger an unlock prompt in the desktop app; unlocking then continues straight to approval (or signs immediately when unlocked via biometrics for a local request). Cached public keys exist only in memory, so nothing is listed until the vault has been unlocked at least once after startup.

**Select specific keys with `IdentityFile` when you have many keys.** `ssh` offers every listed key in sequence until a server accepts one or disconnects for too many authentication attempts. Each SSH key item in the desktop app provides buttons to export the public key and copy a ready-to-use `~/.ssh/config` snippet:

```
Host example.com
    IdentityAgent "/Users/you/Library/Application Support/nativewarden/ssh-agent.sock"
    IdentityFile ~/.ssh/deploy-key.pub
    IdentitiesOnly yes
```

Both Ed25519 and RSA keys are supported. RSA signs with SHA-256 or SHA-512 as requested; legacy SHA-1 (`ssh-rsa`) is rejected. Git commit signing and agent forwarding (`ssh -A`) work automatically through standard list/sign requests.

On Windows, the agent listens on both its own named pipe (printed by `nw ssh-agent`) and the default OpenSSH pipe (`\\.\pipe\openssh-ssh-agent`) if no other service holds it. If Windows' built-in "OpenSSH Authentication Agent" service is stopped (the default), `ssh` connects automatically with zero configuration; if that service is running, NativeWarden avoids conflicting with it and listens on its own pipe.

**Verification:** Tested on macOS and Linux with real OpenSSH binaries (`ssh-add`, `ssh-keygen`, and `ssh` login against `sshd` with Ed25519 and RSA keys). Tested manually on Windows 11 with built-in OpenSSH via both the default pipe and custom pipe (`ssh-add`, `ssh-keygen`, remote `ssh` login, and locked-vault rejection); automated Windows CI tests speak the SSH agent wire protocol directly over named pipes.

## Files

All local data lives in one directory: `~/Library/Application Support/nativewarden` on macOS, `~/.local/share/nativewarden` on Linux (with sockets in `$XDG_RUNTIME_DIR` when set), and `%LOCALAPPDATA%\nativewarden` on Windows. Set `NW_DATA_DIR` to override this path.

- `account.json`: Session tokens and your user keys, still encrypted under your master key.
- `vault.json`: Local cache of your vault, stored encrypted exactly as received from the server.
- `settings.json`: Optional signed settings file containing `lock_timeout_secs` (default 3600; 0 disables), `lock_when_away` (default true; lock on sleep, screen lock, or user switch), `sync_interval_secs` (default 3600; 0 disables automatic sync), `clear_clipboard_secs` (default 90; 0 disables), `website_icons` (default true), `ssh_agent` (default false), `ssh_agent_ask` (`always`, `until_locked`, or `never`; default `always`), `generator` (`length`, `lowercase`, `uppercase`, `digits`, `symbols`, `avoid_ambiguous`), `status_icon` (default true; keep a menu bar/tray icon when closed), `update_checks` (default true; desktop apps from GitHub Releases check for a newer version; see [updates](../docs/development.md#updates)), `autotype` (default true on Windows, false elsewhere), `autotype_by_shortcut` (default false; whether Auto-Type also starts with its global shortcut, turned on whenever `autotype` is), and `autotype_shortcut` (default `ctrl+alt+b`; see [Auto-Type](../docs/typing.md#auto-type)). Desktop apps update this file immediately from Settings, and `nw settings set` updates any field using dot notation (e.g., `nw settings set generator.length 24`).

  **Settings can only be changed while the vault is unlocked.** Auto-lock timeout, clipboard clearing, SSH agent approval rules, and password generator options belong to the vault owner, so changes (including disabling biometric unlock) are rejected while locked or logged out. Desktop apps hide Settings until unlocked, and `nw` prompts to unlock before reading or writing settings.

  **`settings.json` is signed and should not be hand-edited.** Although stored in plaintext for readability, the file carries an HMAC `signature` computed with a key derived from your vault key over canonicalized fields. On unlock, the signature is verified; if tampered with or externally modified, the file is deleted, all settings reset to defaults, and you are notified via a dialog in the app or a stderr message in `nw`. Before the first unlock, a few startup-critical settings are read provisionally: `status_icon`, `ssh_agent` (which has no keys cached yet), and `autotype` with its shortcut settings (which cannot type anything until unlocked and verified). All other settings stay at defaults until verification succeeds. Logging out removes `settings.json`.

  Limitations of settings signing: deleting `settings.json` silently restores defaults; restoring an older legitimately signed backup replays those older settings; and no local file can defend against a malicious process running as your user after you unlock the vault.
- `icons/`: Cached website favicons (refreshed monthly). Cached files are encrypted with a key derived from your user key and named using a keyed hash of the hostname, hiding which sites are cached while locked. Logging out deletes this directory.
- `device-unlock.json`: Created only when biometric device unlock is enabled. Stores your user key wrapped with a device-bound secret plus the metadata needed to derive it again. Disabling device unlock or logging out deletes it.

Your master password is never saved to disk. Without it, local files cannot be decrypted—with the single opt-in exception of [Touch ID / Apple Watch](../macos/README.md#touch-id-and-apple-watch) (or Windows Hello), which delegates unwrapping to the device's hardware security module after biometric verification.

When website icons are enabled, desktop apps fetch favicons from your server's icon service (`icons.bitwarden.net` for bitwarden.com, or your self-hosted server), which reveals login hostnames to that service. Setting `"website_icons": false` disables all icon requests. Non-public addresses (IP addresses, single-label hostnames, `.local`, `.onion`, `.i2p`, etc.) are never queried. The CLI never fetches icons.
