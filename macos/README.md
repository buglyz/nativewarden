# The macOS app

Open `macos/NativeWarden.xcodeproj` in Xcode and run it. In addition to Xcode, you need a Rust toolchain because the Xcode build compiles the Rust core—the first build takes a minute or two, and subsequent builds compile only what changed. The app is built and tested with Xcode 26 and 27 and targets macOS 12 and later. Feature limitations on older macOS releases are documented in [what is missing](../docs/what-is-missing.md#what-is-missing).

Features:

- **Login:** Supports Bitwarden's hosted service and self-hosted servers, two-step login (authenticator app, email code, or YubiKey), and emailed new-device verification codes. Plain HTTP server URLs require explicit opt-in via a checkbox. Pending two-step login sessions expire after 10 minutes (clearing the entered master password). On macOS 15 and later, a server on your local network (such as a NAS) can be reached only once you allow NativeWarden to find devices on local networks: macOS asks the first time NativeWarden connects to it, and the choice can be changed later under **System Settings → Privacy & Security → Local Network**.
- **Unlock, lock, and log out:** Locks automatically after idle timeout, system sleep, screen lock, or fast user switching.
- **Sidebar navigation:** All Items, Favorites, item types, folders (plus Unassigned), organization collections, Sends, and Trash—each with item counts. Create, rename, and delete folders directly in the sidebar, and search the item list as you type by name, username, or URI.
- **Item details:** Displays grouped fields. Pressing Escape deselects the current item from anywhere in the window (in the editor, Escape cancels editing). Secrets render as dots until revealed, with color-coded digits and punctuation to distinguish ambiguous characters. Clicking a field copies it; copied secrets are flagged as concealed and local-only (ignored by clipboard managers and Universal Clipboard) and cleared automatically after 90 seconds if unchanged. Live verification codes show a countdown ring, and password history lists previous passwords with replacement timestamps.
- **Attachments:** View, save, upload (via the paperclip button or drag-and-drop), and delete file attachments (with confirmation). Files are encrypted locally before upload.
- **Master password reprompt:** Items marked for master password reprompt require re-entering your master password before revealing, copying, editing, removing attachments, trashing, or deleting. Approval persists while viewing the item and resets when navigating away.
- **Creating and editing items:** Supports logins, cards, identities, secure notes, and SSH keys, including notes, folders, favorites, and custom fields (text, hidden, boolean, and linked). Generate passwords inline using your Password Generator settings, configure per-URI match detection, and generate or import unencrypted OpenSSH Ed25519/RSA private keys from the clipboard. Changes are only uploaded on Save, and closing an editor with unsaved changes prompts for confirmation.
- **Scanning an authenticator key:** When a website shows the key for two-step login only as a QR code, the button beside a login's Authenticator Key field reads it off the screen. The displays dim and the pointer becomes a crosshair, as when taking a screenshot of a selection; drag over the code, or press Escape to cancel. NativeWarden's own windows are out of sight while you select, so the page with the code can be underneath them. Only the area you select is captured: the core finds the code in it and reads the key, which is then shown in the open so you can see which account it is for, and the picture is discarded as soon as it has been read. macOS lets an app see other apps' windows only once you allow it to record the screen: the first scan offers to open that list in System Settings (**Screen & System Audio Recording** under Privacy & Security; **Screen Recording** before macOS 15), and macOS may ask you to quit and reopen NativeWarden afterwards. The area is captured with ScreenCaptureKit on macOS 14 and later, and with the older window list API on macOS 12 and 13.
- **Trash:** Move items to Trash, restore them, or delete them permanently (with confirmation).
- **Sends:** Share text or files via encrypted links with one-click copy, optional password, access limit, expiration date, and deletion date (default 7 days). See [Sends](../cli/README.md#sends) for details and limitations.
- **Touch ID and Apple Watch:** Unlock with Touch ID or by double-clicking your Apple Watch side button once enabled in Settings, with your master password always available as a fallback. See [Touch ID and Apple Watch](#touch-id-and-apple-watch).
- **SSH agent:** Authenticate `ssh` and `git` using vault SSH keys with per-use approval prompts. See [the SSH agent](../cli/README.md#the-ssh-agent).
- **Password generator:** Standalone window (File → Password Generator) displaying a generated password with regenerate/copy buttons and controls for length, uppercase, lowercase, digits, symbols, and excluding ambiguous characters. The exact same options appear in a popover beside password fields in the item editor.
- **AutoFill:** Native Safari and macOS app credential suggestions, including verification codes on macOS 15+ and passkeys on macOS 14+. Requires a build signed with AutoFill provisioning profiles; see [AutoFill](#autofill).
- **Passkeys:** A login shows its passkey and when it was created, and the editor shows the website it is for and lets you remove it. Signing in with passkeys and saving new ones happens through AutoFill; see [passkeys](../docs/passkeys.md#passkeys).
- **Menu bar presence:** Closing the main window keeps NativeWarden running in the menu bar (removing its Dock icon) so it continues serving `nw`, `ssh`, and AutoFill. Clicking the menu bar icon restores the window and Dock icon; right-clicking shows a menu including Quit NativeWarden. Disabling the menu bar icon in Settings keeps the app in the Dock instead.
- **Open at login:** Optional toggle in Settings (macOS 13+). When launched at login with the menu bar icon enabled, NativeWarden starts silently without opening a window.
- **Auto-Type:** Types login fields one at a time into apps without AutoFill support, from **Item > Type into Another App** (which brings back the app that was in front before NativeWarden) or an optional keyboard shortcut. Requires Accessibility permission. See [Auto-Type](../docs/typing.md#auto-type).
- **Live sync:** Automatically fetches updates shortly after another device modifies the vault. See [staying up to date](../cli/README.md#staying-up-to-date).
- **System AutoFill disabled inside NativeWarden:** NativeWarden suppresses macOS AutoFill suggestions inside its own master password and editor fields by registering `NSAutoFillHeuristicsEnabled = false` (plus its macOS 12 predecessor key) in default user defaults at startup, both in the app and the AutoFill extension. This also prevents SMS/Mail one-time code suggestions from appearing inside the login form.
- **Settings:** Five-tab window—General (menu bar icon, open at login, website icons, sync interval, update checks), Security (lock timeout, lock on sleep/screen lock, clipboard timeout, Touch ID / Apple Watch), AutoFill (system AutoFill status, browser extension, excluded save-prompt sites), Auto-Type (toggle, keyboard shortcut on or off and its recorder, Accessibility permission), and SSH Agent. Each tab stays concise, with detailed usage notes behind the help button at the bottom. Settings are only accessible while the vault is unlocked and close automatically on lock or logout (the Password Generator stays open with options disabled). If `settings.json` fails signature verification on unlock, settings reset to defaults and a sheet notifies you; see [Files](../cli/README.md#files).
- **Updates:** Copies from GitHub Releases check for a newer version with [Sparkle](https://sparkle-project.org) once a day, and on **NativeWarden → Check for Updates…**. A new version is announced in Sparkle's window, or in a notification while NativeWarden runs only in the menu bar, and is downloaded only when you choose to install it. Checking can be turned off in Settings → General. See [updates](../docs/development.md#updates).
- **Shared session with `nw`:** While running, the app hosts the local agent so unlocking or locking in either the app or `nw` applies to both.

See [what is missing](../docs/what-is-missing.md#what-is-missing) for unsupported features.

The app is built in Swift with programmatic AppKit UI. It holds no business logic—it renders core snapshots and forwards user actions, including item editing (where the core owns the draft and specifies each field's control type, dirty state, and validity). The macOS layer handles only localized copy, window management, and OS integrations.

Local builds automatically sign with an Apple Development certificate if one exists in your keychain, or fall back to ad-hoc signing (`-`). Before each build, `macos/detect-signing.sh` detects your team automatically without hardcoding team IDs in the repository. If you have certificates for multiple teams, specify the team in the git-ignored `macos/Signing.local.xcconfig`:

```
DEVELOPMENT_TEAM = ABCDE12345
```

CI environments can set `NW_SIGNING_TEAM` instead. Run `macos/detect-signing.sh` directly to inspect what it chooses; see `macos/Signing.xcconfig` for details.

Tests for the menu bar icon, Dock visibility, and login items verify menus, settings, and state rules without mutating the test runner's actual menu bar, Dock, or Login Items. Accounts using Bitwarden's newer encryption format are read-only here just as in `nw`. The main app is intentionally unsandboxed so it can share its data directory and IPC socket with `nw`.

## AutoFill

NativeWarden integrates with macOS's system AutoFill Credential Provider: Safari and native Mac apps suggest matching logins directly beneath username and password fields, and choosing "NativeWarden…" from the system password picker opens the full list of matches plus a vault-wide search.

- **URI matching:** Matches logins using each item's configured URI match rules (base domain by default, matching official Bitwarden clients). Test matching for any URL with `nw list --for ADDRESS`.
- **Verification codes:** On macOS 15+, macOS can request and fill TOTP codes natively when a page labels the field appropriately. Because many sites omit that label—and older macOS versions lack third-party code fill—filling a login with a TOTP code triggers a floating verification code panel from the desktop app afterward (see [verification code prompt after auto-fill](../docs/typing.md#verification-code-prompt-after-auto-fill)). The extension itself exits immediately and never touches the clipboard; if macOS requests the code natively, the panel dismisses automatically.
- **Passkeys:** On macOS 14 and later, the passkeys in your vault appear in the system's passkey sheet where their website or app asks to sign in, and choosing one signs in without opening anything when the vault is unlocked. Choosing "NativeWarden…" there lists the website's passkeys, followed by its logins in case you want the password instead. When a website offers to create a passkey and you pick NativeWarden, the AutoFill sheet asks where to save it: in a new login, or in one of the website's logins that has no passkey yet (search to find any other login). The passkey is created by the main app and reported to the website only once your server has stored it, so this step needs a connection. NativeWarden publishes each passkey's website, account name, credential ID, and user handle to `ASCredentialIdentityStore`, like usernames for logins, and never its key: the extension is handed a signature, not the key. A passkey in a login that requires master password reprompt signs only after you enter the master password in the sheet. See [passkeys](../docs/passkeys.md#passkeys) for the rules the core enforces.
- **Unlocking in place:** If the vault is locked when AutoFill opens, you can unlock directly in the AutoFill sheet using your master password, Touch ID, or Apple Watch. The main app performs biometric verification on the extension's behalf so the system prompt attributes it to NativeWarden, unlocking both the app and `nw`. Unlocking from the main window dismisses the extension's lock prompt automatically. Items requiring master password reprompt always require the master password—biometrics are not accepted.
- **Requires the main app:** The AutoFill extension runs sandboxed with no vault or encryption keys of its own and communicates with the main app over an AutoFill-only socket in a shared App Group directory. If the app isn't running, the extension offers to launch it quietly without opening a window. Enabling "Open at login" keeps NativeWarden ready in the background.
- **Mutual code-signature verification:** Because any local process could probe or squat on the shared socket—and master passwords cross it during unlock—both ends verify the peer process's Apple code signature before exchanging data. Each side requires an identical Team ID and the exact expected bundle identifier (`app.nativewarden` and `app.nativewarden.autofill`). The main app reclaims the socket path on startup; if an unexpected peer answers, the extension aborts without sending data and offers to launch NativeWarden. Biometric prompts triggered over IPC are only accepted on this verified AutoFill socket.
- **QuickType suggestion store:** To populate inline suggestions, NativeWarden publishes only site identifiers and usernames (no passwords), and what identifies each passkey (no keys), to `ASCredentialIdentityStore`. The store stays updated while unlocked, remains intact while locked, and is cleared on logout. It populates as soon as you enable NativeWarden in System Settings; until then, Safari still shows NativeWarden under the field's key icon.
- **Enabling AutoFill:** Where macOS places this setting depends on your OS version: **System Settings → General → AutoFill & Passwords** (macOS 15+), **System Settings → Passwords → Password Options** (macOS 13–14), or **System Preferences → Extensions → Password AutoFill** (macOS 12). NativeWarden's AutoFill settings tab displays the exact path for your macOS version and opens it directly on macOS 14+.

Browser coverage: Firefox does not use macOS system AutoFill, and Chrome/Chromium browsers do not use it for passwords—use [the browser extension](../browser/README.md#the-browser-extension) for those browsers, for passkeys as well.

Known macOS 12 + Safari 17 quirk: Safari 17 on macOS 12 does not display inline QuickType suggestions under fields (though clicking the key icon and choosing NativeWarden still works). macOS 12's API writes credential identities as type 0, whereas Safari 17 expects type 1; this cannot be worked around via public APIs. Safari 15.6 on macOS 12 displays inline suggestions normally.

### Building with AutoFill

macOS only loads an AutoFill extension from an app signed with provisioning profiles granting the AutoFill Credential Provider capability. Because provisioning profiles are tied to an Apple Developer team, none are committed to the repository. By default, Xcode builds the extension target to verify compilation but omits embedding it, and Settings notes that the build lacks AutoFill.

To build with AutoFill, you need an Apple Developer account (Account Holder or Admin role) to create two Explicit App IDs and matching provisioning profiles under **Certificates, Identifiers & Profiles**:

**Create the two App IDs** (`app.nativewarden` and `app.nativewarden.autofill`):

1. Select **Identifiers** in the sidebar and click **+**.
2. Choose **App IDs**, continue, and select type **App**.
3. Enter a description, choose **Explicit**, and enter the exact bundle ID above.
4. Under Capabilities, enable **AutoFill Credential Provider** and **App Groups** (no manual group creation is needed; the shared group uses your team ID prefix automatically).
5. Continue and click **Register**.

If an App ID already exists, edit it to enable those capabilities and regenerate any existing profiles.

**Create the two provisioning profiles** (one per App ID) under **Profiles → +**:

- **Developer ID** (under Distribution) for release/CI builds: select the App ID and your Developer ID Application certificate.
- **Mac App Development** (under Development) for local Xcode runs: select the App ID, your development certificate, and registered test Macs (add Apple silicon Macs by Provisioning UDID from System Information → Hardware).

Name, generate, and download both profiles.

**CI / GitHub Actions setup:** Add the two base64-encoded Developer ID profiles as repository secrets:

```
base64 -i the-app-profile.provisionprofile | gh secret set PROVISIONING_PROFILE_APP
base64 -i the-extension-profile.provisionprofile | gh secret set PROVISIONING_PROFILE_AUTOFILL
```

`PROVISIONING_PROFILE_APP` is for `app.nativewarden`, and `PROVISIONING_PROFILE_AUTOFILL` is for `app.nativewarden.autofill`. Releases and manual `Build on push` runs then automatically enable AutoFill, validating each profile's App ID, team, capability, distribution type, and expiration before signing, and verifying the resulting bundle entitlements afterward. If neither secret is set, signed builds succeed without AutoFill. Automatic push builds are always ad-hoc signed without AutoFill.

**Local Xcode setup:** Double-click both development profiles to install them, then add to `macos/Signing.local.xcconfig` (git-ignored):

```
NW_AUTOFILL = YES
NW_APP_PROFILE = <name of profile for app.nativewarden>
NW_AUTOFILL_PROFILE = <name of profile for app.nativewarden.autofill>
```

Include `DEVELOPMENT_TEAM` if auto-detection needs disambiguation, then build and run in Xcode.

Enable NativeWarden in System Settings as described under [AutoFill](#autofill). Verify entitlements with `codesign -d --entitlements - NativeWarden.app`—both the app and `Contents/PlugIns/NativeWardenAutoFill.appex` should declare `com.apple.developer.authentication-services.autofill-credential-provider` and the team-prefixed App Group, with App Sandbox on the extension.

CI-signed builds have been verified manually on macOS 27 with Safari inline suggestions and extension-to-app communication; automated tests use a mock system layer, which for passkeys drives the extension's own screens against the app and checks each signature with CryptoKit.

## The Mac App Store build

The `NativeWardenAppStore` target (scheme **NativeWarden App Store**) builds the same app for the Mac App Store. It shares every source file with the `NativeWarden` target and differs where the App Store requires it:

- It runs in the App Sandbox, with the entitlements in `macos/AppStore/`: network access, files the user picks in an open or save panel, the app group and AutoFill when signed for them, and the browsers' `NativeMessagingHosts` folders so the browser extension can be registered.
- It has no updater: Sparkle is not linked and its Info.plist keys are absent (`NW_UPDATES = NO`), since the App Store updates the app.
- It has no Auto-Type (`NW_AUTOTYPE = NO`; see [Auto-Type](../docs/typing.md#auto-type)).
- It keeps its vault, settings, and sockets in the app group container, `~/Library/Group Containers/<team>.app.nativewarden`, which the app, its AutoFill extension, and the `nw` inside it share. It does not use the `~/Library/Application Support/nativewarden` folder of a copy from GitHub Releases, so moving from one to the other means logging in again. The SSH agent's socket is in the container too.
- The `nw` inside it is sandboxed on its own, with an Info.plist built into the binary (`app.nativewarden.nw`), so it runs from Terminal and when a browser starts it. Like any sandboxed tool, it cannot open files by path, so attaching a file to an item or sending one from the command line does not work in this build.

Its product is `NativeWarden.app` too, so build one of the two app targets at a time; each scheme builds only its own. The tests run against the `NativeWarden` target. Without App Store provisioning profiles, the App Store build is only sandboxed, which is enough to try it:

```sh
xcodebuild -project macos/NativeWarden.xcodeproj -scheme "NativeWarden App Store" CODE_SIGN_IDENTITY=- NW_AUTOFILL=NO build
```

To sign it for the App Store, set `NW_AUTOFILL = YES`, `NW_APP_STORE_PROFILE` and `NW_AUTOFILL_PROFILE` to the App Store provisioning profiles for `app.nativewarden` and `app.nativewarden.autofill`, and `CODE_SIGN_IDENTITY = Apple Distribution` in `Signing.local.xcconfig` (see `macos/Signing.xcconfig`).

The **Build Mac App Store app** workflow (`.github/workflows/build-app-store.yml`) builds, signs, checks, and uploads it to App Store Connect, where it appears in TestFlight once Apple has processed it; every release runs it, and it can also be started by hand from the Actions tab. Submitting a build for review is done in App Store Connect. Its build number is the time of the build (UTC year, day of the year, hour, and minute), since the App Store needs a higher one for every upload, even of the same version. It uses these repository secrets, besides `APPLE_TEAM_ID` and the App Store Connect API key the Developer ID build uses:

- `APP_STORE_CERTIFICATES_P12` and `APP_STORE_CERTIFICATES_PASSWORD`: the Apple Distribution and Mac Installer Distribution certificates, with their private keys, exported together as one `.p12`.
- `APP_STORE_PROFILE_APP` and `APP_STORE_PROFILE_AUTOFILL`: the Mac App Store Connect provisioning profiles for `app.nativewarden` and `app.nativewarden.autofill`, base64-encoded (`base64 -i <file>.provisionprofile`).

## Touch ID and Apple Watch

Settings → Security provides independent toggles for Touch ID and Apple Watch unlock (configurable while unlocked). Your master password always remains available as a fallback.

The macOS login password is intentionally not supported as an unlock method because system passwords are often weaker or shared and would weaken vault security.

**How it works:** NativeWarden generates a Secure Enclave private key restricted to Touch ID, Apple Watch, or either—a key that never leaves the enclave. Using ECDH key agreement with an ephemeral key pair, the core derives a wrapping key to encrypt your user key, then discards the ephemeral private key. Afterward, recovering the wrapping key requires the Secure Enclave to perform key agreement after verifying your fingerprint or Apple Watch. Disk (`device-unlock.json`) stores only the wrapped user key, the enclave key reference, and the ephemeral public key, none of which work on another Mac or without biometric approval.

Because a single enclave key encodes the active policy (Touch ID, Apple Watch, or either), changing toggles generates a new key and requires confirming your master password—ensuring someone walking up to an already-unlocked vault cannot enroll new unlock methods. Disabling the last toggle requires neither.

Key security properties:

- **Invalidated by fingerprint changes:** Adding or removing a Touch ID fingerprint invalidates the enclave key so someone with your Mac password cannot enroll their own finger to open your vault. Re-enable Touch ID after unlocking with your master password.
- **Apple Watch scope:** macOS authorizes any unlocked Apple Watch on your wrist signed in to your Apple Account and enabled in System Settings—it cannot restrict to a single specific watch. That is why Apple Watch is a separate opt-in toggle.
- **Bound to vault keys:** Rotating your account's encryption key invalidates `device-unlock.json` and falls back to your master password.
- **Not used by `nw`:** `nw unlock` always prompts for your master password, though unlocking in the desktop app unlocks `nw` simultaneously.
- **Process isolation trade-off:** Because the enclave key reference lives in `device-unlock.json` rather than a provisioning-profile-gated Keychain access group, another process running as your user could read the file and invoke the Secure Enclave—but it still cannot bypass the biometric prompt, and macOS will display that other process's name instead of NativeWarden. Always cancel unexpected Touch ID prompts. This design allows Touch ID to work in standard builds without requiring Apple entitlements or provisioning profiles.
- **Reprompt items unaffected:** Items requiring master password reprompt still require typing your master password.
- **Hardware requirement:** Requires a Mac with a Secure Enclave (all Apple silicon Macs and T2 Intel Macs). Apple Watch unlock also requires a Secure Enclave.

NativeWarden automatically prompts once when opened or foregrounded while locked (and on button click). Canceling or failing never re-prompts automatically. If Touch ID or Apple Watch is temporarily unavailable (e.g., watch not worn), clicking the unlock button explains why.

Policy and storage live in the core: the core knows nothing about Touch ID or Apple Watch—it stores an opaque wrapped key blob and decides when automatic prompts should trigger (`nw_app_note_present` / `nw_snapshot_asks_device`). The macOS shell simply handles Secure Enclave interaction, mirroring Windows Hello on Windows.

Automated tests exercise real Secure Enclave keys alongside mocked biometric evaluation prompts.
