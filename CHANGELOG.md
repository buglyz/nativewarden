# Changelog

All notable changes to NativeWarden are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and NativeWarden uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Windows:** Simplified Chinese interface and installer wizard, following your system language.
- **macOS:** Simplified Chinese interface, following your system language.
- **Browser extension:** Simplified Chinese interface, following your browser language.
- **macOS and Windows:** Type a login into another app without a keyboard shortcut: select it and choose **Type into Another App** (on Windows, click the keyboard button above the login). NativeWarden goes back to the app you were using and opens the panel with the login's fields beside it.

### Changed

- **Windows:** Auto-Type is now on by default. Its keyboard shortcut stays off until you turn it on in Settings, so it no longer takes a key combination from other apps unasked: on some keyboard layouts, `Ctrl+Alt+B` is how you type `{`.
- **macOS and Windows:** Auto-Type's keyboard shortcut can now be turned off on its own in Settings. Turning Auto-Type on turns its shortcut on too, and if you already use the shortcut, it stays on.

### Fixed

- **Windows:** A `Ctrl+F` tooltip no longer pops up while the search box has the focus. The search box itself no longer shows the shortcut when you point at it; buttons still show theirs, such as `F5` on Sync.
- **macOS:** When your server is on your local network, the macOS prompt asking whether NativeWarden may find devices on local networks now says why it needs to.
- **Windows:** Editing an item now shows all of its notes, such as a secure note's text, instead of only the first line, so changing them no longer throws the other lines away. The same goes for the text of a Send and for an SSH private key.
- **Windows:** Line breaks you type in notes or in the text of a Send are now saved as the line feeds Bitwarden's own apps use, instead of carriage returns.

## [0.1.3] - 2026-12-19

### Added

- **macOS and Windows:** When a website shows the authenticator key for two-step login only as a QR code, a scan button beside a login's Authenticator Key field lets you drag over the code on your screen, and reads the key from it. NativeWarden's own windows get out of the way while you select, so the code can be underneath them. On macOS this needs your permission for NativeWarden to record the screen, which the first scan asks for.
- **macOS and Windows:** A login that has a passkey now shows it, with the date it was created, and you can remove the passkey when editing the login.
- **macOS:** Sign in with the passkeys in your vault, and save new ones, in Safari and other apps through AutoFill on macOS 14 or later. They are stored the way Bitwarden stores them, so they also work in Bitwarden's own apps.
- **Browser extension:** Sign in to websites with the passkeys in your vault, and save new ones. Turn it on in the extension's settings; when NativeWarden has no passkey for a website, your browser's own passkeys and security keys work as before.
- **`nw`:** `nw get ITEM --json` shows a login's passkey (never its key), and `nw edit ITEM --remove-passkey` removes it.

### Fixed

- **Browser extension:** The optional button inside login fields no longer keeps the page busy on every frame while it is shown, so leaving an empty login field focused no longer costs CPU time or battery.
- **Windows:** A `Ctrl+F` tooltip no longer pops up wherever the pointer rests in the window; it now shows only over the search box.

## [0.1.2] - 2026-12-14

### Changed

- **macOS:** Refined the interface across login, lock, vault, editor, settings, password generator, and floating panels with elevated cards, hover-responsive icon buttons, subtle gradient item icons, keycap shortcut badges, and clearer verification code countdowns.
- **Windows:** Refined the Fluent 2 interface across login, lock, vault, editor, settings, password generator, and floating panels with centered auth cards, favorite stars and scope headings in the item list, hover highlights on detail fields, larger verification code readouts, and keycap shortcut badges.

### Fixed

- **Windows:** Turning a setting on or off no longer makes the other switches on the settings page flicker.
- **Windows:** The floating panels for saving logins, verification codes, and Auto-Type no longer cut off the bottom of their contents, such as the Update button when updating a login protected by your master password.
- **Windows:** At display scales above 100%, the Sync and Lock buttons sit next to the window's minimize, maximize, and close buttons instead of leaving a wide gap before them.

## [0.1.1] - 2026-12-13

### Added

- **macOS and Windows:** The app tells you when a new version is available and installs it with one click. Nothing is downloaded until you choose to update, and you can turn off checking for updates in Settings.

## [0.1.0] - 2026-12-12

The first release.

### Added

- **macOS:** A native Mac app for macOS 12 or later. Browse, search, add, and edit logins, cards, identities, secure notes, and SSH keys; attach files; share text and files with Send; unlock with Touch ID or Apple Watch; and fill in logins in Safari and other apps with AutoFill.
- **Windows:** A native Windows app for Windows 10 version 1809 or later, with the same vault features and unlocking with Windows Hello.
- **macOS and Windows:** Auto-Type types a login into programs that cannot be filled in otherwise; a small panel shows the verification code a website asks for after a login is filled in; and an optional SSH agent lets `ssh` and `git` use SSH keys from your vault.
- **Browser extension:** Fill in logins from the NativeWarden app in Chrome, Edge, Firefox, and other Chromium-based browsers, and optionally save logins you type into websites.
- **`nw`:** A command-line client for macOS, Windows, and Linux that shares its unlocked vault with the app.
