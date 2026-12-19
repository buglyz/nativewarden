# NativeWarden

NativeWarden is a native desktop password manager for your [Bitwarden](https://bitwarden.com) account—built with AppKit on macOS and WinUI 3 on Windows. It works with Bitwarden's hosted service and self-hosted servers like [Vaultwarden](https://github.com/dani-garcia/vaultwarden).

NativeWarden is free and open source. It is an unofficial client and is not created by, affiliated with, or endorsed by Bitwarden, Inc.

## What it does

- **Your full vault in a native desktop app.** Browse logins, cards, identities, secure notes, and SSH keys by type or folder, search as you type, and copy usernames, passwords, or verification codes with one click. Add and edit items of any type, attach files, and mark favorites. Deleted items move to the trash first.
- **Auto-fill logins.** On macOS, Safari and native apps suggest your logins directly under login fields. In Chrome, Edge, and Firefox, the NativeWarden browser extension fills them in. For apps that do not support auto-fill, such as remote desktop or VPN clients, a keyboard shortcut types your login one field at a time.
- **Passkeys.** Sign in with the passkeys in your vault and save new ones, in Safari and Mac apps on macOS 14 or later, and in Chrome, Edge, and Firefox through the browser extension. They are stored the way Bitwarden stores them, so they work in Bitwarden's own apps too.
- **Verification codes.** Live authenticator (TOTP) codes update in real time. To set one up, drag over the QR code a website shows and NativeWarden reads it off your screen. When a website asks for a code after you fill in a login, NativeWarden displays it in a small floating panel next to the page.
- **Save new logins.** If you enable it in the browser extension, NativeWarden prompts you to save logins you type into websites. Nothing is saved unless you confirm.
- **System biometric unlock.** Unlock with Touch ID or Apple Watch on macOS, or Windows Hello on Windows. Your master password always works as a fallback.
- **Automatic locking.** Locks your vault after a period of inactivity, or when your computer sleeps or the screen locks.
- **Bitwarden Send.** Share text or files through a link with an optional password, access limit, and expiration date.
- **Password generator.** Generate passwords with your preferred length and character sets.
- **SSH agent for `ssh` and `git`.** Optionally let `ssh` and `git` authenticate using SSH keys stored in your vault, with a confirmation prompt before each use.
- **Stays out of the way.** Closing the window leaves NativeWarden running in the menu bar or system tray, ready when you need it, and it can launch automatically when you log in.

For terminal workflows, NativeWarden also includes a command-line client, `nw`: see [the command line](cli/README.md).

## Download

Download NativeWarden from the [latest release](https://github.com/hronro/nativewarden/releases/latest).

- **macOS:** `NativeWarden.dmg`, for macOS 12 or later on Apple silicon and Intel Macs. Open the disk image and drag NativeWarden to Applications.
- **Windows:** Download the installer for your PC: `…-windows-x64-setup.exe` for most PCs or `…-windows-arm64-setup.exe` for ARM PCs (Windows 10 version 1809 or later). Because the installer is not signed yet, Windows SmartScreen may show "Windows protected your PC"—click **More info**, then **Run anyway**. NativeWarden uses Microsoft's Windows App Runtime, which the installer downloads automatically if it is not already installed.
- **Browser extension:** The browser ext3ension is available at [Chrome Web Store](https://chromewebstore.google.com/detail/nativewarden/fiecdogjilgghmpnbkkjfobbdhokkkim) and [Firefox Add-ons](https://addons.mozilla.org/en-US/firefox/addon/nativewarden/). It requires the NativeWarden desktop app on the same computer; enable browser extension integration in the app's settings.

The apps check for new versions and update with one click; nothing is downloaded until you choose to update, and checking can be turned off in Settings.

There is no Linux desktop app yet, though the `nw` CLI runs on Linux.

To get started, open NativeWarden and log in with your server URL, email address, and master password, just as in Bitwarden's official apps. Two-step login with an authenticator app, email code, or YubiKey is supported.

## Privacy

Your vault is encrypted locally on your computer—using the same encryption format as Bitwarden's official clients—before anything is sent to your server. NativeWarden communicates only with the server you log in to and its website icon service (which you can disable), and checks GitHub once a day for a new version (which you can also turn off). It collects no analytics, telemetry, or tracking data. The browser extension stores no vault data and communicates only with the local NativeWarden app. See the [privacy policy](PRIVACY.md).

## Not supported yet

- Passkeys as a system-wide provider on Windows (in browsers on Windows, the extension offers them).
- Passwordless accounts, such as SSO with trusted devices, and two-step login with passkeys, security keys, or Duo.
- Passphrase and username generation (the generator currently creates passwords only).
- Creating or moving items in an organization, or modifying accounts that use Bitwarden's newer encryption format (you can view and use them, but not edit them).

For the full list of limitations and test coverage, see [what is missing](docs/what-is-missing.md).

## Help and feedback

Questions, bug reports, and feature ideas are welcome on [GitHub Issues](https://github.com/hronro/nativewarden/issues).

## For developers

Documentation on how NativeWarden is structured, built, and tested:

- [Architecture](docs/architecture.md): a shared Rust core handles all logic, with native desktop UIs built on top via a C ABI.
- [Development](docs/development.md): building, testing, versioning, and icon generation.
- [The macOS app](macos/README.md), [the Windows app](windows/README.md), [auto-typing logins](docs/typing.md), [passkeys](docs/passkeys.md), [the browser extension](browser/README.md), and [the command line](cli/README.md).
- [Cryptography](docs/cryptography.md): encryption formats, security invariants, and verification.
- [What is missing](docs/what-is-missing.md) and [test coverage](docs/what-is-missing.md#test-coverage).
- [AGENTS.md](AGENTS.md): the design principles every change must follow.
- [Contributing](CONTRIBUTING.md).

## License

Copyright (C) 2026 the NativeWarden contributors

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the [GNU General Public License](LICENSE) for more details.
