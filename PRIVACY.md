# Privacy Policy

Last updated: December 18, 2026

This privacy policy applies to NativeWarden: the browser extension for Chrome, Edge, Firefox, and other Chromium-based browsers, as well as the NativeWarden desktop app it connects to. Both are free, open-source software maintained by the NativeWarden contributors at <https://github.com/hronro/nativewarden>.

**In short: the NativeWarden contributors do not collect any data about you.** Neither the browser extension nor the desktop app includes analytics, tracking, advertising, or telemetry, and nothing you do is ever sent to us.

## Browser extension

The browser extension has no vault of its own and stores no vault data. It only works alongside the NativeWarden desktop app on the same computer, communicating with it through the browser's native messaging interface. The extension makes no internet connections.

What the extension reads and when:

- **When you invoke it** (via the toolbar button, keyboard shortcut, or inline field button), it reads the current page's URL and login form field types, then asks the local desktop app for matching logins. When you select a login, the app returns the username, password, and (if present) verification code, and the extension fills them into the page. If you search, your search query is sent to the local app.
- **If you enable the inline button in login fields** in the extension's settings, the extension inspects the focused input field on pages you open so it can display the NativeWarden button inside login fields. It does not send any page data anywhere until you click the button.
- **If you enable saving typed logins** in the extension's settings, submitting a form that contains a password causes the extension to read the entered username, password, and page URL and send them to the local NativeWarden app. The desktop app then asks if you want to save or update the login. Nothing is saved unless you confirm.

Both optional features are disabled by default. Turning either one on causes the browser to prompt you for permission to access pages on all websites; turning them off revokes that permission.

All data exchanged by the extension goes exclusively to the NativeWarden app on your computer and nowhere else. The extension stores nothing locally; its toggle state is managed by the browser via the permissions you grant.

## Desktop app

The NativeWarden desktop app manages your Bitwarden vault. Apart from checking for updates (described below), it connects only to the server you log in to—either Bitwarden's hosted service or a self-hosted server such as Vaultwarden. It sends only the standard Bitwarden client requests needed to log in and sync your vault, with all vault items encrypted locally on your computer before leaving your device. Logins saved from the browser extension are encrypted and synced the same way.

When website icons are enabled (on by default; can be turned off in Settings), the app requests favicons for your saved login domains from your server's icon service. This reveals those hostnames to the icon service.

When checking for updates is enabled (on by default; can be turned off in Settings), copies of the app downloaded from GitHub fetch a small list of the latest version from GitHub once a day, and whenever you check by hand. As with any download, GitHub sees your IP address and the app's version; nothing about you or your vault is sent. A new version is downloaded only when you choose to install it. Copies from the Mac App Store or Microsoft Store do not check; their store updates them.

When you scan a QR code to add an authenticator key, you select the area of the screen that shows the code, and the app takes a picture of that area and nothing else to look for the code in. This happens only when you click the scan button and select an area. The picture is read on your computer, kept in memory only until it has been read, and never saved or sent anywhere. On macOS this requires your permission for NativeWarden to record the screen, which macOS asks for the first time.

No other information about you is sent anywhere.

The app stores your account metadata and an encrypted local copy of your vault in its local application data directory. Logging out deletes these files.

## Third parties

NativeWarden is not made by or affiliated with Bitwarden, Inc. The server you log in to—whether Bitwarden, Inc. or a self-hosted server—is operated under that provider's own privacy policy.

## Changes to this policy

If NativeWarden's data handling practices change, this policy will be updated here along with its effective date. Full revision history is available in the project's Git repository.

## Contact

If you have questions about this policy or how NativeWarden handles your data, please open an issue at <https://github.com/hronro/nativewarden/issues>.
