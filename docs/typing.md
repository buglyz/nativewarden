# Auto-Type

Auto-Type is designed for apps where system AutoFill and browser extensions do not reach—remote desktop clients, VPN clients, game launchers, terminals, and custom login windows. Both the macOS and Windows apps support it. It is on by default on Windows, where typing into other apps needs no permission, and off by default on macOS, where it needs Accessibility permission; turn it on or off in Settings.

There are two ways to start it:

- **From a login in NativeWarden:** select the login and choose **Type into Another App** (on macOS, in the Item menu or with the keyboard button beside the login's name; on Windows, with the keyboard button above the login, **Type into another app**). NativeWarden brings back the app you were using before you switched to it—or, if it does not know one, waits for the next app you switch to—and opens the panel beside that app's window. A login that requires master password reprompt asks for it in NativeWarden first.
- **With the keyboard shortcut:** click into the target app's input field and press the Auto-Type shortcut (`Ctrl+Alt+B` on Windows, `Control+Option+B` on macOS, customizable in Settings). The shortcut has its own setting. It is off by default on Windows, so no key combination is taken from other apps until you ask for it: on Windows, `Ctrl+Alt` is also `AltGr`, which some keyboard layouts use to type characters such as `{`. Turning Auto-Type on turns its shortcut on too, and you can then turn the shortcut off on its own. If you used the shortcut before it had a setting of its own, it stays on.

Either way, a compact floating panel appears beside the window listing the login's fields—username, password, verification code, and custom fields—each with a **Type** button that types that field at the current cursor position. The panel never steals keyboard focus, so your cursor remains in the target app and you advance between fields yourself with Tab or the mouse. The panel stays visible until you close it or it times out.

With the shortcut on, you can also operate Auto-Type entirely from the keyboard without leaving the target window. The first nine fields can be typed using your Auto-Type modifier keys plus `1`–`9` (e.g., `Ctrl+Alt+1` for username, `Ctrl+Alt+2` for password on Windows; `⌃⌥1` and `⌃⌥2` on macOS). Each row displays its shortcut next to the button, and these shortcuts are only active while the panel is open. Pressing the Auto-Type shortcut again in the same window dismisses the panel. With the shortcut off, the panel has no row shortcuts either.

To keep the panel uncluttered for frequent use, usage instructions live in Settings rather than inside the panel itself. If you switch to a different window, the **Type** buttons disable and the panel reminds you to click back into the target window.

Earlier prototypes typed username, Tab, and password in a single macro, but Tab behavior varies too widely across apps to be reliable—single-field typing avoids misdirected passwords.

Because Auto-Type cannot inspect form structure and only sees the active window's title and app name, the core enforces strict matching and safety rules across both platforms. Matching applies to the shortcut: a login you chose in NativeWarden is typed into the window you go to, whatever its title, browsers included, since you picked the login yourself.

- **Window matching (`apptitle://`):** Uses the same `apptitle://` URI convention as Bitwarden's desktop app: a login matches if any URI starts with `apptitle://` and the remainder appears anywhere in the window title (case-insensitive). For example, `apptitle://Remote Desktop` matches "Remote Desktop Connection". Add `apptitle://` URIs in a login's editor alongside website URLs. On macOS, where window titles often omit the application name, the app name is included in matching.
- **Immediate panel only for a single non-browser match:** The typing panel opens directly only when exactly one login matches and the target window is not a web browser.
- **Manual login picker otherwise:** If zero or multiple logins match—or whenever the target window is a web browser—a small picker dialog opens with vault-wide search. Browser window titles are controlled by web pages and can be spoofed, so browsers always require manual selection (use the browser extension for web logins).
- **Remembering a login for a window:** Check the "Remember for this window" box in the picker to add an `apptitle://` URI to the chosen login (compatible with Bitwarden's desktop app). NativeWarden suggests the trailing portion of the window title (e.g., `Notepad` from `notes.txt - Notepad`), which you can edit as long as it remains a substring of the current window title. The panel reports whether saving succeeded or failed (for example, if offline) while still letting you type the login. Remembering is never offered for browser windows or read-only v2-encrypted accounts.
- **Secrets stay masked:** Usernames and plain custom fields are shown in clear text; passwords, TOTP codes, and hidden fields show as dots. TOTP codes are computed live at the moment they are typed.
- **Vault lock and reprompt honored:** If the vault is locked, NativeWarden comes to the front at the lock screen explaining what is waiting; if the chosen login requires master password reprompt, you must enter your master password before fields appear.
- **Pinned to the originating window:** Fields only type while the original target window is focused. The panel closes automatically if that window closes, the vault locks, or two minutes pass without activity. A login chosen in NativeWarden that is still waiting for its window is dropped the same way: when the vault locks, or after two minutes.

Limitation: Auto-Type cannot tell whether your cursor is inside a login field or a chat window—it always types wherever your cursor sits.

On macOS, reading window titles and injecting keystrokes requires Accessibility permission (**System Settings → Privacy & Security → Accessibility**). NativeWarden requests it when you enable Auto-Type and shows current permission status in Settings. On Windows, NativeWarden keeps track of which app window was last in front while Auto-Type is on, which is how **Type into another app** knows where to go back to.

A Mac App Store build of NativeWarden has no Auto-Type: the App Sandbox does not let an app read other apps through Accessibility, and App Review has rejected apps that post keystrokes. Such a build is made with `NW_AUTOTYPE = NO` (see `macos/Signing.xcconfig`), which leaves out the Auto-Type settings pane, the shortcut, and all Accessibility and keystroke code, and tells the core so with `nw_app_set_types_into_apps`. The core then keeps Auto-Type off, even if `nw settings` asks to turn it on, so **Type into Another App** is never offered, and the verification code panel offers **Copy** but not **Type**.

On macOS, Auto-Type shortcuts follow the active keyboard layout (for example, `A` follows the key that produces `a` on an AZERTY layout, falling back to the system Latin layout for non-Latin input sources) and update automatically when you switch layouts.

Because modifier keys held down during a row shortcut would interfere with typed characters, macOS waits until all modifiers are released before typing (canceling if modifiers remain held for 3 seconds), while Windows releases modifiers synthetically during keystroke injection.

## Verification code prompt after auto-fill

Many websites ask for username and password on one page and the two-step verification code on the next—after the auto-fill UI has already closed. Whenever NativeWarden fills a login that has a TOTP secret and no verification code field was filled, the desktop app opens a small floating panel next to the filled fields:

- after [the browser extension](../browser/README.md#the-browser-extension) fills a login on a page with no one-time-code input, and
- on macOS, after [AutoFill](../macos/README.md#autofill) fills a username and password.

The panel displays the account name, the live TOTP code formatted in two halves with a countdown ring, and updates automatically when the code rolls over. It offers two actions: **Copy** (copies to clipboard with the same sensitive-data handling and auto-clear timer as other copied secrets) and **Type** (types the code at the current cursor position in whichever window is focused). Like Auto-Type, the panel never steals focus, and both actions have temporary keyboard shortcuts using your Auto-Type modifiers plus `V` to type and `C` to copy (e.g., `Ctrl+Alt+V` / `Ctrl+Alt+C` on Windows, `⌃⌥V` / `⌃⌥C` on macOS).

The panel anchors beside the filled fields—preferring the right edge aligned with the top, falling back to left, below, or above without overlapping the inputs. The browser extension supplies the field bounding box; macOS AutoFill queries the focused element via Accessibility if permitted, or falls back to the pointer position. You can drag the panel anywhere.

Typing, copying, or clicking close dismisses the panel. It also dismisses automatically after two minutes, on vault lock, when superseded by another code offer, when Auto-Type opens (the two floating panels never overlap), or if the code is filled natively by macOS or the browser extension on the next page.

**Type** appears only when Auto-Type is enabled (and on macOS, when Accessibility permission is granted; otherwise clicking it guides you to grant permission). **Copy** is always available.

Offer lifecycle, timeout, and shortcuts are controlled by the core identically on both platforms. Neither the browser extension nor the AutoFill extension receives the TOTP secret—they simply notify the desktop app which item was filled. No code panel is shown when only the standalone `nw` CLI agent is running.

## Prompting to save typed logins

When save detection is enabled in [the browser extension](../browser/README.md#the-browser-extension), submitting a login that a website accepts—and that differs from what is currently in your vault—triggers a floating prompt from the desktop app. It uses the same non-activating floating panel style and positioning rules as the verification code panel so it never interrupts your browsing. It displays **Save this login?** or **Update the password?**, the site, the username, and a primary confirmation button. It has no keyboard shortcuts so you can click it or ignore it safely. If a verification code panel is visible at the same time, the two panels position clear of each other.

For brand-new logins, the panel also offers **Edit…** and **Never for this site**. **Edit…** opens the pre-filled login inside the desktop app's item editor and brings the app forward (switching out of Settings on Windows if open); it is only available when no other item is currently being edited, and closing the editor without saving discards the draft. **Never for this site** adds the registrable domain to your excluded sites list in Settings.

Updating an existing login that requires master password reprompt shows a master password field inside the panel (with the button disabled until non-empty). Clicking into that field is the only case where the panel accepts keyboard focus, and pressing Return submits it without bringing the main app window forward. An incorrect master password shows an inline error and clears the input. While you are typing in the field, the two-minute auto-dismiss timer resets on each keystroke; once updated, focus returns to your browser.

Confirming saves or updates the login on your server with busy feedback; if syncing fails, the error appears inline so you can retry or dismiss.

Login detection, vault comparison, and offer timeouts live in the core. Submitted passwords are never exposed in UI snapshots—the core holds them in memory only until saved or dismissed.
