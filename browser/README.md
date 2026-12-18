# The browser extension

This folder holds NativeWarden's browser extension for Chrome, Chromium, Edge, other Chromium-based browsers, and Firefox. Safari does not need an extension because it integrates directly with macOS [AutoFill](../macos/README.md#autofill).

The extension is completely stateless. It holds no vault, no encryption keys, and no credentials of its own. It relies on the NativeWarden desktop app running on the same computer and acts purely as a thin shell over the core: it reports the current page URL and form fields, displays matching logins returned by the app, and fills the login you choose into the page.

**Using it.** On a login page, click the NativeWarden toolbar button or press its keyboard shortcut (`Alt+Shift+L` on Windows/Linux, `Command+Shift+L` on macOS, unless another shortcut conflicts). The popup lists matching logins by name and username, with the first item focused. Selecting a login fills it into the page, closes the popup, and leaves focus in the password field. If the vault is locked or NativeWarden is not running, the popup says so and offers a button to open the app.

When exactly one login matches the current page, the extension auto-fills it immediately without showing the popup. If that wasn't the login you wanted (for example, if the right account is saved under a different URL), invoking the extension again on the same page opens the full list and search box so you can pick another login to replace it. Immediate single-match auto-fill is enabled by default and can be toggled in the desktop app's settings next to the browser extension switch; the extension's own settings page displays its current state.

If the login you need isn't matched to the current page, search for it by name in the search box at the top of the popup. A login saved for a different site is never filled automatically—the extension warns that it does not belong to the current site and asks for confirmation, with the cancel button focused by default. This prompt helps protect against lookalike phishing sites and is shown every time.

The extension's settings page (accessible from the browser's extensions manager) shows the currently assigned keyboard shortcut—or notes if none is bound—and links to the browser's shortcut configuration page. It displays whether immediate single-match auto-fill is enabled in the app, and provides three independent optional toggles, all off by default: showing an inline button inside login fields, offering to save typed logins, and using the passkeys kept in NativeWarden.

**Inline button in login fields** (optional, off by default in extension settings). When enabled, a small NativeWarden button appears at the right edge of empty username and password fields while focused. Clicking it opens the standard extension popup—it is simply another way to invoke the extension. Because the login list always lives inside the browser's own popup, web pages cannot overlay or click it. Furthermore, when opened from the inline button, the extension never auto-fills a single match automatically—you always choose explicitly—so a malicious page cannot trick the extension into filling credentials. As soon as you start typing, the button disappears so it never obscures your text.

To render the inline button, the browser must grant the extension permission to access all websites. Turning the toggle on triggers the browser's standard permission prompt; turning it off removes the button from open pages and revokes the permission. This feature requires Chrome/Edge 127+ or Firefox 149+ (earlier versions only allow opening an extension popup from the toolbar button or keyboard shortcut).

**Offering to save typed logins** (optional, off by default in extension settings). When enabled, submitting a login form that the website accepts causes the desktop app to display a small floating save prompt next to the form fields. The prompt belongs to the desktop app, not the web page. It shows the site and username along with a primary action button: **Save** creates a new login named after the site with the username, password, and URL; if the vault already has a matching login with a different password, the button reads **Update**, replacing the password and preserving the previous one in the item's password history. Clicking the close button dismisses the prompt without saving anything. Nothing is ever saved without your confirmation.

If the matching login requires master password reprompt, the update panel includes a master password field and only updates the item after you enter the correct master password.

For a new login not yet in the vault, the panel offers two additional buttons alongside **Save**: **Edit…** opens the pre-filled item in the desktop app's editor and brings the app to the front so you can adjust details before saving (nothing is saved until you click Save in the editor); **Never for this site** permanently suppresses new-login save prompts for that site. Exclusions match the registrable domain (the same rule used for login matching), so excluding `login.example.com` also covers `www.example.com`. Excluded sites are listed under Browser Extension in the desktop app's settings, where you can remove any of them. Updating the password of an existing saved login on an excluded site is still offered.

No prompt appears if the vault already contains the exact username and password (such as when NativeWarden filled it in), if the website rejected the login (the extension checks whether the resulting page still shows a password field), if the vault is locked, or if only the CLI agent is running (which has no GUI to display prompts). Save offers expire automatically after two minutes or when the vault locks.

Like the inline button, save detection requires site access on all pages, so the browser prompts for permission when you enable it. While enabled, the extension inspects submitted password forms on any website—which is why it is a separate opt-in toggle. See the permissions section below for exact details. Turning it off stops monitoring forms and revokes all-sites permission unless the inline button still needs it.

**Passkeys** (optional, off by default in extension settings). When enabled, a website that asks to sign in with a passkey gets NativeWarden's popup listing the passkeys your vault has for that website; choosing one signs in. A website that offers to create a passkey gets the popup asking where to save it: in a new login, or in one of the website's logins that has no passkey yet (search to find any other login). The passkey is created by the app and handed to the website only once your server has stored it. Nothing is signed or saved until you choose in the popup, even when there is only one choice. See [passkeys](../docs/passkeys.md#passkeys) for what a passkey is to NativeWarden and the rules the core enforces.

When NativeWarden has nothing to offer, your browser handles the request exactly as it would without the extension, so security keys and the passkeys of your device or of other apps keep working: this happens when the vault has no passkey for the website, when the app is not running, and whenever you close the popup or click **Use another passkey or a security key** in it. If the vault is locked, the popup says so and offers to open the app; unlock it and ask the website again. A passkey in a login that requires master password reprompt cannot be used in the browser. Some requests are always left to the browser: passkeys offered in a field's autofill menu (the website's "sign in with a passkey" button is what NativeWarden answers), requests made inside frames, and new passkeys a website wants on a security key.

While passkeys are on, websites that ask whether this device can keep a passkey are told that it can, since NativeWarden can, whatever the device itself has. Like the inline button, passkeys need Chrome/Edge 127+ or Firefox 149+ to open the popup from a page, and site access on all pages.

**Enabling the extension in the desktop app.** Browser extension support is disabled by default in NativeWarden's Settings. Turning it on registers the native messaging manifest for installed browsers and enables the app to answer extension requests; turning it off unregisters the manifests and stops answering. From the command line, `nw browser` shows status and registered browsers, and `nw browser on` / `nw browser off` toggle the setting.

**Security rules enforced by the core.** Regardless of what the extension requests, the core enforces these invariants:

- The extension receives matching logins for the active URL using the same URI matching rules as system AutoFill (see [AutoFill](../macos/README.md#autofill)). Search queries return a short list of non-secret metadata indicating whether each item matches the current site. The extension cannot dump the vault.
- Credentials for a login are returned only when the login matches the current tab's URL (as reported by the browser). A login for a different domain is only released if the extension reports that the user explicitly confirmed the cross-site warning; otherwise the core treats it as not found.
- Logins that require master password reprompt are listed in results but cannot be auto-filled by the extension. Your master password is never entered into a browser.
- Nothing is filled unless you invoke the extension on the page. Immediate single-match auto-fill only happens when exactly one login matches the page URL—never for searched or cross-site logins—and the core decides whether to permit it; the extension simply follows the core's instruction.
- Immediate single-match auto-fill is allowed only when the extension reports that the browser's toolbar button or keyboard shortcut triggered it (actions a web page cannot synthesize). Invocations from the inline page button or without a trusted trigger always require manual selection.
- Field assignment also lives in the core. The extension describes the page's input elements, and the core decides which field receives the username, password, and TOTP code. Fields marked as new-password inputs never receive an existing password, and TOTP codes are only filled into fields explicitly marked for one-time codes. If a login has a TOTP code and no matching field exists on the page, the desktop app displays the code in a floating panel afterward; see [verification code prompt after auto-fill](../docs/typing.md#verification-code-prompt-after-auto-fill).
- A passkey's private key never reaches the extension or the page. The extension relays what a page asked of `navigator.credentials` with the tab's address as the browser reports it; the core checks that a page at that address may ask for that website's passkeys (as a browser does: the same host or a parent domain that is not a public suffix, over HTTPS), writes the data the passkey signs with that page's origin in it, and returns the signature. A page therefore cannot obtain a signature for another website, whatever it tells the extension, and the website it belongs to checks the origin the signature was made for.
- Passkeys are listed only for the website that asks, never searched or listed across the vault, and one is used only when the extension reports the credential the user chose from that list. The extension learns that the vault has a passkey for a website when that website asks for one, and nothing else about what the vault holds.
- When save detection is enabled, the extension sends submitted form field values and receives back only a boolean indicating whether the app wants to know the post-submit page outcome. This response does not reveal whether the login or password already exists in the vault—matching credentials wait for the outcome just like new ones and then silently produce no offer—preventing any oracle over vault contents. Field classification, vault comparison, and offer creation happen entirely in the core, and the offer UI belongs to the desktop app; neither the page nor the extension sees it.
- Submitted credentials remain in the vault host's memory for at most one minute and are cleared immediately on vault lock. Nothing is persisted unless confirmed in the desktop app. Updating a reprompt-protected login requires entering the master password in the desktop app's offer panel, verified by the core.
- Excluded ("never save") sites are also enforced silently in the core: new logins submitted on excluded sites behave identically from the extension's perspective so the exclusion list is never leaked to the browser. Exclusions match by registrable domain and are stored in the signed settings file, editable only while the vault is unlocked.

**Browser permissions.** By default, the extension requests only `activeTab`, `scripting`, and `nativeMessaging`. It does not request broad host permissions and runs no code in web pages until you invoke it. Its background script is event-driven and stays idle when not in use, adding zero overhead to normal browsing.

Enabling the inline button grants host access on all websites and registers a small top-frame-only content script (not injected into iframes). The script listens for focus events, inspects only the focused field's type, autocomplete attributes, and emptiness, and keeps the button aligned with the field while showing it. It realigns the button only when something may have moved the field (scrolling, resizing, or a layout shift reported by an observer of that one field's position), so a focused field costs nothing while the page is still. It reads nothing else from the page, observes no DOM mutations, stores no data, and sends nothing unless you click the button (verifying `isTrusted` so page scripts cannot trigger it). Button placement uses a lightweight local heuristic (a non-new password field or an adjacent text field) to avoid spawning `nw` on every focus event, while actual credential field mapping still happens in the core after you pick a login. Note that a web page can detect the injected button element and infer that the extension is installed.

Enabling passkeys registers two small top-frame-only scripts that run from the start of each page, before the page can ask for a passkey. One runs in the page's own JavaScript world, the only place `navigator.credentials` can be answered from: it wraps `get` and `create`, passes requests for passkeys to the other script, and hands everything else, and everything NativeWarden does not answer, to the browser's own functions untouched. It has no access to extension APIs and holds nothing secret: what it is given back is what the page was going to receive anyway (a signature, or a new passkey's public key). The other script, in the extension's isolated world, keeps the one request that is waiting and asks the background script to open the popup; the background script first asks the app whether it has anything for the request, so that a website NativeWarden has no passkey for sees no popup. Neither script reads the page, observes the DOM, or stores anything. A web page can detect that `navigator.credentials` is wrapped and infer that the extension is installed with passkeys on.

Enabling save detection registers a second small top-frame-only content script. It listens for user-initiated form submissions (submit events, Enter key presses, or button clicks, verifying `isTrusted`) and does nothing unless the page contains a non-empty password field. When triggered, it reads the form's username and password inputs along with their attributes and bounding boxes and sends them once to the extension's background script, which relays them to the local desktop app through `nw` and nowhere else. It reads nothing before submission, observes no DOM mutations, and stores nothing. If the app requests post-submit tracking, the extension checks the tab up to three times over the next seven seconds solely to see whether a password field is still visible. This script injects no DOM elements and is invisible to web pages.

## How it communicates with the app

Browsers provide native messaging to let extensions talk to a local program registered under a host name—here `app.nativewarden`. The browser launches that executable, writes extension messages to its standard input, and reads responses from its standard output.

That executable is `nw`, the CLI bundled with NativeWarden. When launched by a browser in native messaging mode, it acts exclusively as a bridge answering the extension's ten requests: listing logins for a page, retrieving fill instructions for a chosen login, bringing the desktop app to the front, reporting extension settings status, forwarding submitted form fields, reporting the post-submit page outcome, listing the passkeys for a page's sign-in request, signing in with the one chosen, listing the logins a new passkey could be saved in, and creating one. It queries the running vault agent just like any CLI command and never starts a new app instance; if NativeWarden is not running, it reports that back. It only accepts connections from NativeWarden's own extension IDs, which the browser passes on launch.

Browsers only launch native hosts registered via a manifest file specifying the executable path and allowed extension IDs. On macOS and Linux, each browser reads manifests from a user-specific directory; on Windows, browsers read manifest paths from the Windows Registry. While browser integration is enabled, the vault host automatically registers manifests for Chrome, Chromium, Edge, Brave, Vivaldi, and Firefox. If you install or run a supported browser for the first time after enabling the setting, the vault host automatically picks it up—it re-scans whenever vault state changes and once per minute in the background. Until registration completes, the extension informs you that the browser cannot yet locate the app and should connect within a minute. For unlisted browsers, `nw browser manifest` prints a Chromium manifest and `nw browser manifest --firefox` prints a Firefox manifest.

Only the default user profile writes browser manifests; test profiles and custom `NW_DATA_DIR` directories never modify browser registrations.

The extension and `nw` negotiate compatibility using an independent wire-protocol version number (`SPOKEN`), separate from the app version and the agent IPC protocol. Because browser extensions auto-update through web stores independently of desktop app updates, mismatched versions are common; if one side speaks a newer protocol than the other understands, the extension tells you which side to update.

## Building

```sh
cd browser
npm ci                # once: installs the TypeScript compiler and browser/Node type definitions
npm run build         # builds dist/chromium and dist/firefox plus a zip for each
npm run check         # runs static verification checks without needing a browser
npm run bench         # measures what the extension costs the browser; see the benchmark below
```

The extension is written in TypeScript under `browser/src` and requires Node 22.18 or later (which runs the TypeScript build and check scripts directly). Development dependencies consist solely of TypeScript 7 and browser/Node type packages pinned in `package-lock.json`; none are bundled into the extension. Compilation emits readable, unminified, unbundled JS files directly matching the source structure. During the build, the extension icon is inlined as a data URI into the inline-button script so pages can display it without fetching external assets or exposing extension files as web-accessible resources. Source archives for store review are produced automatically during releases; see [publishing to browser stores](#publishing-to-browser-stores).

To test locally, load `browser/dist/chromium` via **Load unpacked** in Chrome or Edge (with Developer mode enabled), or load `browser/dist/firefox` as a temporary add-on in Firefox via `about:debugging`. Both targets share identical source code and differ only in their generated `manifest.json`, which pulls [the version](../docs/development.md#the-version) from `core/Cargo.toml` and icons generated by [`icons/generate.py`](../docs/development.md#the-icon).

The native messaging protocol contract is mirrored in `browser/src/messages.ts` and `cli/src/browser.rs`. `npm run check` verifies that the host name, protocol version, and status codes match between both files.

The login list behaves as a keyboard-navigable menu supporting Arrow keys, Home, and End. Browsers with native menu-focus support handle this directly; in browsers without it (including Firefox), the popup script handles keyboard navigation itself.

The desktop app restricts access by extension ID: `fiecdogjilgghmpnbkkjfobbdhokkkim` for Chromium-based browsers (the Chrome Web Store ID) and `firefox@nativewarden.app` for Firefox. Local unpack builds in `browser/dist/chromium` include the store's public `key` in `manifest.json` so they receive the same extension ID during development. Store builds (`npm run build -- --store`) omit the `key` field because the Chrome Web Store rejects manifests that include one. Allowed IDs are defined in `nw_core::browser` and verified by `npm run check`.

### Reproducing the store packages

Follow these steps to verify that store packages match the source in this repository, as Mozilla's add-on reviewers do. The extension scripts are compiled directly from `src/` by the TypeScript compiler, one file per source, with no bundling, minification, or tree-shaking.

Building requires [Node.js](https://nodejs.org) 22.18 or newer, which runs TypeScript build scripts directly. Official builds use Node.js 26.15.0 on Ubuntu. From this directory, run:

```
npm ci
node build.ts --store
```

`npm ci` installs the exact dev dependencies pinned in `package-lock.json`: the TypeScript compiler (`typescript`) and type definitions for browser and Node.js APIs (`@types/chrome`, `@types/node`). None of them are included in the built extension.

The store packages are written to `dist/`: an unpacked directory for each browser family (`chromium/` and `firefox/`) and a zip archive for each. Every file in those directories matches the file in the store package. Zip compression may vary slightly across Node.js versions, but the archive contents are identical.

Outside this directory, the build reads two project inputs: the version from `../core/Cargo.toml` and the icons from `../icons/browser/`. Both are included in the source archive submitted to browser stores.

Run `npm run check` to verify the built packages without launching a browser.

## Benchmark

`browser/bench.ts` measures what the extension costs the browser it runs in, next to no extension at all and, optionally, the official Bitwarden extension. Each configuration runs in a fresh, throwaway browser profile on test pages served from localhost. The profile cannot resolve any other host name, so nothing leaves the computer, and no real browser profile or vault is touched. It compares four configurations:

- `none`: no extension, the baseline.
- `nativewarden`: the extension as installed, with both optional in-page features off.
- `nativewarden-in-page`: the same with the inline field button and save detection turned on, so their content scripts run in every page.
- `bitwarden`: the official Bitwarden extension with its default settings, when `--bitwarden` names its unpacked folder.

In each fresh browser, it measures:

- **Page views:** main-thread time of the page's renderer while loading a login page, an article with three iframes, and a page that keeps changing its DOM, each left to settle for two seconds after loading; the CPU time of all browser processes per view; and how much extension script runs in each page.
- **A login form:** main-thread and all-process CPU time while an empty login field has focus, while typing into the form, and on submitting it and for 8 seconds after, and how many extension frames appear in the page.
- **Footprint:** memory of all browser processes with six tabs open, and the JavaScript heap of the extension's background contexts that are still running.
- **The popup:** time from opening it to listing the page's logins, to filling a single match at once, and to answering a vault search.

It needs a Chromium-based browser that can load unpacked extensions over the DevTools pipe: Chrome for Testing or Chromium. It finds Playwright's Chrome for Testing (`npx playwright install chromium`) and installed copies of Chromium on its own; pass `--browser` for any other. It runs on macOS and Linux, where browsers read the native messaging host from the throwaway profile. A browser window opens for each run because Bitwarden's popup does not render in a headless browser.

Both extensions are measured with an unlocked vault, as they are normally used, when `NW_TEST_SERVER`, `NW_TEST_PLAIN_EMAIL`, and `NW_TEST_PLAIN_PASSWORD` name an account on a test server. `nw` (`core/target/release/nw`, or `--nw`) then logs in to that account in a scratch data directory, adds logins until the vault holds `--logins` of them (500 by default), and answers the extension as its native messaging host. Bitwarden logs in to the same account through a self-signed HTTPS proxy, because it refuses plain-HTTP servers; making the certificate needs `openssl`. Without an account, NativeWarden reports that the app is not running, Bitwarden stays logged out, and the popup is not measured.

```sh
cd core
eval "$(./test-server.sh start)"
cargo build --release -p nw-cli
account=$(cargo run --quiet --release -p nw-testkit --example seed)
export NW_TEST_PLAIN_EMAIL=$(node -p 'JSON.parse(process.argv[1]).email' "$account")
export NW_TEST_PLAIN_PASSWORD=$(node -p 'JSON.parse(process.argv[1]).password' "$account")

# The official extension, from Bitwarden's releases on GitHub.
gh release download browser-v2026.11.1 -R bitwarden/clients -p 'bit-dist-chrome-*.zip' -D /tmp/bitwarden
unzip -q /tmp/bitwarden/bit-dist-chrome-2026.11.1.zip -d /tmp/bitwarden/chrome

cd ../browser
npm run bench -- --bitwarden /tmp/bitwarden/chrome
```

`--rounds` (3 by default) sets how many fresh browsers each configuration gets, and `--views` (5) how often each page is loaded in each of them; `--json` also writes every sample to a file. The logging-in steps follow the screens of Bitwarden 2026.11 and stop with a description of the screen they did not expect if a later version changes them.

### Results

One run on an Apple silicon Mac with Chrome for Testing 159, an unlocked vault of 504 items, and Bitwarden 2026.11.1, with the default 3 rounds of 5 views. Each figure is the median; `none` is the baseline.

| | none | NativeWarden | + in-page | Bitwarden |
|---|--:|--:|--:|--:|
| Extension script run in each page (KB) | – | 0 | 24 | 1,808 |
| … in the article with 3 iframes (KB) | – | 0 | 24 | 7,208 |
| Page main-thread time, login page (ms) | 12 | 12 | 13 | 24 |
| Page main-thread time, article with 3 iframes (ms) | 28 | 28 | 30 | 60 |
| Page main-thread time, app that keeps changing its DOM (ms) | 130 | 129 | 130 | 192 |
| CPU of all browser processes per page view (ms) | 253 | 244 | 241 | 356 |
| Empty login field focused for 3 s, page main-thread time (ms) | 19 | 15 | 25 | 51 |
| Empty login field focused for 3 s, CPU of all browser processes (ms) | 63 | 64 | 64 | 356 |
| Typing 47 keys into the login form, page main-thread time (ms) | 126 | 122 | 136 | 173 |
| Submitting the login form and the next 8 s, CPU of all browser processes (ms) | 247 | 231 | 274 | 421 |
| Extension frames added to the page while a login field has focus | 0 | 0 | 0 | 5 |
| Memory of all browser processes with six tabs open (MB) | 1,584 | 1,474 | 1,650 | 2,079 |
| JavaScript heap of the extension's running background contexts (MB) | – | 0 | 0.6 | 24.0 |
| Popup: until it lists the page's logins (ms) | – | 13 | – | 323 |
| Popup: until it fills a single match at once (ms) | – | 16 | – | – |
| Popup: until it shows a vault search (ms) | – | 4.4 | – | – |
| Package size (MB) | – | 0.10 | 0.10 | 113.65 |

NativeWarden's popup is measured only in the `nativewarden` configuration, since the in-page features do not change it.

- **As installed,** NativeWarden runs no code in web pages, and its background script is not running while you browse, so every figure is within run-to-run variation of no extension at all.
- **With the in-page features on,** each page runs 24 KB of extension script, which adds about a millisecond to a page view. Showing the field button costs under 10 ms when it appears and nothing while the field keeps focus. Submitting a login form costs about 30–40 ms of CPU once: save detection wakes the background script, which asks the app and then checks the page once.
- **Bitwarden** runs 1.8 MB of script in every page and in every frame of it, about doubling the main-thread time of simple pages. It adds five frames of its own to a page while a login field has focus and keeps its background script running with its vault in memory. With six tabs open, the browser uses about 500 MB more. Its popup is a full application, which takes about a third of a second to show the vault.

Reading these figures:

- NativeWarden's vault lives in the desktop app, outside the browser. Here `nw`'s agent held it in 8 MB; the desktop app takes more, but it is running anyway.
- Memory is the sum of each process's resident memory, which counts shared memory more than once and varies by about 100 MB between runs: compare columns, not totals.
- The popups are opened in a tab rather than from the toolbar. Bitwarden's is timed until it lists its vault; its filling cannot be started through DevTools, so it is not timed.

## Publishing to browser stores

Publishing happens automatically during GitHub releases. After the GitHub release is created, two jobs upload the store-packaged zips to the Chrome Web Store and Firefox Add-ons for store review without waiting for review approval. `browser/publish.ts` talks to both store APIs using only Node built-ins so no third-party code handles store credentials. The Firefox job also uploads a source archive containing `browser/`, `core/Cargo.toml`, `icons/browser/`, and `LICENSE` so Mozilla reviewers can reproduce the build following [`browser/README.md`](README.md). `npm run check` tests `publish.ts` against local mock servers implementing both store APIs.

One-time setup required for store publishing:

- **Submit the initial listing manually in each store**, including descriptions, screenshots, privacy policy link, and (for Chrome Web Store) permission justifications. Neither API allows creating a brand-new listing programmatically. Both listings point to [PRIVACY.md](../PRIVACY.md), which must stay at that path while the extension is published.
- **Add store credentials as repository secrets.** Tagging a release triggers submission automatically; each store still reviews every version before publishing it to users.
- **Chrome Web Store:** Create a Google Cloud service account in a project with the Chrome Web Store API enabled, authorize it under Account in the Chrome Web Store Developer Dashboard, store its JSON key as `CHROME_WEB_STORE_SERVICE_ACCOUNT`, and store the publisher ID (from Publisher and Settings) as `CHROME_WEB_STORE_PUBLISHER`. The publisher account must have two-step verification enabled.
- **Firefox Add-ons:** Generate API credentials from the [AMO Developer Hub](https://addons.mozilla.org/en-US/developers/addon/api/key/) and store them as `AMO_API_KEY` (JWT issuer) and `AMO_API_SECRET`.

If a store rejects an upload or a secret is missing, that job fails without affecting the GitHub release and can be re-run once fixed.

## App store sandboxing

Neither the Mac App Store nor the Microsoft Store allows native messaging registration without special entitlements, and neither store build has been tested for browser extension support yet:

- **Mac App Store:** Apps run inside the macOS App Sandbox, which restricts file writes to the app's own container. Writing native messaging manifests into browser configuration directories requires temporary exception entitlements subject to Apple review. `nw` would also need to be sandboxed and communicate with the app via a shared App Group container.
- **Microsoft Store:** Packaged MSIX apps write registry keys into a virtualized per-package hive invisible to browsers. Writing to standard user registry keys requires a restricted capability approved by Microsoft. Until supported, packaged Windows builds skip browser registration and explain this in Settings. Browsers can still invoke a packaged `nw` via its App Execution Alias, which the package already declares.

Bitwarden's official desktop apps support both, confirming that store approval is achievable.
