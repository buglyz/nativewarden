# Development

## Building and testing

```sh
cd core
cargo build        # builds all Rust crates, including the CLI at target/debug/nw
cargo test         # offline tests (no server needed); also fails if nativewarden.h is stale
```

The macOS app includes its own tests, which drive the real AppKit window off-screen:

```sh
xcodebuild test -project macos/NativeWarden.xcodeproj -scheme NativeWarden -destination 'platform=macOS'
macos/live-tests.sh     # same tests plus full integration tests against the Docker test server
```

Set `NW_RENDER_DIR` when running `live-tests.sh` to save screenshots of every visited screen. The offline macOS tests require no server yet still cover the item list, detail view, and editor by seeding disk with one of Bitwarden's test vaults and unlocking it locally.

The Rust test suite also compiles and runs small C and C++ test harnesses (`core/crates/nw-ffi/tests/c`) against the committed `nativewarden.h` with warnings treated as errors, linked against the static library. This uses the platform C compiler (already required to build the core); the C++ test is skipped locally if no C++ compiler is installed.

Full end-to-end tests are marked `#[ignore]` and run against a throwaway Vaultwarden Docker container:

```sh
cd core
eval "$(./test-server.sh start)"      # exports NW_TEST_SERVER and NW_TEST_MAIL_PORT
cargo test -- --ignored
./test-server.sh stop
```

The test container forwards outgoing email to `NW_TEST_MAIL_PORT` on the host, where the test suite runs a local SMTP listener to test email-based two-step login.

If Bitwarden's official `bw` CLI is installed, two integration tests cross-check interoperability against it (using an isolated temporary data directory so your personal `bw` profile is untouched). They skip automatically when `bw` is absent.

GitHub Actions has five top-level workflows plus four reusable build workflows (macOS app, Windows app, Linux `nw` CLI, and browser extension):

- **Pull request checks (`check-pull-request.yml`):** Runs `rustfmt`, `clippy`, and offline Rust tests on Linux, macOS, and Windows; server-backed integration tests on Linux; offline macOS app tests; and x64 Windows app build + offline tests.
- **CLA check (`contributor-agreement.yml`):** Verifies that external pull request authors checked the [Contributor License Agreement](../CLA.md) box in the PR description (the maintainer's own PRs are exempt; see [CONTRIBUTING.md](../CONTRIBUTING.md#contributing)).
- **Push to `master` (`build-on-push.yml`):** Runs all checks and builds distributable artifacts: a release universal macOS `.dmg` (ad-hoc signed, uploaded as `nativewarden-macos`), Windows x64 and ARM64 zips/installers/MSIX packages verified on matching native runners (`nativewarden-windows-x64`, `nativewarden-windows-arm64`), standalone `nw` binaries for macOS (`nw-macos`), Windows (`nw-windows-x64`, `nw-windows-arm64`), and Linux (`nw-linux-x86_64`, `nw-linux-aarch64`), and Chromium/Firefox browser extension zips (`browser-extension`, verified with `browser/check.ts`). Triggering this workflow manually via `workflow_dispatch` performs a full dry-run release build from scratch—including macOS Developer ID signing and notarization—without publishing anything.
- **Release (`release.yml`):** Triggered by pushing a three-part version tag like `v1.2.0` (pre-release suffixes are ignored). Runs all checks, builds clean release artifacts from source, signs and notarizes the macOS app, verifies SHA-256 digests of every artifact against build job outputs, and creates a GitHub Release with the macOS `.dmg`, Windows zips and installers, standalone `nw` archives, and browser extension zips. Once published, separate jobs submit the store-packaged browser extension zips to the Chrome Web Store and Firefox Add-ons; see [publishing to browser stores](../browser/README.md#publishing-to-browser-stores). The tag must match the version in `core/Cargo.toml`. Microsoft Store MSIX packages are retained as workflow artifacts rather than published on GitHub Releases, and are built with store identity only when `STORE_PACKAGE_NAME`, `STORE_PUBLISHER`, and `STORE_PUBLISHER_DISPLAY_NAME` (from Partner Center's "Product identity" page) are configured as repository secrets.
- **Security advisories (`advisories.yml`):** Runs `cargo audit` against the RustSec advisory database whenever `core/Cargo.lock` changes and every Monday morning UTC. Failures alert maintainers without blocking builds or releases.

Signed macOS builds isolate signing secrets from third-party build scripts: the Rust core (where Cargo downloads dependencies and executes build scripts and proc macros) is compiled first, before the signing certificate or notary API key is loaded onto the runner. Only after core compilation completes are secrets imported into a temporary keychain, and Xcode builds with `NW_CORE_PREBUILT=YES` so Cargo never runs while signing credentials are present. Secrets are never passed to push builds. Release publishing verifies every artifact's SHA-256 against the upstream build job output, all third-party GitHub Actions are pinned to commit SHAs, and external test tools are pinned to exact versions.

macOS signing and notarization require six repository secrets: `APPLE_TEAM_ID`, `DEVELOPER_ID_CERTIFICATE_P12` (base64-encoded `.p12`), `DEVELOPER_ID_CERTIFICATE_PASSWORD`, and App Store Connect API credentials (`APPLE_API_KEY`, `APPLE_API_KEY_ID`, and `APPLE_API_ISSUER_ID`).

To create a test account with sample vault items on the local test server for manual CLI testing, run `cargo run -p nw-testkit --example seed`.

Offline tests include Bitwarden's official cryptographic test vectors (`core/crates/nw-core/tests/vectors/bitwarden`). Additional cross-check tests run `nw-crypto` directly against Bitwarden's `bitwarden-crypto` crate in both directions; because building the reference binary downloads dependencies and takes a few minutes, it is marked `#[ignore]`:

```sh
cargo test -p nw-crypto -- --ignored
```

After modifying the C ABI in `nw-ffi`, regenerate and commit `core/include/nativewarden.h`:

```sh
NW_UPDATE_HEADER=1 cargo test -p nw-ffi
```

On Windows, building for ARM64 requires Clang in addition to MSVC ("C++ Clang tools for Windows" in the Visual Studio Installer) because one cryptography dependency uses Clang to assemble ARM64 code. Always invoke `cargo` from inside `core/` (or a subdirectory) so `core/.cargo/config.toml` applies—otherwise the static library references an import library that non-Cargo linkers cannot resolve.

## The version

There is a single source of truth for the version number: `[workspace.package].version` in `core/Cargo.toml`. The Rust core, `nw`, the macOS and Windows apps, installers, Store packages, browser extension, and GitHub Releases all read from that line. To cut a new release, update that line, rename `## [Unreleased]` in `CHANGELOG.md` to the new version and date (see [Changelog](../AGENTS.md#changelog)), and tag the commit `vX.Y.Z`.

`core/version.sh` (Unix) and `windows/version.ps1` (Windows) parse and validate that version for scripts. `macos/write-version.sh` and `windows/write-version.ps1` inject it into Xcode and Windows resource files before building. Desktop apps query the core for their displayed version, and tests on each platform assert that built artifacts match the core version.

Versions are strictly three integers (`MAJOR.MINOR.PATCH`, e.g., `1.2.0`) with no pre-release suffixes. Unreleased work stays at its current version without tags, and `core/version.sh` rejects any non-numeric or malformed value. Platform-specific representations:

- **macOS app bundle and Windows executable:** Exact `MAJOR.MINOR.PATCH`.
- **Windows MSIX package:** Four parts (`MAJOR.MINOR.PATCH.0`). The Microsoft Store reserves the fourth field and rejects packages whose fourth component is non-zero or whose major version is `0`.
- **Browser extension:** Read by `browser/build.ts` from `core/Cargo.toml`. Because Chromium rejects an all-zero `version`, `0.0.0` is emitted as `0.0.0.1` with `version_name` set to `0.0.0`.

Wire-protocol version numbers (agent IPC `PROTOCOL` and browser native messaging `SPOKEN`) are completely separate from the app version and increment only on incompatible protocol changes.

## Updates

The desktop apps from GitHub Releases update themselves; copies from the Mac App Store or Microsoft Store leave that to their store. Each release publishes two signed update lists beside its other files, and the apps read them from `https://github.com/hronro/nativewarden/releases/latest/download/`:

- **`appcast.xml`**, for the macOS app's [Sparkle](https://sparkle-project.org). It is written and signed by Sparkle's own `generate_appcast`, which signs both the disk image and the list itself (the app sets `SURequireSignedFeed`, so it refuses an unsigned list), with the release notes embedded.
- **`update.json`**, for the Windows app. `.github/scripts/update-list.mjs` writes it: a manifest with the version, release page, notes, and each installer's address, size, and SHA-256, and an Ed25519 signature over the manifest's exact bytes. The core's `nw_core::update::read_update_list` verifies it with the key built into the app and parses it, and the Windows app does the rest (see [the Windows app](../windows/README.md)).

The release notes in both lists, and on the GitHub release, are the version's section of `CHANGELOG.md`.

Both lists are signed with one Ed25519 key. Its public half is built into both apps, as `NW_UPDATE_PUBLIC_KEY` in `macos/Signing.xcconfig` and `PublicKey` in `windows/NativeWarden/Updater.cpp`; its private half is only in the `UPDATE_SIGNING_KEY` repository secret. To make the key once:

1. Download Sparkle's release archive (`Sparkle-<version>.tar.xz`) from <https://github.com/sparkle-project/Sparkle/releases> and run its `bin/generate_keys`. It stores the private key in your login keychain and prints the public key.
2. Run `bin/generate_keys -x sparkle-private-key.txt` to export the private key: a base64 32-byte seed on one line. Keep a copy somewhere safe and offline; losing it means no installed copy can ever be updated again, because every copy trusts only this key.
3. Set the secret with `gh secret set UPDATE_SIGNING_KEY < sparkle-private-key.txt`, then delete the exported file.
4. Put the public key in `macos/Signing.xcconfig` and `windows/NativeWarden/Updater.cpp`.

`.github/workflows/build-update-lists.yml` makes both lists in the release workflow, from that run's own disk image and installers, and refuses to sign unless the secret's public key matches both apps. Build on push makes the same lists with a throwaway key on every push, to try making them.

The macOS build number (`CFBundleVersion`) is the version itself, because Sparkle compares build numbers to tell which version is newer.

For tests, `core/crates/nw-core/tests/vectors/update/update.json` is a list for version 9.8.7 signed with a test key, whose public half (`GX9rI+FshTLGq8g4+s1ep4m+DHaykgM0A5v6iz02jWE=`) only the core's tests and the Windows stand-in build accept. `windows/tests/Update.ps1` runs the Windows updater against it with a local server.

## The icon

All app icons are generated from a single source artwork file, `icons/source.svg`. Edit only `source.svg` by hand, then run `icons/generate.py` and commit the updated generated files so building an app requires no extra tools:

```sh
python3 icons/generate.py     # requires rsvg-convert (from librsvg)
```

Each platform uses the exact same artwork with platform-appropriate framing:

- **macOS:** Scales the rounded tile to 824×824 on a 1024×1024 canvas to match macOS Dock icon optical margins, output as `icons/macos/Assets.xcassets` and referenced directly by Xcode.
- **Windows:** Full-bleed framing so icons remain crisp down to 16×16 pixels. Outputs `icons/windows/NativeWarden.ico` (embedded in the executable for Explorer, window title bar, and system tray) plus MSIX package logos under `icons/windows/package/`.
- **Linux:** Renders standard Freedesktop hicolor sizes plus the scalable SVG under `icons/linux/hicolor/` using the `app.nativewarden` ID (ready for the future Linux app).
- **Browser extension:** Full-bleed toolbar icons plus a 96/128-framed 128×128 store icon under `icons/browser/`, packaged by `browser/build.ts`.

Icons are not verified automatically in CI because different versions of `librsvg` can produce slightly different pixel rounding.
