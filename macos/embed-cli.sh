#!/bin/bash
# Embeds and signs the `nw` CLI binary inside `NativeWarden.app/Contents/MacOS/nw`.
# Invoked by Xcode before signing the app bundle; not intended to be run manually.
#
# Bundling `nw` beside the main executable guarantees that the app and CLI always share the
# same version and IPC protocol. Nested executables must be signed individually before the
# enclosing app bundle is signed, using matching identity, hardened runtime, and timestamp
# settings for notarized release archives.
set -euo pipefail

: "${TARGET_BUILD_DIR:?}" "${EXECUTABLE_FOLDER_PATH:?}" "${DERIVED_FILE_DIR:?}"
built="$DERIVED_FILE_DIR/nw"
inside="$TARGET_BUILD_DIR/$EXECUTABLE_FOLDER_PATH/nw"

if [ ! -f "$built" ]; then
  echo "error: expected built nw binary at $built, but it was not found." >&2
  exit 1
fi
mkdir -p "$(dirname "$inside")"
cp -f "$built" "$inside"
chmod 755 "$inside"
# nw's debug symbols (Release builds, see build-core.sh) go where Xcode collects the app's, so
# an archive carries them and the App Store can name functions in nw's crash reports.
if [ -d "$DERIVED_FILE_DIR/nw.dSYM" ] && [ -n "${DWARF_DSYM_FOLDER_PATH:-}" ]; then
  mkdir -p "$DWARF_DSYM_FOLDER_PATH"
  rm -rf "$DWARF_DSYM_FOLDER_PATH/nw.dSYM"
  ditto "$DERIVED_FILE_DIR/nw.dSYM" "$DWARF_DSYM_FOLDER_PATH/nw.dSYM"
fi

identity=${EXPANDED_CODE_SIGN_IDENTITY:-}
if [ -z "$identity" ]; then
  identity=-
fi
arguments=(--force --sign "$identity" --identifier "${PRODUCT_BUNDLE_IDENTIFIER:-app.nativewarden}.nw")
if [ "${ENABLE_HARDENED_RUNTIME:-NO}" = YES ]; then
  arguments+=(--options runtime)
fi
# The App Store's nw is sandboxed like the app, and shares its app group when signed for it.
# codesign does not expand build settings, so the team goes into a copy of the entitlements.
if [ "${NW_APP_STORE:-NO}" = YES ]; then
  if [ "${NW_AUTOFILL:-NO}" = YES ]; then
    if [ -z "${DEVELOPMENT_TEAM:-}" ]; then
      echo "error: the App Store build with NW_AUTOFILL = YES needs DEVELOPMENT_TEAM for nw's app group." >&2
      exit 1
    fi
    sed "s/\$(TeamIdentifierPrefix)/$DEVELOPMENT_TEAM./g" "$SRCROOT/AppStore/nw.entitlements" > "$DERIVED_FILE_DIR/nw.entitlements"
  else
    cp -f "$SRCROOT/AppStore/nw.sandbox.entitlements" "$DERIVED_FILE_DIR/nw.entitlements"
  fi
  arguments+=(--entitlements "$DERIVED_FILE_DIR/nw.entitlements")
fi
# Request a secure timestamp only for signed archive/install builds so local development builds
# work offline without contacting Apple's timestamp server.
if [ "$identity" != - ] && [ "${ACTION:-}" = install ]; then
  arguments+=(--timestamp)
else
  arguments+=(--timestamp=none)
fi
# Forward any extra codesign flags configured by the build (such as a custom keychain).
# shellcheck disable=SC2086
codesign "${arguments[@]}" ${OTHER_CODE_SIGN_FLAGS:-} "$inside"
echo "Embedded and signed nw CLI binary."
