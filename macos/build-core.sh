#!/bin/bash
# Builds the Rust core static library (`libnativewarden.a`), records the required macOS system
# linker flags, and builds the companion `nw` CLI binary. Invoked by Xcode as a build phase;
# not intended to be run manually.
#
# Outputs written to `$DERIVED_FILE_DIR`:
#   libnativewarden.a              universal/single-arch static library for `$ARCHS`
#   nativewarden-system-libs.txt   system linker flags reported by rustc
#   nw                             bundled CLI executable (embedded by embed-cli.sh)
#   nw.dSYM                        its debug symbols, in Release builds, for crash reports
#
# When `NW_CORE_PREBUILT=YES`, Cargo is skipped and previously built artifacts are packaged
# directly. Release signing workflows use this so untrusted Cargo build scripts and proc-macros
# run before signing certificates are loaded. See `.github/workflows/build.yml`.
set -euo pipefail

prebuilt=${NW_CORE_PREBUILT:-NO}

# Xcode strips PATH; add Cargo's default install directory.
PATH="$HOME/.cargo/bin:$PATH"
if [ "$prebuilt" != YES ] && ! command -v cargo >/dev/null 2>&1; then
  echo "error: cargo not found. Install Rust from https://rustup.rs and try again." >&2
  exit 1
fi

core="$SRCROOT/../core"
out="$DERIVED_FILE_DIR"
mkdir -p "$out"

# Isolate Cargo target directories per MACOSX_DEPLOYMENT_TARGET so changing the minimum macOS
# version never reuses stale objects compiled against a newer SDK target.
build="$core/target/xcode/macos-$MACOSX_DEPLOYMENT_TARGET"

if [ "$CONFIGURATION" = "Release" ]; then
  profile=release
  profile_flag=(--release)
else
  profile=debug
  profile_flag=()
fi

# A Release nw is built with line tables packed into a dSYM beside it, so crash reports (and
# the App Store's symbol upload) can name functions; the program itself is stripped of them.
# Only nw: the core library linked into the app is built as before.
nw_env=()
if [ "$profile" = release ]; then
  nw_env=(CARGO_PROFILE_RELEASE_DEBUG=line-tables-only CARGO_PROFILE_RELEASE_SPLIT_DEBUGINFO=packed)
fi

libraries=()
programs=()
symbols=()
system_libs=""
for arch in $ARCHS; do
  case "$arch" in
    arm64) target=aarch64-apple-darwin ;;
    x86_64) target=x86_64-apple-darwin ;;
    *)
      echo "error: unsupported architecture '$arch' (no matching Rust target)." >&2
      exit 1
      ;;
  esac

  library="$build/$target/$profile/libnativewarden.a"
  # Cache rustc's native-static-libs output alongside the archive.
  needs="$build/$target/$profile/libnativewarden.system-libs"

  if [ "$prebuilt" = YES ]; then
    if [ ! -f "$library" ] || [ ! -s "$needs" ]; then
      echo "error: expected prebuilt core for $arch at $library, but it was not found." >&2
      exit 1
    fi
  else
    # Capture `--print native-static-libs` so Xcode's link flags stay in sync with Rust dependencies.
    log="$out/cargo-$arch.log"
    (
      cd "$core"
      CARGO_TERM_COLOR=never cargo rustc --package nw-ffi --lib --locked \
        --target "$target" --target-dir "$build" ${profile_flag[@]+"${profile_flag[@]}"} \
        -- --print native-static-libs
    ) 2>&1 | tee "$log" >&2
    said=$(sed -n 's/^.*native-static-libs: //p' "$log" | tail -n 1)
    if [ -z "$said" ]; then
      echo "error: failed to read native-static-libs from cargo output." >&2
      exit 1
    fi
    printf '%s\n' "$said" > "$needs"
  fi

  # Build or verify the companion `nw` CLI for the same architecture and deployment target.
  program="$build/$target/$profile/nw"
  if [ "$prebuilt" = YES ]; then
    if [ ! -f "$program" ]; then
      echo "error: expected prebuilt nw binary for $arch at $program, but it was not found." >&2
      exit 1
    fi
  elif [ "${NW_APP_STORE:-NO}" = YES ]; then
    # The App Store's nw runs sandboxed on its own, from Terminal or a browser, which takes an
    # Info.plist inside the binary to say what it is.
    cat > "$out/nw-Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleIdentifier</key>
	<string>${PRODUCT_BUNDLE_IDENTIFIER:-app.nativewarden}.nw</string>
	<key>CFBundleInfoDictionaryVersion</key>
	<string>6.0</string>
	<key>CFBundleName</key>
	<string>nw</string>
	<key>CFBundleShortVersionString</key>
	<string>${MARKETING_VERSION:-0}</string>
	<key>CFBundleVersion</key>
	<string>${CURRENT_PROJECT_VERSION:-0}</string>
</dict>
</plist>
PLIST
    (
      cd "$core"
      env ${nw_env[@]+"${nw_env[@]}"} CARGO_TERM_COLOR=never cargo rustc --package nw-cli --bin nw --locked \
        --target "$target" --target-dir "$build" ${profile_flag[@]+"${profile_flag[@]}"} \
        -- -C "link-arg=-Wl,-sectcreate,__TEXT,__info_plist,$out/nw-Info.plist"
    ) >&2
  else
    (
      cd "$core"
      env ${nw_env[@]+"${nw_env[@]}"} CARGO_TERM_COLOR=never cargo build --package nw-cli --bin nw --locked \
        --target "$target" --target-dir "$build" ${profile_flag[@]+"${profile_flag[@]}"}
    ) >&2
  fi
  if [ "$profile" = release ]; then
    if [ ! -d "$program.dSYM" ]; then
      echo "error: expected nw's debug symbols at $program.dSYM, but they were not found." >&2
      exit 1
    fi
    symbols+=("$program.dSYM")
  fi

  libraries+=("$library")
  programs+=("$program")
  system_libs=$(cat "$needs")
done

if [ -z "$system_libs" ]; then
  echo "error: no system library flags were recorded for the Rust core." >&2
  exit 1
fi

# Filter out -lSystem since Xcode links it automatically and some linkers warn on duplicates.
wanted=""
for flag in $system_libs; do
  if [ "$flag" != "-lSystem" ]; then
    wanted="$wanted $flag"
  fi
done
system_libs=${wanted# }

# Only overwrite outputs when their contents change to avoid triggering unnecessary Xcode relinks.
replace_if_changed() {
  if ! cmp -s "$1" "$2"; then
    mv -f "$1" "$2"
  else
    rm -f "$1"
  fi
}

printf '%s\n' "$system_libs" > "$out/nativewarden-system-libs.txt.new"
replace_if_changed "$out/nativewarden-system-libs.txt.new" "$out/nativewarden-system-libs.txt"

if [ "${#libraries[@]}" -eq 1 ]; then
  cp "${libraries[0]}" "$out/libnativewarden.a.new"
else
  lipo -create "${libraries[@]}" -output "$out/libnativewarden.a.new"
fi
replace_if_changed "$out/libnativewarden.a.new" "$out/libnativewarden.a"

if [ "${#programs[@]}" -eq 1 ]; then
  cp "${programs[0]}" "$out/nw.new"
else
  lipo -create "${programs[@]}" -output "$out/nw.new"
fi

# One dSYM for every architecture of nw, as the app's own: the DWARF of each architecture in one
# universal file, with each architecture's relocations. Its UUIDs match nw's, which keeps them
# when stripped of the debug symbols the dSYM now holds.
rm -rf "$out/nw.dSYM.new"
if [ "${#symbols[@]}" -gt 0 ]; then
  cp -RL "${symbols[0]}" "$out/nw.dSYM.new"
  if [ "${#symbols[@]}" -gt 1 ]; then
    lipo -create "${symbols[@]/%//Contents/Resources/DWARF/nw}" \
      -output "$out/nw.dSYM.new/Contents/Resources/DWARF/nw"
    for symbol in "${symbols[@]}"; do
      if [ -d "$symbol/Contents/Resources/Relocations" ]; then
        mkdir -p "$out/nw.dSYM.new/Contents/Resources/Relocations"
        cp -RL "$symbol/Contents/Resources/Relocations/." "$out/nw.dSYM.new/Contents/Resources/Relocations/"
      fi
    done
  fi
  strip -S "$out/nw.new"
fi
replace_if_changed "$out/nw.new" "$out/nw"
rm -rf "$out/nw.dSYM"
if [ -d "$out/nw.dSYM.new" ]; then
  mv "$out/nw.dSYM.new" "$out/nw.dSYM"
fi
