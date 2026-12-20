// Builds the NativeWarden browser extension for Chromium-based browsers and Firefox.
//
//     npm ci            (once: installs TypeScript and browser/Node type definitions)
//     npm run build
//
// Sources in `src/` are shared across browsers: the popup, page helpers, options page,
// in-page field button, login-save detector, passkey scripts, background script, and
// protocol types.
// TypeScript compiles each source file directly to a standalone JS file without bundling
// or minification so store reviewers can inspect the output directly against `src/`.
//
// One post-compile step inlines the extension icon as base64 into `field.js` at its
// placeholder, so the in-page button can draw the icon without network requests or
// exposing `web_accessible_resources` to web pages.
//
// Manifests are generated per browser family:
// - `dist/chromium/` for Chrome, Chromium, Edge, and other Chromium-based browsers
// - `dist/firefox/` for Firefox
//
// Each target is output both as an unpacked directory and as a versioned zip archive.
// Pass `--testing` to add localhost `host_permissions` for automated browser tests.
// Pass `--store` to build store packages (omitting the manifest `key` for Chrome Web Store).
//
// The version is read from `core/Cargo.toml`. Because Chromium rejects all-zero versions
// like `0.0.0`, those are mapped to `0.0.0.1` in `version` while `version_name` keeps the
// original string.
//
// Icons are generated from `icons/source.svg` by `icons/generate.py`. Node.js 22.18+ runs
// this script directly with no runtime dependencies beyond TypeScript.

import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import * as zlib from "node:zlib";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.dirname(here);
const icons = path.join(root, "icons", "browser");

// Compiled scripts and static assets packaged into every build.
const compiled = [
  "popup.js",
  "page.js",
  "messages.js",
  "options.js",
  "background.js",
  "field.js",
  "save.js",
  "passkey.js",
  "passkey-page.js",
];
// Content script receiving the inlined icon (32px, 2x the 16px rendered size for HiDPI).
const inPages = "field.js";
const roomForPicture = "__NATIVEWARDEN_ICON__";
const pictureSize = 32;
// Background script filename (service worker on Chromium, event page script on Firefox).
const behind = "background.js";
const asItIs: [from: string, to: string][] = [
  ["src/popup.html", "popup.html"],
  ["src/popup.css", "popup.css"],
  ["src/options.html", "options.html"],
  ["src/options.css", "options.css"],
  ["_locales/en/messages.json", "_locales/en/messages.json"],
  ["_locales/zh_CN/messages.json", "_locales/zh_CN/messages.json"],
];
const iconSizes = [16, 32, 48, 96, 128];

// Public key used to derive the stable Chromium extension ID
// (`fiecdogjilgghmpnbkkjfobbdhokkkim`, matching Chrome Web Store and `nw_core::browser`)
// when loading an unpacked build locally. Store builds omit `key` because the Chrome Web
// Store rejects manifests that include it.
const chromiumKey =
  "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA5U6nwnvmerRjAuMwESrm" +
  "fGIrVMHa2u6dG/Etso1UeWCQhCdjBa2Ab94J9oW8wAOv+H+GPMUTy5sO/63yZ+6y" +
  "amyfVUeOm2JtwKBuGbeeGNN2/N63WYykOwN6J3TyKrN7eZv+I0CAkwhIZnPeyJdw" +
  "3CSqELS6DPKwPMKLp4YfobcxteDrbTqDd6dWd3dj40fEEPAEmkeQsIdH+mkOP9uX" +
  "YeD6ey8pKxwkkxkZ4GY/cx9JFZFGyy2dplScrnQLibRp8f+oCxLHGuoWGd5Kn89S" +
  "b/pQFKP36nMY7/vjKtdEeR/yiClb1xfHJB9xKB4ZDYGiAhH4TCn8zaZaLHGFa4A9" +
  "+QIDAQAB";
// Minimum browser versions supporting all APIs required by the extension.
const chromiumOldest = "111";
const firefoxOldest = "115.0";
// Permanent Firefox add-on ID allowed by `nw_core::browser` and registered on AMO.
export const firefoxId = "firefox@nativewarden.app";

// Localhost origins granted in `--testing` builds for automated tests.
const testingPages = ["http://127.0.0.1/*", "http://localhost/*"];

export type Kind = "chromium" | "firefox";
export const kinds: Kind[] = ["chromium", "firefox"];

function stop(why: string): never {
  console.error(why);
  process.exit(1);
}

/** Reads the workspace `major.minor.patch` version from `core/Cargo.toml`. */
export function version(): string {
  let inPackage = false;
  for (const line of fs.readFileSync(path.join(root, "core", "Cargo.toml"), "utf8").split(/\r?\n/)) {
    const section = /^\[(.+)\]\s*$/.exec(line);
    if (section) {
      inPackage = section[1] === "workspace.package";
      continue;
    }
    const said = inPackage ? /^version\s*=\s*"([^"]*)"/.exec(line) : null;
    if (said?.[1] !== undefined) {
      if (!/^\d+\.\d+\.\d+$/.test(said[1])) {
        stop(
          `Invalid version '${said[1]}' in core/Cargo.toml. Expected three numeric components (e.g. 1.2.0).`,
        );
      }
      return said[1];
    }
  }
  return stop("Could not find version in core/Cargo.toml.");
}

/** Converts a version string to a Chromium-compatible manifest version (never all zeros). */
export function numbered(said: string): string {
  return said.split(".").some((part) => part !== "0") ? said : `${said}.1`;
}

/** Generates the target-specific `manifest.json` content. */
function manifest(kind: Kind, said: string, testing: boolean, store: boolean): string {
  const told = JSON.parse(fs.readFileSync(path.join(here, "manifest.json"), "utf8")) as Record<string, unknown> & {
    action: Record<string, unknown>;
  };
  const pictures = Object.fromEntries(iconSizes.map((size) => [String(size), `icons/icon-${size}.png`]));
  told["icons"] = pictures;
  told.action["default_icon"] = { "16": pictures["16"], "32": pictures["32"] };
  if (kind === "chromium") {
    told["version"] = numbered(said);
    told["version_name"] = said;
    told["minimum_chrome_version"] = chromiumOldest;
    // Chromium uses a service worker; Firefox uses an event page script. Both stay idle until needed.
    told["background"] = { service_worker: behind };
    if (!store) told["key"] = chromiumKey;
  } else {
    told["version"] = said;
    told["background"] = { scripts: [behind] };
    // Declare no data collection for Firefox Add-ons; all page data stays local to the desktop app.
    told["browser_specific_settings"] = {
      gecko: { id: firefoxId, strict_min_version: firefoxOldest, data_collection_permissions: { required: ["none"] } },
    };
  }
  if (testing) told["host_permissions"] = testingPages;
  return JSON.stringify(told, null, 2) + "\n";
}

/** Compiles `src/` with TypeScript and returns the output directory. */
function compile(): string {
  const out = path.join(here, "build", "js");
  fs.rmSync(out, { recursive: true, force: true });
  const compiler = path.join(here, "node_modules", "typescript", "bin", "tsc");
  if (!fs.existsSync(compiler)) stop("TypeScript compiler not found. Run `npm ci` in browser/ first.");
  const done = spawnSync(process.execPath, [compiler, "--project", path.join(here, "tsconfig.json")], {
    stdio: "inherit",
  });
  if (done.status !== 0) stop("TypeScript compilation failed.");
  return out;
}

// Deterministic ZIP writer with fixed timestamps and no external dependencies.
function zip(files: [name: string, data: Buffer][]): Buffer {
  const parts: Buffer[] = [];
  const directory: Buffer[] = [];
  let at = 0;
  // DOS epoch: 1980-01-01 00:00:00.
  const time = 0;
  const date = (0 << 9) | (1 << 5) | 1;
  for (const [name, data] of files) {
    const called = Buffer.from(name, "utf8");
    const packed = zlib.deflateRawSync(data, { level: 9 });
    const sum = zlib.crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4); // version needed to extract (2.0)
    local.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
    local.writeUInt16LE(8, 8); // deflate compression
    local.writeUInt16LE(time, 10);
    local.writeUInt16LE(date, 12);
    local.writeUInt32LE(sum, 14);
    local.writeUInt32LE(packed.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(called.length, 26);
    local.writeUInt16LE(0, 28);
    const entry = Buffer.alloc(46);
    entry.writeUInt32LE(0x02014b50, 0);
    entry.writeUInt16LE((3 << 8) | 20, 4); // Unix creator so file permissions are preserved
    entry.writeUInt16LE(20, 6);
    entry.writeUInt16LE(0x0800, 8);
    entry.writeUInt16LE(8, 10);
    entry.writeUInt16LE(time, 12);
    entry.writeUInt16LE(date, 14);
    entry.writeUInt32LE(sum, 16);
    entry.writeUInt32LE(packed.length, 20);
    entry.writeUInt32LE(data.length, 24);
    entry.writeUInt16LE(called.length, 28);
    entry.writeUInt32LE((0o100644 << 16) >>> 0, 38); // regular file, mode 0644
    entry.writeUInt32LE(at, 42);
    parts.push(local, called, packed);
    directory.push(entry, called);
    at += local.length + called.length + packed.length;
  }
  const listed = Buffer.concat(directory);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(files.length, 8);
  end.writeUInt16LE(files.length, 10);
  end.writeUInt32LE(listed.length, 12);
  end.writeUInt32LE(at, 16);
  return Buffer.concat([...parts, listed, end]);
}

/** Recursively lists all files under `folder` as sorted relative POSIX paths. */
function filesIn(folder: string): string[] {
  const found: string[] = [];
  const walk = (inside: string): void => {
    for (const entry of fs.readdirSync(path.join(folder, inside), { withFileTypes: true })) {
      const at = inside ? `${inside}/${entry.name}` : entry.name;
      if (entry.isDirectory()) walk(at);
      else found.push(at);
    }
  };
  walk("");
  return found.sort((one, other) => (one < other ? -1 : one > other ? 1 : 0));
}

/** Assembles the unpacked directory and zip archive for one browser family. */
function make(kind: Kind, said: string, scripts: string, out: string, testing: boolean, store: boolean): string {
  const folder = path.join(out, kind);
  fs.rmSync(folder, { recursive: true, force: true });
  const put = (from: string, to: string): void => {
    fs.mkdirSync(path.dirname(path.join(folder, to)), { recursive: true });
    fs.copyFileSync(from, path.join(folder, to));
  };
  for (const script of compiled) put(path.join(scripts, script), script);
  // Inline the base64 icon into `field.js` at its placeholder.
  const picture = path.join(icons, `icon-${pictureSize}.png`);
  if (!fs.existsSync(picture)) stop(`Missing icon: ${picture}. Run icons/generate.py to generate it.`);
  const script = fs.readFileSync(path.join(folder, inPages), "utf8");
  if (script.split(roomForPicture).length !== 2) stop(`${inPages} must contain ${roomForPicture} exactly once.`);
  fs.writeFileSync(path.join(folder, inPages), script.replace(roomForPicture, fs.readFileSync(picture).toString("base64")));
  for (const [from, to] of asItIs) put(path.join(here, from), to);
  for (const size of iconSizes) {
    const icon = path.join(icons, `icon-${size}.png`);
    if (!fs.existsSync(icon)) stop(`Missing icon: ${icon}. Run icons/generate.py to generate it.`);
    put(icon, `icons/icon-${size}.png`);
  }
  fs.writeFileSync(path.join(folder, "manifest.json"), manifest(kind, said, testing, store));

  const name = `nativewarden-${said}-${kind}${store ? "-store" : ""}.zip`;
  fs.writeFileSync(
    path.join(out, name),
    zip(filesIn(folder).map((file) => [file, fs.readFileSync(path.join(folder, file))])),
  );
  return name;
}

function main(): void {
  const given = process.argv.slice(2);
  let out = path.join(here, "dist");
  let testing = false;
  let store = false;
  for (let at = 0; at < given.length; at++) {
    const one = given[at];
    if (one === "--testing") testing = true;
    else if (one === "--store") store = true;
    else if (one === "--out" && given[at + 1] !== undefined) out = path.resolve(given[++at] as string);
    else stop("Usage: node build.ts [--out FOLDER] [--testing | --store]");
  }
  if (testing && store) stop("--testing and --store cannot be used together.");
  fs.mkdirSync(out, { recursive: true });
  for (const stale of fs.readdirSync(out)) {
    if (/^nativewarden-.*\.zip$/.test(stale)) fs.rmSync(path.join(out, stale));
  }
  const said = version();
  const scripts = compile();
  for (const kind of kinds) console.log(`${kind}/ and ${make(kind, said, scripts, out, testing, store)}`);
  console.log(`Built version ${said}${testing ? " (testing)" : ""}.`);
}

// Run only when executed directly, not when imported by another script.
if (process.argv[1] !== undefined && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
