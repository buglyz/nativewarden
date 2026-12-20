// Verifies the built browser extension packages without launching a browser.
//
//     npm run check
//
// Runs TypeScript typechecking, builds the extension twice, and checks invariants:
//
// - Extension sources and build tooling pass `tsc` cleanly.
// - Builds are byte-for-byte reproducible (including zip archives), and each zip matches
//   its unpacked directory.
// - Each browser manifest matches the core version and requests only `activeTab`,
//   `scripting`, and `nativeMessaging`.
// - No scripts are injected by default: `optional_host_permissions` is restricted to
//   `*://*/*`, and no `host_permissions`, `content_scripts`, or `web_accessible_resources`
//   appear in release manifests.
// - Standalone scripts (`background.js`, `field.js`, `save.js`, `passkey.js`,
//   `passkey-page.js`) contain no module syntax, and `field.js` embeds the base64 icon.
// - The script that runs in a page's own world (`passkey-page.js`) uses no extension API.
// - Every message key referenced in code or manifest exists in `messages.json`, with no
//   unused keys left behind.
// - Extension IDs, native messaging host name, protocol version, and state enum values
//   stay in sync with `nw-core` and `cli/src/browser.rs`.
// - Store builds (`--store`) omit the manifest `key`, and `--testing` restricts
//   `host_permissions` to localhost.
// - `publish.ts` follows both store APIs against a local mock HTTP server, including
//   authentication tokens and error handling.
//
// End-to-end browser tests live in `windows/tests/Browser.ps1`.

import { spawnSync } from "node:child_process";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

import * as http from "node:http";

import { firefoxId, kinds, numbered, version } from "./build.ts";
import { chromeItem, toChromeWebStore, toFirefoxAddOns } from "./publish.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.dirname(here);

const wrong: string[] = [];
function check(isSo: boolean, what: string): void {
  if (!isSo) wrong.push(what);
}

function run(what: string, ...given: string[]): void {
  const done = spawnSync(process.execPath, given, { cwd: here, encoding: "utf8" });
  if (done.status !== 0) {
    console.error(`${what} failed:\n${done.stdout}${done.stderr}`);
    process.exit(1);
  }
}

function made(out: string, ...flags: string[]): void {
  run("build.ts", path.join(here, "build.ts"), "--out", out, ...flags);
}

type Told = Record<string, unknown>;
function manifestIn(folder: string): Told {
  return JSON.parse(fs.readFileSync(path.join(folder, "manifest.json"), "utf8")) as Told;
}

function filesIn(folder: string): string[] {
  return (fs.readdirSync(folder, { recursive: true, withFileTypes: true }) as fs.Dirent[])
    .filter((entry) => entry.isFile())
    .map((entry) => path.relative(folder, path.join(entry.parentPath, entry.name)).split(path.sep).join("/"))
    .sort();
}

/** Lists sorted filenames stored in a zip archive's central directory. */
function namesIn(zip: Buffer): string[] {
  const end = zip.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
  const names: string[] = [];
  let at = zip.readUInt32LE(end + 16);
  for (let left = zip.readUInt16LE(end + 10); left > 0; left--) {
    const name = zip.readUInt16LE(at + 28);
    names.push(zip.toString("utf8", at + 46, at + 46 + name));
    at += 46 + name + zip.readUInt16LE(at + 30) + zip.readUInt16LE(at + 32);
  }
  return names.sort();
}

/** Parses a string-slice constant (allowed extension IDs) from `nw-core/src/browser.rs`. */
const core = fs.readFileSync(path.join(root, "core", "crates", "nw-core", "src", "browser.rs"), "utf8");
function coreSays(name: string): string[] {
  const listed = new RegExp(`pub const ${name}: &\\[&str\\] = &\\[(.*?)\\];`, "s").exec(core);
  if (!listed?.[1]) {
    console.error(`Missing constant ${name} in nw-core/src/browser.rs`);
    process.exit(1);
  }
  return Array.from(listed[1].matchAll(/"([^"]+)"/g), (found) => found[1] as string);
}

// Typecheck both extension sources and build tooling scripts.
const compiler = path.join(here, "node_modules", "typescript", "bin", "tsc");
run("tsc (extension sources)", compiler, "--project", "tsconfig.json", "--noEmit");
run("tsc (build tools)", compiler, "--project", "tsconfig.tools.json");

const said = version();
const scratch = fs.mkdtempSync(path.join(os.tmpdir(), "nw-extension-"));
try {
  const first = path.join(scratch, "first");
  const second = path.join(scratch, "second");
  made(first);
  made(second);
  const words = JSON.parse(fs.readFileSync(path.join(here, "_locales", "en", "messages.json"), "utf8")) as Told;
  const zhWords = JSON.parse(fs.readFileSync(path.join(here, "_locales", "zh_CN", "messages.json"), "utf8")) as Record<string, { message?: string }>;
  const enWords = words as Record<string, { message?: string }>;
  for (const key of Object.keys(enWords)) {
    check(key in zhWords, `_locales/zh_CN/messages.json includes key ${key}`);
    const enMarks = Array.from((enWords[key]?.message ?? "").matchAll(/\$[A-Z0-9_]+\$/g), (found) => found[0]).sort().join();
    const zhMarks = Array.from((zhWords[key]?.message ?? "").matchAll(/\$[A-Z0-9_]+\$/g), (found) => found[0]).sort().join();
    check(enMarks === zhMarks, `_locales/zh_CN/messages.json placeholders match for ${key}`);
  }
  for (const key of Object.keys(zhWords)) {
    check(key in enWords, `_locales/zh_CN/messages.json has no extra key ${key}`);
  }

  for (const kind of kinds) {
    const name = `nativewarden-${said}-${kind}.zip`;
    check(fs.existsSync(path.join(first, name)), `${name} exists`);
    const zip = fs.readFileSync(path.join(first, name));
    check(zip.equals(fs.readFileSync(path.join(second, name))), `${name} is reproducible across builds`);
    const folder = path.join(first, kind);
    const told = manifestIn(folder);
    check(told["manifest_version"] === 3, `${kind}: manifest_version is 3`);
    const asked = [...(told["permissions"] as string[])].sort();
    check(
      asked.join() === "activeTab,nativeMessaging,scripting",
      `${kind}: permissions are only activeTab, nativeMessaging, and scripting (got: ${asked})`,
    );
    for (const more of ["host_permissions", "content_scripts", "web_accessible_resources", "optional_permissions"]) {
      check(!(more in told), `${kind}: manifest omits ${more}`);
    }
    // Optional host permissions must be limited to web pages (`*://*/*`).
    const mayAsk = (told["optional_host_permissions"] ?? []) as string[];
    check(mayAsk.join() === "*://*/*", `${kind}: optional_host_permissions is only *://*/* (got: ${mayAsk})`);
    // Verify browser-specific background script declaration.
    const behind = told["background"] as Record<string, unknown> | undefined;
    const runs = kind === "chromium" ? [behind?.["service_worker"]] : ((behind?.["scripts"] ?? []) as unknown[]);
    check(
      Object.keys(behind ?? {}).join() === (kind === "chromium" ? "service_worker" : "scripts") && runs.join() === "background.js",
      `${kind}: background entry matches browser format (got: ${JSON.stringify(behind)})`,
    );
    for (const alone of ["background.js", "field.js", "save.js", "passkey.js", "passkey-page.js"]) {
      const script = fs.existsSync(path.join(folder, alone)) ? fs.readFileSync(path.join(folder, alone), "utf8") : undefined;
      check(script !== undefined, `${kind}: ${alone} exists`);
      check(script !== undefined && !/^\s*(import|export)\b/m.test(script), `${kind}: ${alone} is a standalone classic script`);
    }
    // The script in the page's own world has no extension API to call, and must not try.
    const inThePage = fs.existsSync(path.join(folder, "passkey-page.js")) ? fs.readFileSync(path.join(folder, "passkey-page.js"), "utf8") : "";
    check(!/\b(chrome|browser)\s*\.\s*\w/.test(inThePage), `${kind}: passkey-page.js uses no extension API`);
    const inPages = fs.existsSync(path.join(folder, "field.js")) ? fs.readFileSync(path.join(folder, "field.js"), "utf8") : "";
    const picture = fs.readFileSync(path.join(root, "icons", "browser", "icon-32.png")).toString("base64");
    check(inPages.includes(`"${picture}"`) && !inPages.includes("__NATIVEWARDEN_ICON__"), `${kind}: field.js embeds the inlined icon`);
    // Every file and i18n message referenced by the manifest must exist.
    check(fs.existsSync(path.join(folder, "_locales/en/messages.json")), `${kind}: _locales/en/messages.json exists`);
    check(fs.existsSync(path.join(folder, "_locales/zh_CN/messages.json")), `${kind}: _locales/zh_CN/messages.json exists`);
    const action = told["action"] as { default_popup: string; default_icon: Record<string, string> };
    const named = [action.default_popup, ...Object.values(told["icons"] as Record<string, string>), ...Object.values(action.default_icon)];
    for (const file of named) check(fs.existsSync(path.join(folder, file)), `${kind}: manifest file ${file} exists`);
    for (const found of JSON.stringify(told).matchAll(/__MSG_(\w+)__/g)) {
      check((found[1] as string) in words, `${kind}: manifest message key ${found[1]} exists in messages.json`);
    }
    // Every HTML page, stylesheet, and JS import referenced by the extension must exist.
    const options = (told["options_ui"] as { page: string }).page;
    for (const one of [action.default_popup, options]) {
      check(fs.existsSync(path.join(folder, one)), `${kind}: manifest page ${one} exists`);
      const page = fs.readFileSync(path.join(folder, one), "utf8");
      for (const found of page.matchAll(/(?:src|href)="([^"]+)"/g)) {
        check(fs.existsSync(path.join(folder, found[1] as string)), `${kind}: ${found[1]} referenced by ${one} exists`);
      }
    }
    for (const script of filesIn(folder).filter((file) => file.endsWith(".js"))) {
      for (const found of fs.readFileSync(path.join(folder, script), "utf8").matchAll(/from "\.\/([^"]+)"/g)) {
        check(fs.existsSync(path.join(folder, found[1] as string)), `${kind}: ${found[1]} imported by ${script} exists`);
      }
    }
    // Zip contents must exactly match the unpacked directory.
    check(namesIn(zip).join() === filesIn(folder).join(), `${name} matches ${kind}/ file list`);
  }

  const chromium = manifestIn(path.join(first, "chromium"));
  check(chromium["version"] === numbered(said), `chromium: version is ${numbered(said)} (got: ${chromium["version"]})`);
  check(chromium["version_name"] === said, `chromium: version_name is ${said}`);
  const digest = crypto.createHash("sha256").update(Buffer.from(chromium["key"] as string, "base64")).digest("hex").slice(0, 32);
  const itsId = Array.from(digest, (digit) => String.fromCharCode(97 + parseInt(digit, 16))).join("");
  check(coreSays("CHROMIUM_EXTENSIONS").includes(itsId), `chromium: key-derived ID ${itsId} is allowlisted in nw-core`);
  check(chromeItem === itsId, `publish.ts chromeItem (${chromeItem}) matches key-derived Chromium ID`);
  const firefox = manifestIn(path.join(first, "firefox"));
  check(firefox["version"] === said, `firefox: version is ${said} (got: ${firefox["version"]})`);
  const gecko = (firefox["browser_specific_settings"] as { gecko: { id: string } }).gecko;
  check(coreSays("FIREFOX_EXTENSIONS").includes(gecko.id), "firefox: add-on ID is allowlisted in nw-core");
  const collects = (gecko as { data_collection_permissions?: { required?: string[] } }).data_collection_permissions;
  check(collects?.required?.join() === "none", "firefox: data_collection_permissions declares none");
  check(!("key" in firefox) && !("version_name" in firefox), "firefox: omits Chromium-only manifest fields");

  // Every i18n key referenced in source code must exist, and no key in messages.json may be unused.
  const source = (script: string): string => fs.readFileSync(path.join(here, "src", script), "utf8");
  const scripts = ["popup.ts", "options.ts", "field.ts"].map(source).join("\n");
  for (const found of scripts.matchAll(/(?:word|getMessage)\(\s*"(\w+)"/g)) {
    check((found[1] as string) in words, `message key ${found[1]} referenced in src/ exists in messages.json`);
  }
  const inManifest = new Set(Array.from(fs.readFileSync(path.join(here, "manifest.json"), "utf8").matchAll(/__MSG_(\w+)__/g), (found) => found[1]));
  for (const word of Object.keys(words)) {
    check(scripts.includes(`"${word}"`) || inManifest.has(word), `message key ${word} in messages.json is used`);
  }

  // Verify the extension's protocol constants stay in sync with `nw-core` and `cli/src/browser.rs`.
  const messages = fs.readFileSync(path.join(here, "src", "messages.ts"), "utf8");
  const host = /export const HOST = "([^"]+)"/.exec(messages)?.[1];
  check(host !== undefined && core.includes(`pub const BROWSER_HOST: &str = "${host}";`), "HOST matches nw-core BROWSER_HOST");
  const line = fs.readFileSync(path.join(root, "cli", "src", "browser.rs"), "utf8");
  const spoken = /export const SPOKEN = (\d+);/.exec(messages)?.[1];
  check(spoken !== undefined && line.includes(`pub(crate) const SPOKEN: u32 = ${spoken};`), "SPOKEN matches cli/src/browser.rs");
  const states = /export type State = ([^;]+);/.exec(messages)?.[1]?.match(/"(\w+)"/g)?.map((state) => state.slice(1, -1)).sort();
  const theirs = /enum State \{(.*?)\n\}/s.exec(line)?.[1]?.match(/^\s{4}([A-Z]\w+),/gm)
    ?.map((name) => name.trim().replace(/,$/, "").replace(/(?<!^)([A-Z])/g, "_$1").toLowerCase()).sort();
  check(states !== undefined && states.join() === theirs?.join(), `State values match cli/src/browser.rs: ${states} vs ${theirs}`);

  // Verify internal message names match between senders and listeners across scripts.
  for (const [said, by, heard] of [
    ["popup", "field.ts", "background.ts"],
    ["typed", "save.ts", "background.ts"],
    ["stop", "options.ts", "field.ts"],
    ["stop-saving", "options.ts", "save.ts"],
    ["passkey", "passkey.ts", "background.ts"],
    ["stop-passkeys", "options.ts", "passkey.ts"],
  ] as const) {
    check(new RegExp(`(ask|stops): "${said}"`).test(source(by)), `${by} sends "${said}"`);
    check(new RegExp(`\\.ask (===|!==) "${said}"`).test(source(heard)), `${heard} handles "${said}"`);
  }
  // The page script, the content script, and the popup name their events and their
  // connection alike.
  for (const event of ["ASK", "ANSWER", "GONE", "STOP"]) {
    const named = (script: string): string | undefined => new RegExp(`const ${event} = "([^"]+)";`).exec(source(script))?.[1];
    check(named("passkey.ts") !== undefined && named("passkey.ts") === named("passkey-page.ts"), `passkey.ts and passkey-page.ts agree on ${event}`);
  }
  const port = (script: string): string | undefined => /const PORT = "([^"]+)";/.exec(source(script))?.[1];
  check(port("passkey.ts") !== undefined && port("passkey.ts") === port("popup.ts"), "passkey.ts and popup.ts agree on PORT");
  // Every request the extension makes of the app is one `nw` answers.
  const asks = Array.from(messages.matchAll(/\{ ask: "(\w+)"/g), (found) => found[1] as string);
  const answers = /enum Asked \{(.*?)\n\}/s.exec(line)?.[1]?.match(/^\s{4}([A-Z]\w+)\b/gm)
    ?.map((name) => name.trim().replace(/(?<!^)([A-Z])/g, "_$1").toLowerCase());
  for (const one of asks) check(answers?.includes(one) === true, `cli/src/browser.rs answers "${one}"`);
  // background.ts is a classic script and duplicates HOST and SPOKEN from messages.ts.
  for (const [name, value] of [["HOST", `"${host}"`], ["SPOKEN", spoken]] as const) {
    check(value !== undefined && source("background.ts").includes(`const ${name} = ${value};`), `background.ts ${name} matches messages.ts`);
  }
  // Verify background.ts POPUP path matches manifest.json default_popup.
  check(source("background.ts").includes(`const POPUP = "${(manifestIn(path.join(first, "chromium"))["action"] as { default_popup: string }).default_popup}";`), "background.ts POPUP matches manifest default_popup");

  // Store builds omit the manifest key because the Chrome Web Store assigns one.
  const store = path.join(scratch, "store");
  made(store, "--store");
  check(!("key" in manifestIn(path.join(store, "chromium"))), "--store build omits manifest key");
  check(fs.existsSync(path.join(store, `nativewarden-${said}-chromium-store.zip`)), "--store build creates -store.zip");
  // Testing builds only grant host_permissions for localhost.
  const testing = path.join(scratch, "testing");
  made(testing, "--testing");
  const letInto = (manifestIn(path.join(testing, "chromium"))["host_permissions"] ?? []) as string[];
  check(
    letInto.length > 0 && letInto.every((page) => /^http:\/\/(127\.0\.0\.1|localhost)\/\*$/.test(page)),
    `--testing build grants host_permissions only for localhost (got: ${letInto})`,
  );
} finally {
  fs.rmSync(scratch, { recursive: true, force: true });
}

// Exercise publish.ts against a local mock HTTP server simulating Chrome Web Store and AMO.
await (async () => {
  const asked: string[] = [];
  const zip = Buffer.from("the extension, zipped");
  const source = Buffer.from("what it is made from");
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const secret = "the secret of the key";
  let uploadIsWrong = false;
  const server = http.createServer((request, response) => {
    const chunks: Buffer[] = [];
    request.on("data", (chunk: Buffer) => chunks.push(chunk));
    request.on("end", () => {
      void (async () => {
        const body = Buffer.concat(chunks);
        const url = request.url ?? "";
        const answer = (value: unknown) => {
          response.setHeader("content-type", "application/json");
          response.end(JSON.stringify(value));
        };
        const said = (header: string) => String(request.headers[header] ?? "");
        const form = () => new Response(body, { headers: { "content-type": said("content-type") } }).formData();
        asked.push(`${request.method} ${url}`);
        if (url === "/token") {
          const assertion = new URLSearchParams(body.toString()).get("assertion") ?? "";
          const [header, claim, signature] = assertion.split(".");
          const holds = crypto.createVerify("RSA-SHA256").update(`${header}.${claim}`).verify(publicKey, Buffer.from(signature ?? "", "base64url"));
          const claims = JSON.parse(Buffer.from(claim ?? "", "base64url").toString()) as Record<string, unknown>;
          check(holds, "Google OAuth JWT assertion is signed with the service account key");
          check(claims["iss"] === "publisher@example.iam.gserviceaccount.com" && claims["scope"] === "https://www.googleapis.com/auth/chromewebstore", "Google OAuth JWT issuer and scope are valid");
          check(claims["aud"] === `http://127.0.0.1:${port}/token`, "Google OAuth JWT audience matches token_uri");
          return answer({ access_token: "a token", expires_in: 3600, token_type: "Bearer" });
        }
        if (url.includes(":upload") || url.includes(":fetchStatus") || url.includes(":publish")) {
          check(said("authorization") === "Bearer a token", `Chrome Web Store request includes Bearer token: ${url}`);
          check(url.includes(`/publishers/the%20publisher/items/${chromeItem}`), `Chrome Web Store URL targets publisher item: ${url}`);
          if (url.includes(":upload")) {
            check(url.startsWith("/upload/v2/") && body.equals(zip), "Chrome Web Store upload sends the raw zip body");
            return answer({ uploadState: "IN_PROGRESS" });
          }
          if (url.includes(":fetchStatus")) return answer({ lastAsyncUploadState: "SUCCEEDED" });
          check((JSON.parse(body.toString()) as Record<string, unknown>)["publishType"] === "DEFAULT_PUBLISH", "Chrome Web Store publish uses DEFAULT_PUBLISH");
          return answer({ state: "PENDING_REVIEW" });
        }
        if (url.startsWith("/api/v5/addons/")) {
          const [, token] = said("authorization").split(" ");
          const [header, claim, signature] = (token ?? "").split(".");
          check(
            crypto.createHmac("sha256", secret).update(`${header}.${claim}`).digest("base64url") === signature,
            `AMO request carries a valid HS256 JWT: ${url}`,
          );
          const claims = JSON.parse(Buffer.from(claim ?? "", "base64url").toString()) as Record<string, number | string>;
          check(claims["iss"] === "user:1:2" && Number(claims["exp"]) - Number(claims["iat"]) <= 300, "AMO JWT issuer and lifetime are valid");
          if (url === "/api/v5/addons/upload/") {
            const given = await form();
            const file = given.get("upload");
            check(given.get("channel") === "listed" && file instanceof Blob && Buffer.from(await file.arrayBuffer()).equals(zip), "AMO upload sends listed zip archive");
            return answer({ uuid: "the upload", processed: false });
          }
          if (url === "/api/v5/addons/upload/the%20upload/" || url === "/api/v5/addons/upload/the upload/") {
            return answer(
              uploadIsWrong
                ? { uuid: "the upload", processed: true, valid: false, validation: { messages: [{ type: "error", message: "something is wrong", file: "manifest.json" }] } }
                : { uuid: "the upload", processed: true, valid: true, version: said },
            );
          }
          const versions = `/api/v5/addons/addon/${encodeURIComponent(firefoxId)}/versions/`;
          if (url === versions && request.method === "POST") {
            const given = await form();
            const file = given.get("source");
            check(given.get("upload") === "the upload" && file instanceof Blob && Buffer.from(await file.arrayBuffer()).equals(source), "AMO version creation attaches upload UUID and source archive");
            return answer({ id: 7, version: said });
          }
          if (url === `${versions}7/` && request.method === "PATCH") {
            check((JSON.parse(body.toString()) as { release_notes?: Record<string, string> }).release_notes?.["en-US"] === "what is new", "AMO version PATCH sets en-US release notes");
            return answer({ id: 7 });
          }
        }
        response.statusCode = 404;
        response.end("{}");
      })();
    });
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  const port = (server.address() as { port: number }).port;
  const at = { chromeWebStore: `http://127.0.0.1:${port}`, addOns: `http://127.0.0.1:${port}`, pollMs: 5, giveUpMs: 5000 };
  try {
    const account = { client_email: "publisher@example.iam.gserviceaccount.com", private_key: privateKey.export({ type: "pkcs8", format: "pem" }).toString(), token_uri: `http://127.0.0.1:${port}/token` };
    const state = await toChromeWebStore(zip, said, account, "the publisher", at);
    check(state === "PENDING_REVIEW", `Chrome Web Store returns PENDING_REVIEW (got: ${state})`);
    check(asked.filter((one) => one.startsWith("POST /token") || one.includes(":upload") || one.includes(":fetchStatus") || one.includes(":publish")).length === 4, `Chrome Web Store flow made 4 expected requests: ${asked.join(", ")}`);
    asked.length = 0;
    const made = await toFirefoxAddOns(zip, source, said, "user:1:2", secret, "what is new", at);
    check(made === said, `AMO returns version ${said} (got: ${made})`);
    check(asked.length === 4, `AMO flow made 4 expected requests: ${asked.join(", ")}`);
    uploadIsWrong = true;
    const refused = await toFirefoxAddOns(zip, source, said, "user:1:2", secret, undefined, at).then(() => "", (failed: unknown) => (failed as Error).message);
    check(refused.includes("something is wrong (manifest.json)"), `AMO validation failure surfaces error details: ${refused}`);
  } finally {
    server.close();
  }
})();

if (wrong.length > 0) {
  for (const what of wrong) console.log(`::error::Check failed: ${what}`);
  process.exit(1);
}
console.log(`All browser extension checks passed for version ${said} (Chromium and Firefox).`);
