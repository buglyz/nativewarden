// Writes and signs `update.json`, the update list the Windows app checks for new versions.
//
// The macOS app uses Sparkle and its own `appcast.xml` instead; both are signed with the same
// Ed25519 key, whose 32-byte seed is read (base64) from the UPDATE_SIGNING_KEY environment
// variable, the same format Sparkle's `generate_keys -x` exports.
//
//   node .github/scripts/update-list.mjs public-key
//       Prints the base64 public key of UPDATE_SIGNING_KEY.
//
//   node .github/scripts/update-list.mjs write --version 1.2.0 --page URL --notes notes.md \
//       --installer x64=PATH=URL --installer arm64=PATH=URL --out update.json
//       Writes the signed list. Each installer is hashed from PATH and downloaded from URL.
//
// The file is `{"manifest": base64, "signature": base64}`: the signature covers the exact
// manifest bytes, so nothing depends on how JSON is serialized. The manifest is
//
//   {"format": 1, "app": "app.nativewarden", "version": "1.2.0", "page": URL, "notes": TEXT,
//    "windows": {"x64": {"url": URL, "size": N, "sha256": HEX}, "arm64": {...}}}
//
// and is read by `nw_core::update` (see `read_update_list`), which must stay in step with it.

import { createHash, createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { parseArgs } from "node:util";

// The DER prefix of a PKCS #8 Ed25519 private key, followed by the 32-byte seed.
const PKCS8_ED25519 = Buffer.from("302e020100300506032b657004220420", "hex");
const APP = "app.nativewarden";
const ARCHITECTURES = ["x64", "arm64"];

function fail(message) {
  console.error(`::error::${message}`);
  process.exit(1);
}

function signingKey() {
  const encoded = process.env.UPDATE_SIGNING_KEY?.trim();
  if (!encoded) fail("UPDATE_SIGNING_KEY is not set.");
  const seed = Buffer.from(encoded, "base64");
  if (seed.length !== 32) fail(`UPDATE_SIGNING_KEY must be a base64 32-byte Ed25519 seed, not ${seed.length} bytes.`);
  return createPrivateKey({ key: Buffer.concat([PKCS8_ED25519, seed]), format: "der", type: "pkcs8" });
}

function publicKeyOf(privateKey) {
  return createPublicKey(privateKey).export({ format: "der", type: "spki" }).subarray(-32);
}

function write(args) {
  const { values } = parseArgs({
    args,
    options: {
      version: { type: "string" },
      page: { type: "string" },
      notes: { type: "string" },
      installer: { type: "string", multiple: true },
      out: { type: "string" },
    },
    strict: true,
  });
  if (!/^\d+\.\d+\.\d+$/.test(values.version ?? "")) fail("--version must be three numbers, as 1.2.0.");
  if (!values.page?.startsWith("https://")) fail("--page must be an https:// address.");
  if (!values.out) fail("--out is required.");
  const windows = {};
  for (const given of values.installer ?? []) {
    const [architecture, path, url, ...rest] = given.split("=");
    if (rest.length > 0 || !ARCHITECTURES.includes(architecture) || !path || !url?.startsWith("https://")) {
      fail(`--installer must be ARCH=PATH=https://URL with ARCH one of ${ARCHITECTURES.join(", ")}: ${given}`);
    }
    const bytes = readFileSync(path);
    windows[architecture] = { url, size: bytes.length, sha256: createHash("sha256").update(bytes).digest("hex") };
  }
  for (const architecture of ARCHITECTURES) {
    if (!windows[architecture]) fail(`No installer was given for ${architecture}.`);
  }
  const notes = values.notes ? readFileSync(values.notes, "utf8").trim() : "";
  const manifest = Buffer.from(
    JSON.stringify({ format: 1, app: APP, version: values.version, page: values.page, notes, windows }, null, 2) + "\n",
  );
  const key = signingKey();
  const signature = sign(null, manifest, key);
  // Check the result as a reader would, before anything is published.
  const publicKey = createPublicKey({
    key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), publicKeyOf(key)]),
    format: "der",
    type: "spki",
  });
  if (!verify(null, manifest, publicKey, signature)) fail("The signature just made does not verify.");
  const document = { manifest: manifest.toString("base64"), signature: signature.toString("base64") };
  writeFileSync(values.out, JSON.stringify(document, null, 2) + "\n");
  console.log(`Wrote ${values.out} for version ${values.version}, signed by ${publicKeyOf(key).toString("base64")}.`);
}

const [command, ...rest] = process.argv.slice(2);
if (command === "public-key") {
  console.log(publicKeyOf(signingKey()).toString("base64"));
} else if (command === "write") {
  write(rest);
} else {
  fail("usage: update-list.mjs public-key | write --version V --page URL [--notes FILE] --installer ARCH=PATH=URL ... --out FILE");
}
