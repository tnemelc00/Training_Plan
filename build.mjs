#!/usr/bin/env node
// Builds the encrypted GitHub Pages bundle (index.html) from the local source (training_plan.html).
//
//   TRAINING_PIN=xxxxxx node build.mjs           -> re-encrypt training_plan.html into index.html
//   TRAINING_PIN=xxxxxx node build.mjs --check   -> decrypt index.html and report if it matches the source
//
// The PIN is never stored in this file; pass it via TRAINING_PIN or type it at the prompt.
import { readFileSync, writeFileSync } from "node:fs";
import { webcrypto as crypto } from "node:crypto";
import { createInterface } from "node:readline/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const DIR = dirname(fileURLToPath(import.meta.url));
const SRC = join(DIR, "training_plan.html");
const OUT = join(DIR, "index.html");
const ITERATIONS = 100000;
// The lock screen in index.html owns the Lock button; the bundled app script reveals it once unlocked.
const LOCK_BUTTON_SNIPPET = `const lockBtn = document.getElementById("lockAppBtn"); if (lockBtn) lockBtn.style.display = "inline-flex";`;

const toB64 = bytes => Buffer.from(bytes).toString("base64");
const fromB64 = b64 => new Uint8Array(Buffer.from(b64, "base64"));

function extractPayload(html) {
  const styles = html.match(/<style>([\s\S]*?)<\/style>/);
  const body = html.match(/<body>([\s\S]*?)<script>/);
  const script = html.match(/<body>[\s\S]*?<script>([\s\S]*?)<\/script>/);
  if (!styles || !body || !script) throw new Error("Could not find <style>, <body> or <script> in training_plan.html");
  return { styles: styles[1], html: body[1], script: script[1] + "\n" + LOCK_BUTTON_SNIPPET };
}

async function deriveKey(pin, salt, usage) {
  const material = await crypto.subtle.importKey("raw", new TextEncoder().encode(pin), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: ITERATIONS, hash: "SHA-256" },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    [usage]
  );
}

function readBundle(indexHtml) {
  const field = name => {
    const m = indexHtml.match(new RegExp(`\\b${name}: "([A-Za-z0-9+/=]+)"`));
    if (!m) throw new Error(`ENCRYPTED_BUNDLE.${name} not found in index.html`);
    return m[1];
  };
  return { salt: field("salt"), iv: field("iv"), cipher: field("cipher") };
}

async function decryptBundle(indexHtml, pin) {
  const b = readBundle(indexHtml);
  const key = await deriveKey(pin, fromB64(b.salt), "decrypt");
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromB64(b.iv) }, key, fromB64(b.cipher));
  return JSON.parse(new TextDecoder().decode(plain));
}

async function getPin() {
  if (process.env.TRAINING_PIN) return process.env.TRAINING_PIN.trim();
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  const pin = (await rl.question("6-digit PIN: ")).trim();
  rl.close();
  return pin;
}

function compare(a, b) {
  return ["styles", "html", "script"].map(k => ({ part: k, same: a[k] === b[k], src: a[k].length, bundle: b[k].length }));
}

async function main() {
  const pin = await getPin();
  if (!/^\d{6}$/.test(pin)) throw new Error("PIN must be exactly 6 digits");

  const expected = extractPayload(readFileSync(SRC, "utf8"));
  const indexHtml = readFileSync(OUT, "utf8");

  if (process.argv.includes("--check")) {
    const actual = await decryptBundle(indexHtml, pin);
    const rows = compare(expected, actual);
    console.table(rows);
    const ok = rows.every(r => r.same);
    console.log(ok ? "index.html is IN SYNC with training_plan.html" : "index.html is OUT OF DATE - run: node build.mjs");
    process.exit(ok ? 0 : 1);
  }

  // Refuse to overwrite a bundle encrypted with a different PIN (would lock out remembered devices).
  await decryptBundle(indexHtml, pin).catch(() => {
    throw new Error("PIN does not decrypt the current index.html - aborting so the PIN is not changed by accident");
  });

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(pin, salt, "encrypt");
  const cipher = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(JSON.stringify(expected)))
  );

  const old = readBundle(indexHtml);
  const next = indexHtml
    .replace(`salt: "${old.salt}"`, () => `salt: "${toB64(salt)}"`)
    .replace(`iv: "${old.iv}"`, () => `iv: "${toB64(iv)}"`)
    .replace(`cipher: "${old.cipher}"`, () => `cipher: "${toB64(cipher)}"`);
  writeFileSync(OUT, next);

  const roundTrip = compare(expected, await decryptBundle(readFileSync(OUT, "utf8"), pin));
  if (!roundTrip.every(r => r.same)) throw new Error("Round-trip verification failed");
  console.table(roundTrip);
  console.log(`index.html rebuilt and verified (${(next.length / 1024).toFixed(0)} KB)`);
}

main().catch(err => {
  console.error("ERROR:", err.message);
  process.exit(1);
});
