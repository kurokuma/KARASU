import { literalTranslationKeys } from "./i18n-keys.mjs";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

// English source text is the key. Check every shipped dictionary, including
// dynamic entries, while retaining the existing literal-call coverage check.
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const localeDir = join(root, "src/i18n/locales");
const dictionaries = readdirSync(localeDir)
  .filter((name) => name.endsWith(".json"))
  .sort()
  .map((name) => [name, JSON.parse(readFileSync(join(localeDir, name), "utf8"))]);

const files = [];
function walk(dir) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) walk(p);
    else if (/\.(ts|tsx)$/.test(name)) files.push(p);
  }
}
walk(join(root, "src"));

const calls = new Map();
for (const file of files) {
  for (const key of literalTranslationKeys(file, readFileSync(file, "utf8"))) {
    if (!calls.has(key)) calls.set(key, file.slice(root.length + 1));
  }
}

function placeholders(s) {
  return [...s.matchAll(/\{(\w+)\}/g)]
    .map((m) => m[1])
    .sort()
    .join(",");
}

const allKeys = new Set(dictionaries.flatMap(([, dict]) => Object.keys(dict)));
const errors = [];
// Locales that cover only part of the interface; the rest falls back to English.
const partial = new Set(["ja.json"]);
if (!dictionaries.length) errors.push("No locale dictionaries found");
for (const [name, dict] of dictionaries) {
  for (const key of new Set([...allKeys, ...calls.keys()])) {
    if (!Object.hasOwn(dict, key)) {
      if (partial.has(name)) continue;
      errors.push(`${name}: missing ${JSON.stringify(key)} (${calls.get(key) ?? "dictionary parity"})`);
      continue;
    }
    const value = dict[key];
    if (typeof value !== "string" || !value.trim()) {
      errors.push(`${name}: empty or non-string value for ${JSON.stringify(key)}`);
    } else if (placeholders(value) !== placeholders(key)) {
      errors.push(`${name}: placeholder mismatch for ${JSON.stringify(key)}`);
    }
  }
  console.log(`i18n: ${calls.size} literal keys checked against ${Object.keys(dict).length} ${name} entries`);
}
// The threat-intelligence pages use Japanese keys with their own English file.
const ctiDir = join(root, "src/app/(main)/function/cti");
const ctiEnglish = JSON.parse(readFileSync(join(ctiDir, "_lib/en.json"), "utf8"));
const ctiKeys = new Set(
  files
    .filter((file) => file.startsWith(ctiDir))
    .flatMap((file) => literalTranslationKeys(file, readFileSync(file, "utf8"), "tc")),
);
for (const key of ctiKeys) {
  if (!ctiEnglish[key]) errors.push(`cti/en.json: missing ${JSON.stringify(key)}`);
  else if (placeholders(ctiEnglish[key]) !== placeholders(key))
    errors.push(`cti/en.json: placeholder mismatch for ${key}`);
}
for (const key of Object.keys(ctiEnglish)) {
  if (!ctiKeys.has(key)) errors.push(`cti/en.json: unused ${JSON.stringify(key)}`);
}
console.log(`i18n: ${ctiKeys.size} threat-intelligence keys checked`);
if (errors.length) {
  console.error(errors.join("\n"));
  process.exit(1);
}
