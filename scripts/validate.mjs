import fs from "node:fs";
import path from "node:path";

const root = path.resolve(import.meta.dirname, "..");
const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));

const checks = [
  [Boolean(pkg.dsh?.bundle?.patch), "package.json must declare dsh.bundle.patch"],
  [Boolean(pkg.dsh?.client?.platform === "web"), "package.json must declare dsh.client.platform=web"],
  [Object.keys(pkg.dependencies || {}).length === 0, "dependencies must be empty"],
  [fs.existsSync(path.join(root, pkg.dsh.bundle.patch)), "cordis.patch.yml missing"],
  [fs.existsSync(path.join(root, "index.mjs")), "index.mjs missing"],
  [fs.existsSync(path.join(root, "client.js")), "client.js missing"],
  [fs.existsSync(path.join(root, "screenshots.json")), "screenshots.json missing"],
  [fs.existsSync(path.join(root, "assets", "icon-180.png")), "assets/icon-180.png missing"],
  [fs.existsSync(path.join(root, "assets", "preview.svg")), "assets/preview.svg missing"],
];

for (const [ok, msg] of checks) {
  if (!ok) {
    console.error("FAIL:", msg);
    process.exit(1);
  }
}

const patchText = fs.readFileSync(path.join(root, pkg.dsh.bundle.patch), "utf8");
if (!patchText.includes(pkg.name)) {
  console.error("FAIL: cordis.patch.yml must reference package name", pkg.name);
  process.exit(1);
}

console.log(`PASS: ${pkg.name} manifest and bundle validation succeeded.`);
