// Minimal, dependency-free manifest validation for CI. Catches the mistakes
// that actually break a Manifest V3 load: invalid JSON, wrong manifest_version,
// a missing entry point, or a referenced file that is not in the tree.
import { readFileSync, existsSync } from "node:fs";

const problems = [];
let manifest;

try {
    manifest = JSON.parse(readFileSync("manifest.json", "utf8"));
} catch (error) {
    console.error("manifest.json is not valid JSON:", error.message);
    process.exit(1);
}

if (manifest.manifest_version !== 3) {
    problems.push(`manifest_version must be 3 (got ${manifest.manifest_version})`);
}
if (!/^\d+(\.\d+){0,3}$/.test(String(manifest.version || ""))) {
    problems.push(`version "${manifest.version}" is not 1-4 dot-separated integers`);
}
for (const key of ["name", "description", "icons", "background", "action"]) {
    if (!manifest[key]) {
        problems.push(`missing required key: ${key}`);
    }
}

// Every file the manifest points at must exist.
const referenced = [];
if (manifest.background?.service_worker) referenced.push(manifest.background.service_worker);
for (const s of manifest.background?.scripts || []) referenced.push(s);
for (const cs of manifest.content_scripts || []) for (const js of cs.js || []) referenced.push(js);
if (manifest.action?.default_popup) referenced.push(manifest.action.default_popup);
if (manifest.options_ui?.page) referenced.push(manifest.options_ui.page);
for (const size of Object.keys(manifest.icons || {})) referenced.push(manifest.icons[size]);

for (const file of referenced) {
    if (!existsSync(file)) {
        problems.push(`referenced file does not exist: ${file}`);
    }
}

if (problems.length > 0) {
    console.error("manifest validation failed:");
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
}

console.log(`manifest.json OK — ${manifest.name} v${manifest.version}, ${referenced.length} referenced files present`);
