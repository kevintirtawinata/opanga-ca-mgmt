// Restore a backup JSON produced by this app or by the original CA Management tool
// (Manager -> Backup & Restore -> Download backup JSON, or scripts/generate-backup.js).
//
// Usage:
//   node scripts/restore-backup.js <backup.json> [--yes]
//
// Replaces ALL users, customers, requests, SSH keys and customer CA files.
// A snapshot of the current data is written to the backup folder first.
const fs = require("node:fs");
const path = require("node:path");

const ROOT_DIR = path.resolve(__dirname, "..");
const args = process.argv.slice(2);
const file = args.find((arg) => !arg.startsWith("--"));
const confirmed = args.includes("--yes");

if (!file) {
  console.error("Usage: node scripts/restore-backup.js <backup.json> [--yes]");
  process.exit(2);
}

let backup;
try {
  backup = JSON.parse(fs.readFileSync(file, "utf8"));
} catch (error) {
  console.error(`Could not read ${file}: ${error.message}`);
  process.exit(1);
}

if (!backup || backup.app !== "ca-management" || !backup.data) {
  console.error("This file is not a CA Management backup (expected app: \"ca-management\").");
  process.exit(1);
}

const data = backup.data;
const count = (key) => (Array.isArray(data[key]) ? data[key].length : 0);
console.log(`Backup version ${backup.version ?? "?"}, exported ${backup.exported_at ?? "unknown"}`);
console.log(`  users:                ${count("users")}`);
console.log(`  user SSH keys:        ${count("user_ssh_keys")}`);
console.log(`  customers (CA keys):  ${count("customers")}`);
console.log(`  certificate requests: ${count("certificate_requests")}`);
console.log(`  customer requests:    ${count("customer_requests")}`);

if (!confirmed) {
  console.log("\nDry run only. Re-run with --yes to replace the current data with this backup.");
  process.exit(0);
}

const { restoreBackupPayload } = require(path.join(ROOT_DIR, "app.js"));
const result = restoreBackupPayload(backup);
console.log(`\nRestore complete. Previous data saved to: ${result.preRestorePath}`);
