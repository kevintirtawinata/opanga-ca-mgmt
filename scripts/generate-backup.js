const path = require("node:path");

const ROOT_DIR = path.resolve(__dirname, "..");
const { buildBackupPayload, writeBackupFile } = require(path.join(ROOT_DIR, "app.js"));

const outputPath = writeBackupFile(buildBackupPayload());
console.log(`Backup created: ${outputPath}`);
