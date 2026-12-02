const fs = require("node:fs");
const path = require("node:path");

const ROOT_DIR = path.resolve(__dirname, "..");
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(ROOT_DIR, "data"));
const DB_PATH = path.join(DATA_DIR, "ca_management.db");
const CUSTOMER_CA_DIR = path.join(DATA_DIR, "customer_ca");

fs.rmSync(DB_PATH, { force: true });
fs.rmSync(CUSTOMER_CA_DIR, { recursive: true, force: true });
fs.mkdirSync(CUSTOMER_CA_DIR, { recursive: true });

require(path.join(ROOT_DIR, "app.js"));

console.log("Cleared CA Management entries and rebuilt the seeded application state.");
