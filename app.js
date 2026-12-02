const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const { DatabaseSync } = require("node:sqlite");
const express = require("express");
const nodemailer = require("nodemailer");

const app = express();

const BASE_DIR = __dirname;
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(BASE_DIR, "data"));
const BACKUP_DIR = path.resolve(process.env.BACKUP_DIR || path.join(BASE_DIR, "backup"));
const STATIC_DIR = path.join(BASE_DIR, "static");
const VIEWS_DIR = path.join(BASE_DIR, "views");
const DB_PATH = path.join(DATA_DIR, "ca_management.db");
const CUSTOMER_CA_DIR = path.join(DATA_DIR, "customer_ca");
const SECRET_PATH = path.join(DATA_DIR, "session.secret");
const EMPTY_USERS_FLAG_PATH = path.join(DATA_DIR, "empty-users.flag");
const SESSION_COOKIE = "ca_management_session";
const JIRA_UPDATE_COOKIE = "ca_management_jira_update";
const DEFAULT_USER_JIRA_EMAIL = process.env.DEFAULT_USER_JIRA_EMAIL || "";
const DEFAULT_USER_JIRA_API_TOKEN = process.env.DEFAULT_USER_JIRA_API_TOKEN || "";
const COOKIE_SECURE = /^(1|true|yes)$/i.test(process.env.COOKIE_SECURE || "");
// Outgoing mail (Gmail SMTP by default). Configure on the server in .env; see deploy/configure-smtp.sh.
const SMTP_HOST = process.env.SMTP_HOST || "smtp.gmail.com";
const SMTP_PORT = Number(process.env.SMTP_PORT || 465);
const SMTP_SECURE = process.env.SMTP_SECURE ? /^(1|true|yes)$/i.test(process.env.SMTP_SECURE) : SMTP_PORT === 465;
const SMTP_USER = (process.env.SMTP_USER || "").trim();
// Google shows app passwords as four groups of four letters; spaces are not part of the password.
const SMTP_PASS = (process.env.SMTP_PASS || "").replace(/\s+/g, "");
const SMTP_FROM = (process.env.SMTP_FROM || "").trim() || (SMTP_USER ? `CA Management <${SMTP_USER}>` : "");
// Base of links in e-mails, e.g. http://10.20.30.40:8000. Never taken from the request's Host header.
const PUBLIC_BASE_URL = (process.env.PUBLIC_BASE_URL || "").trim().replace(/\/+$/, "");
const PASSWORD_RESET_TTL_MINUTES = Math.min(Math.max(Number(process.env.PASSWORD_RESET_TTL_MINUTES) || 30, 5), 1440);
const PASSWORD_RESET_COOLDOWN_SECONDS = 60;
const PASSWORD_MIN_LENGTH = 8;
// Login lockout: every LOGIN_MAX_ATTEMPTS wrong passwords in a row raise the lock level.
// Level 1 locks for 15 minutes, level 2 for 1 hour, level 3 until the password is reset.
const LOGIN_MAX_ATTEMPTS = 3;
const LOGIN_LOCK_MINUTES = [15, 60];
const LOGIN_LOCK_RESET_LEVEL = LOGIN_LOCK_MINUTES.length + 1;
const JIRA_SEARCH_URL = "https://opanga.atlassian.net/rest/api/3/search/jql";
const JIRA_MYSELF_URL = "https://opanga.atlassian.net/rest/api/3/myself";
const JIRA_CUSTOMER_JQL = "project = OPG";
const GMT_OFFSETS = [
  "-12:00", "-11:00", "-10:00", "-09:30", "-09:00", "-08:00", "-07:00", "-06:00", "-05:00", "-04:00", "-03:30", "-03:00", "-02:00", "-01:00",
  "+00:00", "+01:00", "+02:00", "+03:00", "+03:30", "+04:00", "+04:30", "+05:00", "+05:30", "+05:45", "+06:00", "+06:30", "+07:00", "+08:00", "+08:45", "+09:00", "+09:30", "+10:00", "+10:30", "+11:00", "+12:00", "+12:45", "+13:00", "+13:45", "+14:00",
];
const GMT_TIMEZONES = GMT_OFFSETS.map((offset) => `GMT${offset}`);
const GMT_TIMEZONE_SET = new Set(["UTC", ...GMT_TIMEZONES]);
const LEGACY_IANA_TIMEZONE_SET = new Set(Intl.supportedValuesOf("timeZone"));

app.set("view engine", "ejs");
app.set("views", VIEWS_DIR);
app.use(express.urlencoded({ extended: false, limit: "20mb" }));
app.use("/static", express.static(STATIC_DIR));

function utcNow() {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

function initStorage() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.mkdirSync(BACKUP_DIR, { recursive: true });
  fs.mkdirSync(CUSTOMER_CA_DIR, { recursive: true });
  if (!fs.existsSync(SECRET_PATH)) {
    fs.writeFileSync(SECRET_PATH, crypto.randomBytes(32).toString("hex"));
  }
}

function getSecret() {
  return fs.readFileSync(SECRET_PATH, "utf8").trim();
}

function hasEmptyUsersFlag() {
  return fs.existsSync(EMPTY_USERS_FLAG_PATH);
}

function setEmptyUsersFlag(enabled) {
  if (enabled) {
    fs.writeFileSync(EMPTY_USERS_FLAG_PATH, "bootstrap-first-user-manager\n");
    return;
  }
  if (fs.existsSync(EMPTY_USERS_FLAG_PATH)) {
    fs.rmSync(EMPTY_USERS_FLAG_PATH, { force: true });
  }
}

function getDb() {
  return new DatabaseSync(DB_PATH);
}

function hashPassword(password, salt) {
  return crypto.pbkdf2Sync(password, salt, 120000, 32, "sha256").toString("hex");
}

function generateSecurePassword(length = 24) {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*()-_=+";
  const bytes = crypto.randomBytes(length * 2);
  let password = "";
  for (const byte of bytes) {
    password += alphabet[byte % alphabet.length];
    if (password.length === length) break;
  }
  return password;
}

function ensureSchema() {
  const db = getDb();
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password_salt TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('manager', 'user')),
      jira_email TEXT NOT NULL DEFAULT '',
      jira_api_token TEXT NOT NULL DEFAULT '',
      default_timezone TEXT NOT NULL DEFAULT 'UTC',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS customers (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT UNIQUE NOT NULL,
      code TEXT UNIQUE NOT NULL,
      timezone TEXT NOT NULL DEFAULT 'Asia/Makassar',
      jira_issue_key TEXT UNIQUE,
      jira_status TEXT,
      ca_key_path TEXT NOT NULL,
      ca_public_key TEXT NOT NULL,
      root_password TEXT,
      opanga_password TEXT,
      opanga_operator_password TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS certificate_requests (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      requester_id INTEGER NOT NULL,
      customer_id INTEGER NOT NULL,
      request_type TEXT NOT NULL CHECK (request_type IN ('customer_access', 'self_access')),
      certificate_principal TEXT NOT NULL,
      ssh_public_key TEXT NOT NULL,
      purpose TEXT NOT NULL,
      timezone TEXT NOT NULL DEFAULT 'Asia/Makassar',
      validity_days INTEGER NOT NULL DEFAULT 365,
      emergency_request INTEGER NOT NULL DEFAULT 0,
      emergency_notified_at TEXT,
      approved_at TEXT,
      valid_until TEXT,
      status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected')),
      manager_id INTEGER,
      manager_note TEXT,
      signed_certificate TEXT,
      serial_number INTEGER,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      FOREIGN KEY(requester_id) REFERENCES users(id),
      FOREIGN KEY(manager_id) REFERENCES users(id),
      FOREIGN KEY(customer_id) REFERENCES customers(id)
    );

    CREATE TABLE IF NOT EXISTS customer_requests (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      requester_id INTEGER NOT NULL,
      requested_name TEXT NOT NULL,
      requested_code TEXT NOT NULL,
      requested_timezone TEXT NOT NULL DEFAULT 'Asia/Makassar',
      purpose TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected')),
      manager_id INTEGER,
      manager_note TEXT,
      customer_id INTEGER,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      FOREIGN KEY(requester_id) REFERENCES users(id),
      FOREIGN KEY(manager_id) REFERENCES users(id),
      FOREIGN KEY(customer_id) REFERENCES customers(id)
    );

    CREATE TABLE IF NOT EXISTS user_ssh_keys (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      name TEXT NOT NULL,
      ssh_public_key TEXT NOT NULL,
      is_default INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      FOREIGN KEY(user_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS password_resets (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      token_hash TEXT UNIQUE NOT NULL,
      requested_by INTEGER,
      requested_ip TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      used_at TEXT
    );
  `);

  ensureColumn(db, "certificate_requests", "validity_days", "INTEGER NOT NULL DEFAULT 365");
  ensureColumn(db, "certificate_requests", "timezone", "TEXT NOT NULL DEFAULT 'Asia/Makassar'");
  ensureColumn(db, "certificate_requests", "emergency_request", "INTEGER NOT NULL DEFAULT 0");
  ensureColumn(db, "certificate_requests", "emergency_notified_at", "TEXT");
  ensureColumn(db, "certificate_requests", "approved_at", "TEXT");
  ensureColumn(db, "certificate_requests", "valid_from", "TEXT");
  ensureColumn(db, "certificate_requests", "valid_until", "TEXT");
  ensureColumn(db, "customers", "timezone", "TEXT NOT NULL DEFAULT 'Asia/Makassar'");
  ensureColumn(db, "customers", "root_password", "TEXT");
  ensureColumn(db, "customers", "opanga_password", "TEXT");
  ensureColumn(db, "customers", "opanga_operator_password", "TEXT");
  ensureColumn(db, "customer_requests", "requested_timezone", "TEXT NOT NULL DEFAULT 'Asia/Makassar'");
  ensureColumn(db, "users", "jira_email", "TEXT NOT NULL DEFAULT ''");
  ensureColumn(db, "users", "jira_api_token", "TEXT NOT NULL DEFAULT ''");
  ensureColumn(db, "users", "default_timezone", "TEXT NOT NULL DEFAULT 'UTC'");
  ensureColumn(db, "users", "failed_login_count", "INTEGER NOT NULL DEFAULT 0");
  ensureColumn(db, "users", "lockout_level", "INTEGER NOT NULL DEFAULT 0");
  ensureColumn(db, "users", "locked_until", "TEXT");
  ensureColumn(db, "customers", "jira_issue_key", "TEXT");
  ensureColumn(db, "customers", "jira_status", "TEXT");
  db.exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_customers_jira_issue_key ON customers(jira_issue_key) WHERE jira_issue_key IS NOT NULL AND jira_issue_key != ''");
  db.exec("CREATE INDEX IF NOT EXISTS idx_user_ssh_keys_user_id ON user_ssh_keys(user_id)");
  db.exec("CREATE INDEX IF NOT EXISTS idx_password_resets_user_id ON password_resets(user_id)");
  db.exec("DELETE FROM password_resets WHERE expires_at < datetime('now', '-30 days')");
  backfillCertificateValidity(db);
  backfillCustomerCredentials(db);
  const userCount = db.prepare("SELECT COUNT(*) AS count FROM users").get().count || 0;
  if (userCount === 0) {
    if (!hasEmptyUsersFlag()) setEmptyUsersFlag(true);
  } else {
    ensureDefaultUserJiraCredentials(db);
    normalizeUserEmails(db);
    setEmptyUsersFlag(false);
  }
  removeDummyCustomers(db);
  db.close();
}

function ensureColumn(db, tableName, columnName, definition) {
  const columns = db.prepare(`PRAGMA table_info(${tableName})`).all();
  if (columns.some((column) => column.name === columnName)) return;
  db.exec(`ALTER TABLE ${tableName} ADD COLUMN ${columnName} ${definition}`);
}

function normalizeUserEmails(db) {
  db.exec(`
    UPDATE users
    SET username = LOWER(TRIM(jira_email)),
        jira_email = LOWER(TRIM(jira_email))
    WHERE TRIM(COALESCE(jira_email, '')) != ''
      AND NOT EXISTS (
        SELECT 1 FROM users AS other
        WHERE other.id != users.id
          AND LOWER(other.username) = LOWER(TRIM(users.jira_email))
      )
  `);
}

function addDaysIso(baseIso, days) {
  const date = new Date(baseIso);
  date.setUTCDate(date.getUTCDate() + days);
  return date.toISOString().replace(/\.\d{3}Z$/, "Z");
}

function dateInputToIso(dateInput) {
  return `${dateInput}T00:00:00Z`;
}

function todayDateInput() {
  return new Date().toISOString().slice(0, 10);
}

function getTimezoneOptions() {
  return GMT_TIMEZONES.map((value) => ({ value, label: value }));
}

function getGmtOffset(timezone) {
  if (timezone === "UTC") return "GMT+00:00";
  if (/^GMT[+-]\d{2}:\d{2}$/.test(timezone)) return timezone;
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone: timezone,
    timeZoneName: "longOffset",
  }).formatToParts(new Date());
  const offset = parts.find((part) => part.type === "timeZoneName")?.value || "GMT";
  return offset === "GMT" ? "GMT+00:00" : offset;
}

function formatTimezone(timezone) {
  return timezone ? getGmtOffset(timezone) : "-";
}

app.locals.formatTimezone = formatTimezone;

function isValidTimezone(value) {
  return GMT_TIMEZONE_SET.has(value) || LEGACY_IANA_TIMEZONE_SET.has(value);
}

function normalizeTimezonePreference(value) {
  if (!value || value === "UTC") return "GMT+00:00";
  if (GMT_TIMEZONE_SET.has(value)) return value;
  if (LEGACY_IANA_TIMEZONE_SET.has(value)) return getGmtOffset(value);
  return "GMT+00:00";
}

function formatSshKeygenTime(dateIso) {
  return dateIso.replace(/[-:]/g, "").replace(".000Z", "").replace("T", "").replace("Z", "");
}

function isValidSshPublicKey(value) {
  return /^(ssh-(ed25519|rsa)|ecdsa-sha2-nistp(256|384|521))\s+\S+/.test((value || "").trim());
}

function isValidEmail(value) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(value || "").trim());
}

function deriveSshKeyName(sshPublicKey, fallback = "Saved SSH Key") {
  const parts = String(sshPublicKey || "").trim().split(/\s+/);
  if (parts.length >= 3 && parts.slice(2).join(" ").trim()) {
    return parts.slice(2).join(" ").trim().slice(0, 120);
  }
  return fallback;
}

function getUserSshKeys(db, userId) {
  return db.prepare(`
    SELECT id, name, ssh_public_key, is_default, created_at
    FROM user_ssh_keys
    WHERE user_id = ?
    ORDER BY is_default DESC, created_at ASC, id ASC
  `).all(userId);
}

function createUserSshKey(db, userId, name, sshPublicKey, makeDefault = false) {
  const normalizedName = (name || deriveSshKeyName(sshPublicKey)).trim().slice(0, 120) || "Saved SSH Key";
  const normalizedKey = String(sshPublicKey || "").trim();
  if (makeDefault) {
    db.prepare("UPDATE user_ssh_keys SET is_default = 0 WHERE user_id = ?").run(userId);
  }
  const existingCount = db.prepare("SELECT COUNT(*) AS count FROM user_ssh_keys WHERE user_id = ?").get(userId).count || 0;
  return db.prepare(`
    INSERT INTO user_ssh_keys (user_id, name, ssh_public_key, is_default, created_at)
    VALUES (?, ?, ?, ?, ?)
  `).run(userId, normalizedName, normalizedKey, makeDefault || existingCount === 0 ? 1 : 0, utcNow());
}

function backfillCertificateValidity(db) {
  const rows = db.prepare(`
    SELECT id, created_at, validity_days, approved_at, valid_from, valid_until
    FROM certificate_requests
    WHERE status = 'approved' AND (approved_at IS NULL OR valid_from IS NULL OR valid_until IS NULL)
  `).all();
  const update = db.prepare(`
    UPDATE certificate_requests
    SET approved_at = COALESCE(approved_at, ?),
        valid_from = COALESCE(valid_from, ?),
        valid_until = COALESCE(valid_until, ?)
    WHERE id = ?
  `);
  for (const row of rows) {
    const approvedAt = row.approved_at || row.created_at;
    const validFrom = row.valid_from || approvedAt;
    const validUntil = row.valid_until || addDaysIso(validFrom, row.validity_days || 365);
    update.run(approvedAt, validFrom, validUntil, row.id);
  }
}

function backfillCustomerCredentials(db) {
  const rows = db.prepare(`
    SELECT id, root_password, opanga_password, opanga_operator_password
    FROM customers
    WHERE COALESCE(root_password, '') = ''
       OR COALESCE(opanga_password, '') = ''
       OR COALESCE(opanga_operator_password, '') = ''
  `).all();
  const update = db.prepare(`
    UPDATE customers
    SET root_password = ?,
        opanga_password = ?,
        opanga_operator_password = ?
    WHERE id = ?
  `);
  for (const row of rows) {
    update.run(
      row.root_password || generateSecurePassword(),
      row.opanga_password || generateSecurePassword(),
      row.opanga_operator_password || generateSecurePassword(),
      row.id
    );
  }
}

function createCaKey(keyPath, comment) {
  execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", keyPath, "-C", comment], {
    stdio: "pipe",
  });
}

function seedUser(db, username, password, role, jiraEmail = "", jiraApiToken = "") {
  const existing = db.prepare("SELECT id FROM users WHERE username = ?").get(username);
  if (existing) return;
  const salt = crypto.randomBytes(16).toString("hex");
  db.prepare(`
    INSERT INTO users (username, password_salt, password_hash, role, jira_email, jira_api_token, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `).run(username, salt, hashPassword(password, salt), role, jiraEmail, jiraApiToken, utcNow());
}

function ensureDefaultUserJiraCredentials(db) {
  if (!DEFAULT_USER_JIRA_EMAIL || !DEFAULT_USER_JIRA_API_TOKEN) return;
  db.prepare(`
    UPDATE users
    SET jira_email = CASE WHEN COALESCE(jira_email, '') = '' THEN ? ELSE jira_email END,
        jira_api_token = CASE WHEN COALESCE(jira_api_token, '') = '' THEN ? ELSE jira_api_token END
    WHERE username = 'user'
  `).run(DEFAULT_USER_JIRA_EMAIL, DEFAULT_USER_JIRA_API_TOKEN);
}

function removeDummyCustomers(db) {
  db.prepare(`
    DELETE FROM customers
    WHERE code IN ('acme-bank', 'blue-orbit', 'cinder-systems')
      AND id NOT IN (SELECT DISTINCT customer_id FROM certificate_requests WHERE customer_id IS NOT NULL)
      AND id NOT IN (SELECT DISTINCT customer_id FROM customer_requests WHERE customer_id IS NOT NULL)
  `).run();
}

function seedCustomer(db, name, code, options = {}) {
  const existing = db.prepare("SELECT id FROM customers WHERE code = ? OR jira_issue_key = ?").get(code, options.jiraIssueKey || "");
  if (existing) return;
  const keyPath = path.join(CUSTOMER_CA_DIR, code);
  if (!fs.existsSync(keyPath)) {
    createCaKey(keyPath, `${name} SSH CA Key`);
  }
  const publicKeyPath = `${keyPath}.pub`;
  if (!fs.existsSync(publicKeyPath)) {
    throw new Error(`Missing public key for customer CA: ${publicKeyPath}`);
  }
  const credentials = {
    rootPassword: generateSecurePassword(),
    opangaPassword: generateSecurePassword(),
    opangaOperatorPassword: generateSecurePassword(),
  };
  db.prepare(`
    INSERT INTO customers (
      name, code, timezone, jira_issue_key, jira_status, ca_key_path, ca_public_key,
      root_password, opanga_password, opanga_operator_password, created_at
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    name,
    code,
    options.timezone || "Asia/Makassar",
    options.jiraIssueKey || null,
    options.jiraStatus || null,
    keyPath,
    fs.readFileSync(publicKeyPath, "utf8").trim(),
    credentials.rootPassword,
    credentials.opangaPassword,
    credentials.opangaOperatorPassword,
    utcNow()
  );
}

function readOptionalFileBase64(filePath) {
  if (!filePath || !fs.existsSync(filePath)) return "";
  return fs.readFileSync(filePath).toString("base64");
}

function buildBackupPayload() {
  const db = getDb();
  const users = db.prepare(`
    SELECT id, username, password_salt, password_hash, role, jira_email, jira_api_token, default_timezone, created_at
    FROM users
    ORDER BY id
  `).all();
  const userSshKeys = db.prepare(`
    SELECT id, user_id, name, ssh_public_key, is_default, created_at
    FROM user_ssh_keys
    ORDER BY id
  `).all();
  const customers = db.prepare(`
    SELECT id, name, code, timezone, jira_issue_key, jira_status, ca_key_path, ca_public_key,
           root_password, opanga_password, opanga_operator_password, created_at
    FROM customers
    ORDER BY id
  `).all().map((customer) => ({
    ...customer,
    ca_private_key_base64: readOptionalFileBase64(customer.ca_key_path),
    ca_public_key_file_base64: readOptionalFileBase64(`${customer.ca_key_path}.pub`),
  }));
  const certificateRequests = db.prepare(`
    SELECT id, requester_id, customer_id, request_type, certificate_principal, ssh_public_key, purpose, timezone,
           validity_days, emergency_request, emergency_notified_at, approved_at, valid_from, valid_until, status,
           manager_id, manager_note, signed_certificate, serial_number, created_at, updated_at
    FROM certificate_requests
    ORDER BY id
  `).all();
  const customerRequests = db.prepare(`
    SELECT id, requester_id, requested_name, requested_code, requested_timezone, purpose, status, manager_id,
           manager_note, customer_id, created_at, updated_at
    FROM customer_requests
    ORDER BY id
  `).all();
  db.close();
  return {
    version: 1,
    exported_at: utcNow(),
    app: "ca-management",
    data: {
      users,
      user_ssh_keys: userSshKeys,
      customers,
      certificate_requests: certificateRequests,
      customer_requests: customerRequests,
    },
  };
}

function writeCustomerCaFiles(code, privateKeyBase64, publicKeyBase64, targetDir = CUSTOMER_CA_DIR) {
  if (!code) return;
  const keyPath = path.join(targetDir, code);
  if (privateKeyBase64) {
    fs.writeFileSync(keyPath, Buffer.from(privateKeyBase64, "base64"));
    fs.chmodSync(keyPath, 0o600);
  }
  if (publicKeyBase64) {
    fs.writeFileSync(`${keyPath}.pub`, Buffer.from(publicKeyBase64, "base64"));
    fs.chmodSync(`${keyPath}.pub`, 0o644);
  }
}

function buildRockyLinuxProvisioningManual() {
  return `CA Management Rocky Linux Provisioning Manual

Purpose
This guide explains how to provision customer SSH CA trust and user access on a Rocky Linux target server.

1. Download the customer SSH CA public key
- Open the CA Management app as a manager.
- Go to Customer -> Customer SSH CA Keys.
- Use Download CA for the customer you want to trust.

2. Install the CA public key on Rocky Linux
Run on the target server:

sudo mkdir -p /etc/ssh/trusted-user-ca-keys
sudo cp <customer-code>.pub /etc/ssh/trusted-user-ca-keys/<customer-code>.pub
sudo chmod 644 /etc/ssh/trusted-user-ca-keys/<customer-code>.pub

3. Configure sshd to trust the CA
Add this line to /etc/ssh/sshd_config:

TrustedUserCAKeys /etc/ssh/trusted-user-ca-keys/<customer-code>.pub

4. Create Linux users
This application issues SSH certificates for these principals:
- opanga
- opanga_operator

Create the users:

sudo useradd -m opanga
sudo useradd -m opanga_operator

Optional: set the generated passwords from the manager UI:

sudo passwd opanga
sudo passwd opanga_operator
sudo passwd root

5. Configure principal mapping
Add these lines to /etc/ssh/sshd_config if they are not already present:

PubkeyAuthentication yes
PasswordAuthentication yes
AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u
TrustedUserCAKeys /etc/ssh/trusted-user-ca-keys/<customer-code>.pub

Create the principal files:

sudo mkdir -p /etc/ssh/auth_principals
echo opanga | sudo tee /etc/ssh/auth_principals/opanga
echo opanga_operator | sudo tee /etc/ssh/auth_principals/opanga_operator

Set permissions:

sudo chmod 755 /etc/ssh/auth_principals
sudo chmod 644 /etc/ssh/auth_principals/opanga
sudo chmod 644 /etc/ssh/auth_principals/opanga_operator

6. Validate and reload sshd

sudo sshd -t
sudo systemctl reload sshd

7. How users connect
The user needs:
- their private key
- their public key
- the signed certificate downloaded from the CA Management app

Example:

ssh -i ~/.ssh/id_ed25519 opanga@server.example.com

If SSH does not auto-discover the certificate file:

ssh -i ~/.ssh/id_ed25519 -o CertificateFile=~/.ssh/<downloaded-certificate>.pub opanga@server.example.com

Security notes
- Only copy the CA public key to target servers.
- Never copy the private CA key from data/customer_ca/<customer-code>.
- Back up the CA Management data directory securely because it contains CA material.
`;
}

function buildCertificateLoginManual() {
  return `CA Management Active Certificate Login Manual

Purpose
This guide explains how to log in with an active SSH certificate downloaded from the CA Management app.

What you need
- your private key, for example ~/.ssh/id_ed25519
- your matching public key, for example ~/.ssh/id_ed25519.pub
- your downloaded SSH certificate from the Active Certificates page

1. Save the downloaded certificate
Move the certificate to your SSH folder, for example:

mv <downloaded-certificate>.pub ~/.ssh/

2. Check permissions
Your private key should be readable only by you:

chmod 600 ~/.ssh/id_ed25519

The certificate file can be readable by you:

chmod 644 ~/.ssh/<downloaded-certificate>.pub

3. Login using the private key
If the certificate file is next to the private key and follows SSH naming conventions, this may be enough:

ssh -i ~/.ssh/id_ed25519 opanga@server.example.com

4. Login with an explicit certificate file
If SSH does not auto-detect the certificate, use:

ssh -i ~/.ssh/id_ed25519 -o CertificateFile=~/.ssh/<downloaded-certificate>.pub opanga@server.example.com

5. Example for opanga_operator

ssh -i ~/.ssh/id_ed25519 -o CertificateFile=~/.ssh/<downloaded-certificate>.pub opanga_operator@server.example.com

6. Verify the certificate details
To inspect the certificate:

ssh-keygen -L -f ~/.ssh/<downloaded-certificate>.pub

This shows:
- principal
- valid from
- valid until
- signing CA

Troubleshooting
- If SSH asks for a password, the certificate was not accepted by the server.
- Confirm the server trusts the correct CA public key.
- Confirm the principal matches the target login user.
- Confirm the certificate is still within its validity window.
- Confirm you are using the matching private key for the public key that was signed.
`;
}

function restoreBackupPayload(backup) {
  if (!backup || backup.app !== "ca-management" || !backup.data) {
    throw new Error("Backup format is not valid for this application.");
  }
  const users = Array.isArray(backup.data.users) ? backup.data.users : [];
  const userSshKeys = Array.isArray(backup.data.user_ssh_keys) ? backup.data.user_ssh_keys : [];
  const customers = Array.isArray(backup.data.customers) ? backup.data.customers : [];
  const certificateRequests = Array.isArray(backup.data.certificate_requests) ? backup.data.certificate_requests : [];
  const customerRequests = Array.isArray(backup.data.customer_requests) ? backup.data.customer_requests : [];

  // Validate before touching anything: customer codes become file names on disk.
  const seenCodes = new Set();
  for (const row of customers) {
    if (!isValidCustomerCode(row.code)) {
      throw new Error(`Backup contains an invalid customer code: ${JSON.stringify(row.code)}`);
    }
    if (seenCodes.has(row.code)) {
      throw new Error(`Backup contains duplicate customer code: ${row.code}`);
    }
    seenCodes.add(row.code);
  }

  // Keep a copy of the current state so a bad restore can be undone.
  const preRestorePath = writeBackupFile(buildBackupPayload(), "pre-restore");

  // Write CA files to a staging folder; swap it in only after the database commit succeeds.
  const stagingDir = `${CUSTOMER_CA_DIR}.restore-${process.pid}-${Date.now()}`;
  fs.rmSync(stagingDir, { recursive: true, force: true });
  fs.mkdirSync(stagingDir, { recursive: true });

  const db = getDb();
  db.exec("BEGIN");
  try {
    db.exec("DELETE FROM certificate_requests");
    db.exec("DELETE FROM customer_requests");
    db.exec("DELETE FROM user_ssh_keys");
    db.exec("DELETE FROM customers");
    db.exec("DELETE FROM users");
    db.exec("DELETE FROM password_resets");

    const insertUser = db.prepare(`
      INSERT INTO users (id, username, password_salt, password_hash, role, jira_email, jira_api_token, default_timezone, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    const insertUserSshKey = db.prepare(`
      INSERT INTO user_ssh_keys (id, user_id, name, ssh_public_key, is_default, created_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `);
    const insertCustomer = db.prepare(`
      INSERT INTO customers (
        id, name, code, timezone, jira_issue_key, jira_status, ca_key_path, ca_public_key,
        root_password, opanga_password, opanga_operator_password, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    const insertCertificateRequest = db.prepare(`
      INSERT INTO certificate_requests (
        id, requester_id, customer_id, request_type, certificate_principal, ssh_public_key, purpose, timezone,
        validity_days, emergency_request, emergency_notified_at, approved_at, valid_from, valid_until, status,
        manager_id, manager_note, signed_certificate, serial_number, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    const insertCustomerRequest = db.prepare(`
      INSERT INTO customer_requests (
        id, requester_id, requested_name, requested_code, requested_timezone, purpose, status, manager_id,
        manager_note, customer_id, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    for (const row of users) {
      insertUser.run(row.id, row.username, row.password_salt, row.password_hash, row.role, row.jira_email || "", row.jira_api_token || "", isValidTimezone(row.default_timezone) ? row.default_timezone : "UTC", row.created_at);
    }
    for (const row of customers) {
      const keyPath = path.join(CUSTOMER_CA_DIR, row.code);
      insertCustomer.run(
        row.id,
        row.name,
        row.code,
        row.timezone || "Asia/Makassar",
        row.jira_issue_key || null,
        row.jira_status || null,
        keyPath,
        row.ca_public_key || "",
        row.root_password || "",
        row.opanga_password || "",
        row.opanga_operator_password || "",
        row.created_at
      );
      writeCustomerCaFiles(row.code, row.ca_private_key_base64, row.ca_public_key_file_base64, stagingDir);
    }
    for (const row of userSshKeys) {
      insertUserSshKey.run(row.id, row.user_id, row.name, row.ssh_public_key, row.is_default ? 1 : 0, row.created_at);
    }
    for (const row of certificateRequests) {
      insertCertificateRequest.run(
        row.id,
        row.requester_id,
        row.customer_id,
        row.request_type,
        row.certificate_principal,
        row.ssh_public_key,
        row.purpose,
        row.timezone || "Asia/Makassar",
        row.validity_days,
        row.emergency_request ? 1 : 0,
        row.emergency_notified_at || null,
        row.approved_at || null,
        row.valid_from || null,
        row.valid_until || null,
        row.status,
        row.manager_id || null,
        row.manager_note || null,
        row.signed_certificate || null,
        row.serial_number || null,
        row.created_at,
        row.updated_at
      );
    }
    for (const row of customerRequests) {
      insertCustomerRequest.run(
        row.id,
        row.requester_id,
        row.requested_name,
        row.requested_code,
        row.requested_timezone || "Asia/Makassar",
        row.purpose || "",
        row.status,
        row.manager_id || null,
        row.manager_note || null,
        row.customer_id || null,
        row.created_at,
        row.updated_at
      );
    }

    const maxIds = [
      ["users", users],
      ["user_ssh_keys", userSshKeys],
      ["customers", customers],
      ["certificate_requests", certificateRequests],
      ["customer_requests", customerRequests],
    ];
    for (const [tableName, rows] of maxIds) {
      const maxId = rows.reduce((acc, row) => Math.max(acc, Number(row.id) || 0), 0);
      db.prepare("DELETE FROM sqlite_sequence WHERE name = ?").run(tableName);
      if (maxId > 0) {
        db.prepare("INSERT INTO sqlite_sequence (name, seq) VALUES (?, ?)").run(tableName, maxId);
      }
    }

    normalizeUserEmails(db);
    db.exec("COMMIT");
  } catch (error) {
    db.exec("ROLLBACK");
    db.close();
    fs.rmSync(stagingDir, { recursive: true, force: true });
    throw error;
  }
  backfillCustomerCredentials(db);
  backfillCertificateValidity(db);
  db.close();

  const oldDir = `${CUSTOMER_CA_DIR}.old-${process.pid}-${Date.now()}`;
  if (fs.existsSync(CUSTOMER_CA_DIR)) fs.renameSync(CUSTOMER_CA_DIR, oldDir);
  fs.renameSync(stagingDir, CUSTOMER_CA_DIR);
  fs.rmSync(oldDir, { recursive: true, force: true });
  setEmptyUsersFlag(users.length === 0);
  return { preRestorePath, counts: {
    users: users.length,
    user_ssh_keys: userSshKeys.length,
    customers: customers.length,
    certificate_requests: certificateRequests.length,
    customer_requests: customerRequests.length,
  } };
}

function writeBackupFile(payload, prefix = "ca-management-backup") {
  fs.mkdirSync(BACKUP_DIR, { recursive: true });
  const timestamp = (payload.exported_at || utcNow()).replace(/[:]/g, "-");
  const outputPath = path.join(BACKUP_DIR, `${prefix}-${timestamp}.json`);
  fs.writeFileSync(outputPath, `${JSON.stringify(payload, null, 2)}\n`, { encoding: "utf8", mode: 0o600 });
  return outputPath;
}

function parseCookies(cookieHeader = "") {
  const cookies = {};
  for (const part of cookieHeader.split(";")) {
    const [key, ...rest] = part.trim().split("=");
    if (!key) continue;
    cookies[key] = decodeURIComponent(rest.join("="));
  }
  return cookies;
}

// Ties a session to the password it was opened with: changing the password logs out every other session.
function passwordFingerprint(passwordHash) {
  return crypto.createHmac("sha256", getSecret()).update(`pw:${passwordHash || ""}`).digest("hex").slice(0, 16);
}

function makeSessionCookie(user) {
  const expiresAt = Math.floor(Date.now() / 1000) + 8 * 60 * 60;
  const payload = `${user.id}|${user.role}|${expiresAt}|${passwordFingerprint(user.password_hash)}`;
  const sig = crypto.createHmac("sha256", getSecret()).update(payload).digest("hex");
  return Buffer.from(`${payload}|${sig}`).toString("base64url");
}

function readSession(req) {
  const token = parseCookies(req.headers.cookie)[SESSION_COOKIE];
  if (!token) return null;
  try {
    const raw = Buffer.from(token, "base64url").toString("utf8");
    const [userId, role, expiresAt, pwPrint, sig] = raw.split("|");
    if (!sig) return null;
    const payload = `${userId}|${role}|${expiresAt}|${pwPrint}`;
    const expected = crypto.createHmac("sha256", getSecret()).update(payload).digest("hex");
    if (sig.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
    if (Number(expiresAt) < Math.floor(Date.now() / 1000)) return null;
    const db = getDb();
    const user = db.prepare("SELECT id, username, role, password_hash FROM users WHERE id = ? AND role = ?").get(userId, role);
    db.close();
    if (!user || passwordFingerprint(user.password_hash) !== pwPrint) return null;
    return { id: user.id, username: user.username, role: user.role };
  } catch {
    return null;
  }
}

function setSession(res, user) {
  appendCookie(res, `${SESSION_COOKIE}=${makeSessionCookie(user)}; Path=/; HttpOnly; SameSite=Lax${COOKIE_SECURE ? "; Secure" : ""}`);
}

function clearSession(res) {
  appendCookie(res, `${SESSION_COOKIE}=; Path=/; HttpOnly; Expires=Thu, 01 Jan 1970 00:00:00 GMT; SameSite=Lax${COOKIE_SECURE ? "; Secure" : ""}`);
}

function appendCookie(res, cookie) {
  const current = res.getHeader("Set-Cookie");
  res.setHeader("Set-Cookie", current ? [...(Array.isArray(current) ? current : [current]), cookie] : cookie);
}

function setJiraUpdateRequired(res, user) {
  const signature = crypto.createHmac("sha256", getSecret()).update(String(user.id)).digest("hex");
  appendCookie(res, `${JIRA_UPDATE_COOKIE}=${user.id}.${signature}; Path=/; HttpOnly; SameSite=Lax${COOKIE_SECURE ? "; Secure" : ""}`);
}

function clearJiraUpdateRequired(res) {
  appendCookie(res, `${JIRA_UPDATE_COOKIE}=; Path=/; HttpOnly; Expires=Thu, 01 Jan 1970 00:00:00 GMT; SameSite=Lax${COOKIE_SECURE ? "; Secure" : ""}`);
}

function mustUpdateJiraCredentials(req) {
  if (!req.user) return false;
  const value = parseCookies(req.headers.cookie)[JIRA_UPDATE_COOKIE] || "";
  const [userId, signature] = value.split(".");
  if (userId !== String(req.user.id) || !signature) return false;
  const expected = crypto.createHmac("sha256", getSecret()).update(userId).digest("hex");
  return signature.length === expected.length && crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected));
}

function withFlash(req, res, next) {
  res.locals.flash = req.query.flash || "";
  res.locals.currentPath = req.path;
  next();
}

function attachUser(req, res, next) {
  req.user = readSession(req);
  res.locals.user = req.user;
  next();
}

function requireAuth(req, res, next) {
  if (!req.user) {
    res.redirect("/login");
    return;
  }
  next();
}

function requireManager(req, res, next) {
  if (!req.user || req.user.role !== "manager") {
    res.status(403).render("error", { title: "Forbidden", message: "Only managers can access this page." });
    return;
  }
  next();
}

function metricValue(value) {
  return value ?? 0;
}

function isCertificateActive(row) {
  const now = Date.now();
  const validFrom = row.valid_from ? new Date(row.valid_from).getTime() : null;
  const validUntil = row.valid_until ? new Date(row.valid_until).getTime() : null;
  return row.status === "approved" && validFrom !== null && validUntil !== null && validFrom <= now && validUntil > now;
}

function getCertificateState(row) {
  if (row.status !== "approved") return "Waiting";
  const now = Date.now();
  const validFrom = row.valid_from ? new Date(row.valid_from).getTime() : null;
  const validUntil = row.valid_until ? new Date(row.valid_until).getTime() : null;
  if (validFrom !== null && validFrom > now) return "Scheduled";
  if (validUntil !== null && validUntil > now) return "Valid";
  return "Expired";
}

function decorateCertificateRows(rows) {
  return rows.map((row) => ({
    ...row,
    active_now: isCertificateActive(row) ? 1 : 0,
    certificate_state: getCertificateState(row),
  }));
}

function getPersonalCertificateRows(db, user) {
  const rows = db.prepare(`
    SELECT r.id, c.name AS customer_name, c.code AS customer_code, r.request_type, r.certificate_principal,
           r.status, r.purpose, r.created_at, r.signed_certificate, r.validity_days,
           r.timezone, r.emergency_request, r.approved_at, r.valid_from, r.valid_until,
           ? AS requester_name,
           COALESCE(r.manager_note, '') AS manager_note
    FROM certificate_requests r
    JOIN customers c ON c.id = r.customer_id
    WHERE r.requester_id = ?
    ORDER BY r.created_at DESC
  `).all(user.username, user.id);
  return decorateCertificateRows(rows);
}

function getCompanyCertificateRows(db, requester, customerId) {
  const rows = db.prepare(`
    SELECT r.id, c.name AS customer_name, c.code AS customer_code, r.request_type, r.certificate_principal,
           r.status, r.purpose, r.created_at, r.signed_certificate, r.validity_days,
           r.timezone, r.emergency_request, r.approved_at, r.valid_from, r.valid_until,
           u.username AS requester_name, COALESCE(r.manager_note, '') AS manager_note
    FROM certificate_requests r
    JOIN customers c ON c.id = r.customer_id
    JOIN users u ON u.id = r.requester_id
    WHERE (? = '' OR u.username = ?)
      AND (? = '' OR c.id = CAST(? AS INTEGER))
    ORDER BY r.created_at DESC
  `).all(requester, requester, customerId, customerId);
  return decorateCertificateRows(rows);
}

function toBooleanFlag(value) {
  return value ? 1 : 0;
}

function getPrincipalOptions() {
  return [
    { value: "opanga", label: "opanga" },
    { value: "opanga_operator", label: "opanga_operator" },
  ];
}

function isValidPrincipal(value) {
  return getPrincipalOptions().some((option) => option.value === value);
}

function getOpangaValidityOptions() {
  return [
    { value: 3, label: "3 days" },
    { value: 7, label: "7 days" },
    { value: 14, label: "14 days" },
  ];
}

function isValidOpangaValidity(value) {
  return getOpangaValidityOptions().some((option) => option.value === value);
}

function getOperatorValidityOptions() {
  return [
    { value: 90, label: "3 months" },
    { value: 180, label: "6 months" },
    { value: 365, label: "12 months" },
  ];
}

function isValidOperatorValidity(value) {
  return getOperatorValidityOptions().some((option) => option.value === value);
}

function issueCertificate(requestRow, principalName) {
  const serialNumber = Math.floor(Date.now() / 1000);
  const identity = `request-${requestRow.id}-${principalName}`;
  const tmpDir = fs.mkdtempSync(path.join(DATA_DIR, "cert-"));
  const publicKeyPath = path.join(tmpDir, "request.pub");
  fs.writeFileSync(publicKeyPath, `${requestRow.ssh_public_key.trim()}\n`);
  execFileSync(
    "ssh-keygen",
    [
      "-q",
      "-s",
      requestRow.ca_key_path,
      "-I",
      identity,
      "-n",
      principalName,
      "-V",
      `${formatSshKeygenTime(requestRow.valid_from)}:${formatSshKeygenTime(requestRow.valid_until)}`,
      "-z",
      String(serialNumber),
      publicKeyPath,
    ],
    { stdio: "pipe" }
  );
  const cert = fs.readFileSync(path.join(tmpDir, "request-cert.pub"), "utf8").trim();
  fs.rmSync(tmpDir, { recursive: true, force: true });
  return { certificate: cert, serialNumber };
}

function isValidCustomerCode(code) {
  return !!code && /^[a-z0-9-]+$/.test(code);
}

function sendCustomerCaDownload(res, customer) {
  const publicKeyPath = `${customer.ca_key_path}.pub`;
  if (!fs.existsSync(publicKeyPath)) {
    res.status(404).render("error", { title: "Not Found", message: "Customer SSH CA Key file was not found." });
    return;
  }
  res.setHeader("Content-Type", "application/octet-stream");
  res.setHeader("Content-Disposition", `attachment; filename="${customer.code}-ssh-ca.pub"`);
  res.send(fs.readFileSync(publicKeyPath, "utf8"));
}

function sanitizeFilenamePart(value) {
  return String(value || "")
    .replace(/[<>:"/\\|?*\x00-\x1F]/g, "-")
    .replace(/\s+/g, " ")
    .trim();
}

function maskToken(value) {
  if (!value) return "";
  if (value.length <= 8) return "*".repeat(value.length);
  return `${value.slice(0, 4)}${"*".repeat(Math.min(24, value.length - 8))}${value.slice(-4)}`;
}

function makeFlashRedirect(pathname, message) {
  return `${pathname}?${new URLSearchParams({ flash: message }).toString()}`;
}

function makeCustomerCodeFromJiraKey(issueKey) {
  return String(issueKey || "").trim().toLowerCase();
}

function getJiraIssueNumber(issueKey) {
  const match = String(issueKey || "").match(/^OPG-(\d+)$/);
  return match ? Number(match[1]) : Number.POSITIVE_INFINITY;
}

function getJiraCredentialsForUser(db, userId) {
  return db.prepare("SELECT jira_email, jira_api_token FROM users WHERE id = ?").get(userId);
}

async function validateJiraCredentials(credentials) {
  if (!credentials?.jira_email || !credentials?.jira_api_token) return false;

  const response = await fetch(JIRA_MYSELF_URL, {
    method: "GET",
    headers: {
      "Accept": "application/json",
      "Authorization": `Basic ${Buffer.from(`${credentials.jira_email}:${credentials.jira_api_token}`).toString("base64")}`,
    },
  });

  if (response.status === 401 || response.status === 403) return false;
  if (!response.ok) {
    throw new Error(`JIRA credential validation is temporarily unavailable (HTTP ${response.status}).`);
  }
  return true;
}

async function fetchJiraCustomersForUser(db, userId) {
  const credentials = getJiraCredentialsForUser(db, userId);
  if (!credentials?.jira_email || !credentials?.jira_api_token) {
    throw new Error("Please configure your JIRA email and API token first.");
  }

  const issues = [];
  let nextPageToken = "";
  for (let page = 0; page < 20; page += 1) {
    const body = {
      jql: JIRA_CUSTOMER_JQL,
      fields: ["summary", "status", "parent", "issuelinks"],
      maxResults: 100,
    };
    if (nextPageToken) body.nextPageToken = nextPageToken;

    const response = await fetch(JIRA_SEARCH_URL, {
      method: "POST",
      headers: {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "Authorization": `Basic ${Buffer.from(`${credentials.jira_email}:${credentials.jira_api_token}`).toString("base64")}`,
      },
      body: JSON.stringify(body),
    });

    if (!response.ok) {
      const detail = await response.text();
      throw new Error(`JIRA request failed with ${response.status}: ${detail.slice(0, 240)}`);
    }

    const payload = await response.json();
    issues.push(...(payload.issues || []));
    nextPageToken = payload.nextPageToken || "";
    if (payload.isLast || !nextPageToken) break;
  }

  return issues.map((issue) => ({
    key: issue.key,
    code: makeCustomerCodeFromJiraKey(issue.key),
    name: issue.fields?.summary || issue.key,
    status: issue.fields?.status?.name || "Unknown",
    parentKey: getJiraParentKey(issue),
  }));
}

function getJiraParentKey(issue) {
  const explicitParentKey = issue.fields?.parent?.key;
  if (explicitParentKey) return explicitParentKey;

  const linkedParentKeys = [];
  for (const link of issue.fields?.issuelinks || []) {
    const typeText = `${link.type?.name || ""} ${link.type?.inward || ""} ${link.type?.outward || ""}`.toLowerCase();
    const inwardKey = link.inwardIssue?.key;
    const outwardKey = link.outwardIssue?.key;
    if (inwardKey && /(parent|parent\/child|child of|belongs to)/.test(typeText)) {
      linkedParentKeys.push(inwardKey);
    }
    if (outwardKey && /(parent|parent\/child|parent of|contains)/.test(typeText)) {
      linkedParentKeys.push(outwardKey);
    }
  }

  return linkedParentKeys
    .filter(Boolean)
    .sort((a, b) => getJiraIssueNumber(a) - getJiraIssueNumber(b))[0] || "";
}

function getGeneratedCustomersByJiraKey(db) {
  const rows = db.prepare(`
    SELECT id, name, code, timezone, jira_issue_key, jira_status, created_at,
           root_password, opanga_password, opanga_operator_password
    FROM customers
    WHERE jira_issue_key IS NOT NULL AND jira_issue_key != ''
  `).all();
  const byKey = new Map();
  rows.forEach((row) => byKey.set(row.jira_issue_key, row));
  return byKey;
}

function attachGeneratedCustomerState(jiraCustomers, generatedByKey) {
  return jiraCustomers.map((issue) => {
    const generatedCustomer = generatedByKey.get(issue.key);
    return {
      ...issue,
      generatedCustomer,
      ca_status: generatedCustomer ? "Generated" : "Missing",
    };
  });
}

function syncGeneratedCustomerState(db, jiraCustomers) {
  for (const issue of jiraCustomers) {
    if (issue.generatedCustomer && issue.generatedCustomer.jira_status !== issue.status) {
      db.prepare("UPDATE customers SET name = ?, jira_status = ? WHERE id = ?").run(issue.name, issue.status, issue.generatedCustomer.id);
    }
  }
}

function filterJiraCustomers(jiraCustomers, selectedStatus, searchQuery) {
  const normalizedSearch = searchQuery.toLowerCase();
  return jiraCustomers.filter((customer) => {
    const matchesStatus = !selectedStatus || customer.status === selectedStatus;
    const searchable = [
      customer.key,
      customer.name,
      customer.code,
      customer.status,
      customer.ca_status,
      customer.parentKey,
    ].join(" ").toLowerCase();
    const matchesSearch = !normalizedSearch || searchable.includes(normalizedSearch);
    return matchesStatus && matchesSearch;
  });
}

function customerMatchesFilter(customer, selectedStatus, searchQuery) {
  const normalizedSearch = searchQuery.toLowerCase();
  const matchesStatus = !selectedStatus || customer.status === selectedStatus;
  const searchable = [
    customer.key,
    customer.name,
    customer.code,
    customer.status,
    customer.ca_status,
    customer.parentKey,
  ].join(" ").toLowerCase();
  const matchesSearch = !normalizedSearch || searchable.includes(normalizedSearch);
  return matchesStatus && matchesSearch;
}

function buildNestedJiraCustomers(jiraCustomers, selectedStatus = "", searchQuery = "") {
  const byKey = new Map(jiraCustomers.map((customer) => [customer.key, customer]));
  const childrenByParent = new Map();
  for (const customer of jiraCustomers) {
    if (!customer.parentKey || !byKey.has(customer.parentKey)) continue;
    if (!childrenByParent.has(customer.parentKey)) childrenByParent.set(customer.parentKey, []);
    childrenByParent.get(customer.parentKey).push(customer);
  }

  const childKeys = new Set([...childrenByParent.values()].flat().map((customer) => customer.key));
  const roots = jiraCustomers.filter((customer) => !childKeys.has(customer.key));
  return roots
    .map((root) => {
      const directChildren = (childrenByParent.get(root.key) || [])
        .slice()
        .sort((a, b) => getJiraIssueNumber(a.key) - getJiraIssueNumber(b.key));
      const matchingChildren = directChildren.filter((child) => {
        const grandchildren = childrenByParent.get(child.key) || [];
        return customerMatchesFilter(child, selectedStatus, searchQuery)
          || grandchildren.some((grandchild) => customerMatchesFilter(grandchild, selectedStatus, searchQuery));
      });
      const rootMatches = customerMatchesFilter(root, selectedStatus, searchQuery);
      return {
        parent: root,
        children: rootMatches ? directChildren : matchingChildren,
        visible: rootMatches || matchingChildren.length > 0,
      };
    })
    .filter((group) => group.visible);
}

function buildCertificateFilename(row) {
  const compact = (value, maxLength) => String(value || "")
    .split("@")[0]
    .toLowerCase()
    .replace(/[^a-z0-9-]/g, "")
    .slice(0, maxLength);
  const parts = [
    compact(row.customer_code, 24) || "opg",
    compact(row.customer_name, 5) || "customer",
    compact(row.certificate_principal, 24) || "user",
    compact(row.requester_name, 5) || "user",
  ];
  return `${parts.join("_")}.pub`;
}

// ---------- Outgoing mail and password reset ----------

let mailTransport = null;

function isMailConfigured() {
  return Boolean(SMTP_HOST && SMTP_USER && SMTP_PASS);
}

function isValidPublicBaseUrl(value) {
  try {
    const url = new URL(value);
    return (url.protocol === "http:" || url.protocol === "https:") && !url.search && !url.hash;
  } catch {
    return false;
  }
}

function isPasswordResetEnabled() {
  return isMailConfigured() && isValidPublicBaseUrl(PUBLIC_BASE_URL);
}

function getMailTransport() {
  if (!mailTransport) {
    mailTransport = nodemailer.createTransport({
      host: SMTP_HOST,
      port: SMTP_PORT,
      secure: SMTP_SECURE,
      requireTLS: !SMTP_SECURE,
      auth: { user: SMTP_USER, pass: SMTP_PASS },
      connectionTimeout: 15000,
      greetingTimeout: 10000,
      socketTimeout: 20000,
    });
  }
  return mailTransport;
}

function setMailTransportForTests(transport) {
  mailTransport = transport;
}

async function sendMail({ to, subject, text }) {
  if (!isMailConfigured()) throw new Error("SMTP is not configured (set SMTP_USER and SMTP_PASS).");
  return getMailTransport().sendMail({ from: SMTP_FROM, to, subject, text });
}

function hashResetToken(token) {
  return crypto.createHash("sha256").update(String(token)).digest("hex");
}

function isoAfterMinutes(minutes) {
  return new Date(Date.now() + minutes * 60 * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
}

function getClientIp(req) {
  return (req.socket && req.socket.remoteAddress) || "";
}

function getUserEmail(user) {
  return isValidEmail(user.username) ? user.username : (isValidEmail(user.jira_email) ? user.jira_email : "");
}

// Creates a single-use reset link; earlier unused links for the same user stop working.
function createPasswordResetLink(db, user, requestedBy, ip) {
  const token = crypto.randomBytes(32).toString("base64url");
  const now = utcNow();
  const expiresAt = isoAfterMinutes(PASSWORD_RESET_TTL_MINUTES);
  db.prepare("UPDATE password_resets SET used_at = ? WHERE user_id = ? AND used_at IS NULL").run(now, user.id);
  db.prepare(`
    INSERT INTO password_resets (user_id, token_hash, requested_by, requested_ip, created_at, expires_at)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(user.id, hashResetToken(token), requestedBy || null, ip || "", now, expiresAt);
  return { url: `${PUBLIC_BASE_URL}/reset-password?token=${encodeURIComponent(token)}`, expiresAt };
}

function recentResetExists(db, userId) {
  const cutoff = new Date(Date.now() - PASSWORD_RESET_COOLDOWN_SECONDS * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
  return Boolean(db.prepare("SELECT 1 FROM password_resets WHERE user_id = ? AND created_at > ?").get(userId, cutoff));
}

function getValidPasswordReset(db, token) {
  if (!token || typeof token !== "string" || token.length > 200) return null;
  return db.prepare(`
    SELECT r.id, r.user_id, r.expires_at, u.username
    FROM password_resets r JOIN users u ON u.id = r.user_id
    WHERE r.token_hash = ? AND r.used_at IS NULL AND r.expires_at > ?
  `).get(hashResetToken(token), utcNow()) || null;
}

async function sendPasswordResetEmail(user, link, byManager) {
  const minutes = PASSWORD_RESET_TTL_MINUTES;
  const lines = [
    `Hello ${user.username},`,
    "",
    byManager
      ? `A CA Management manager (${byManager}) asked for your password to be reset.`
      : "Someone asked to reset the password for your CA Management account.",
    "",
    `Open this link to choose a new password. It works once and expires in ${minutes} minutes (at ${link.expiresAt} UTC):`,
    "",
    link.url,
    "",
    "If you did not ask for this, ignore this e-mail; your password stays the same.",
  ];
  await sendMail({ to: getUserEmail(user), subject: "CA Management: reset your password", text: lines.join("\n") });
}

// Simple in-memory limit for unauthenticated reset requests: 5 per IP per 15 minutes.
const resetRequestLog = new Map();
function allowResetRequest(ip) {
  const now = Date.now();
  const windowMs = 15 * 60 * 1000;
  const recent = (resetRequestLog.get(ip) || []).filter((t) => now - t < windowMs);
  if (recent.length >= 5) {
    resetRequestLog.set(ip, recent);
    return false;
  }
  recent.push(now);
  resetRequestLog.set(ip, recent);
  if (resetRequestLog.size > 10000) resetRequestLog.clear();
  return true;
}

function noReferrer(req, res, next) {
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cache-Control", "no-store");
  next();
}

// ---------- Login lockout ----------

// Unknown e-mails get the same counting in memory, so lock messages do not reveal which accounts exist.
const unknownLoginState = new Map();

function minutesUntil(iso) {
  return Math.max(1, Math.ceil((Date.parse(iso) - Date.now()) / 60000));
}

function getLockStatus(state) {
  const level = Number(state.lockout_level) || 0;
  if (level >= LOGIN_LOCK_RESET_LEVEL) return { locked: true, needsReset: true };
  if (state.locked_until && Date.parse(state.locked_until) > Date.now()) {
    return { locked: true, needsReset: false, minutes: minutesUntil(state.locked_until), until: state.locked_until };
  }
  return { locked: false };
}

function lockMessage(status) {
  if (status.needsReset) {
    return "This account is locked after too many failed logins. Use \"Forgot password?\" to set a new password, or ask a CA Management manager.";
  }
  return `Too many failed logins. Try again in ${status.minutes} minute${status.minutes === 1 ? "" : "s"}, or use "Forgot password?".`;
}

// Applies one failed attempt to a state object and returns what happened.
function registerFailedLogin(state) {
  const count = (Number(state.failed_login_count) || 0) + 1;
  let level = Number(state.lockout_level) || 0;
  if (count < LOGIN_MAX_ATTEMPTS) {
    return { failed_login_count: count, lockout_level: level, locked_until: null, justLocked: false, attemptsLeft: LOGIN_MAX_ATTEMPTS - count };
  }
  level = Math.min(level + 1, LOGIN_LOCK_RESET_LEVEL);
  const lockedUntil = level < LOGIN_LOCK_RESET_LEVEL ? isoAfterMinutes(LOGIN_LOCK_MINUTES[level - 1]) : null;
  return { failed_login_count: 0, lockout_level: level, locked_until: lockedUntil, justLocked: true, attemptsLeft: 0 };
}

function saveLoginState(db, userId, next) {
  db.prepare("UPDATE users SET failed_login_count = ?, lockout_level = ?, locked_until = ? WHERE id = ?")
    .run(next.failed_login_count, next.lockout_level, next.locked_until, userId);
}

function clearLoginLock(db, userId) {
  db.prepare("UPDATE users SET failed_login_count = 0, lockout_level = 0, locked_until = NULL WHERE id = ?").run(userId);
}

function describeLock(row) {
  const status = getLockStatus(row);
  if (!status.locked) return "";
  return status.needsReset ? "Locked: password reset needed" : `Locked for ${status.minutes} min`;
}

function sendLockNotice(user, next, ip) {
  if (!isMailConfigured() || !getUserEmail(user)) return;
  const what = next.lockout_level >= LOGIN_LOCK_RESET_LEVEL
    ? "It stays locked until the password is reset."
    : `It is locked until ${next.locked_until} UTC (${LOGIN_LOCK_MINUTES[next.lockout_level - 1]} minutes).`;
  const resetLine = isPasswordResetEnabled() ? `To set a new password, open ${PUBLIC_BASE_URL}/forgot-password` : "Ask a CA Management manager if you need help.";
  sendMail({
    to: getUserEmail(user),
    subject: "CA Management: account locked after failed logins",
    text: `Hello ${user.username},\n\nYour CA Management account was locked after ${LOGIN_MAX_ATTEMPTS} wrong passwords in a row (last attempt from ${ip || "unknown address"}). ${what}\n\n${resetLine}\n\nIf these attempts were not you, tell a CA Management manager.`,
  }).catch((err) => console.error(`Lock notice to user ${user.id} failed: ${err.message}`));
}

app.use(withFlash);
app.use(attachUser);
app.use((req, res, next) => {
  if (mustUpdateJiraCredentials(req) && req.path !== "/jira-token" && req.path !== "/logout" && !req.path.startsWith("/static/")) {
    res.redirect(makeFlashRedirect("/jira-token", "Update your JIRA credentials to continue."));
    return;
  }
  next();
});

app.get("/", (req, res) => {
  res.redirect(req.user ? "/dashboard" : "/login");
});

app.get("/login", (req, res) => {
  res.render("login", { title: "Login", error: "" });
});

app.post("/login", async (req, res) => {
  const email = (req.body.email || "").trim().toLowerCase();
  const db = getDb();
  const user = email ? db.prepare("SELECT * FROM users WHERE LOWER(username) = ? OR LOWER(jira_email) = ?").get(email, email) : null;
  const ip = getClientIp(req);
  if (!user) {
    db.close();
    const state = unknownLoginState.get(email) || {};
    const status = getLockStatus(state);
    if (status.locked) {
      res.status(429).render("login", { title: "Login", error: lockMessage(status) });
      return;
    }
    const next = registerFailedLogin(state);
    if (unknownLoginState.size > 10000) unknownLoginState.clear();
    unknownLoginState.set(email, next);
    res.status(next.justLocked ? 429 : 401).render("login", {
      title: "Login",
      error: next.justLocked ? lockMessage(getLockStatus(next)) : `Invalid email or password. ${next.attemptsLeft} attempt${next.attemptsLeft === 1 ? "" : "s"} left before the account is locked.`,
    });
    return;
  }
  const lockStatus = getLockStatus(user);
  if (lockStatus.locked) {
    db.close();
    res.status(429).render("login", { title: "Login", error: lockMessage(lockStatus) });
    return;
  }
  if (hashPassword(req.body.password || "", user.password_salt) !== user.password_hash) {
    const next = registerFailedLogin(user);
    saveLoginState(db, user.id, next);
    db.close();
    if (next.justLocked) {
      console.log(`User ${user.id} locked (level ${next.lockout_level}) after failed logins from ${ip}`);
      sendLockNotice(user, next, ip);
    }
    res.status(next.justLocked ? 429 : 401).render("login", {
      title: "Login",
      error: next.justLocked ? lockMessage(getLockStatus(next)) : `Invalid email or password. ${next.attemptsLeft} attempt${next.attemptsLeft === 1 ? "" : "s"} left before the account is locked.`,
    });
    return;
  }
  clearLoginLock(db, user.id);
  db.close();

  try {
    const jiraCredentialsAreValid = await validateJiraCredentials(user);
    if (!jiraCredentialsAreValid) {
      setSession(res, user);
      setJiraUpdateRequired(res, user);
      res.redirect(makeFlashRedirect("/jira-token", "Your JIRA credentials are invalid. Update them to continue."));
      return;
    }
  } catch (error) {
    res.status(503).render("login", { title: "Login", error: error.message });
    return;
  }
  setSession(res, user);
  clearJiraUpdateRequired(res);
  res.redirect("/dashboard");
});

app.post("/logout", (req, res) => {
  clearSession(res);
  clearJiraUpdateRequired(res);
  res.redirect("/login");
});

const FORGOT_PASSWORD_DONE = "If that email belongs to an account, a reset link has been sent. Check your inbox and spam folder.";

app.get("/forgot-password", (req, res) => {
  res.render("forgot_password", { title: "Forgot password", error: "", enabled: isPasswordResetEnabled() });
});

app.post("/forgot-password", async (req, res) => {
  if (!isPasswordResetEnabled()) {
    res.status(503).render("forgot_password", { title: "Forgot password", error: "", enabled: false });
    return;
  }
  const email = (req.body.email || "").trim().toLowerCase();
  const ip = getClientIp(req);
  if (!allowResetRequest(ip)) {
    res.status(429).render("forgot_password", { title: "Forgot password", error: "Too many reset requests. Try again in 15 minutes.", enabled: true });
    return;
  }
  // Same answer whether or not the account exists, so this page cannot be used to find accounts.
  const done = () => res.redirect(`/login?flash=${encodeURIComponent(FORGOT_PASSWORD_DONE)}`);
  if (!isValidEmail(email)) {
    done();
    return;
  }
  const db = getDb();
  const user = db.prepare("SELECT id, username, jira_email FROM users WHERE LOWER(username) = ? OR LOWER(jira_email) = ?").get(email, email);
  if (!user || !getUserEmail(user) || recentResetExists(db, user.id)) {
    db.close();
    done();
    return;
  }
  const link = createPasswordResetLink(db, user, null, ip);
  db.close();
  try {
    await sendPasswordResetEmail(user, link, null);
    console.log(`Password reset link sent to user ${user.id} (request from ${ip})`);
  } catch (error) {
    console.error(`Password reset e-mail to user ${user.id} failed: ${error.message}`);
  }
  done();
});

app.get("/reset-password", noReferrer, (req, res) => {
  const token = String(req.query.token || "");
  const db = getDb();
  const reset = getValidPasswordReset(db, token);
  db.close();
  if (!reset) {
    res.status(400).render("reset_password", { title: "Reset password", error: "This reset link is invalid, already used or expired. Ask for a new one.", token: "", account: null });
    return;
  }
  res.render("reset_password", { title: "Reset password", error: "", token, account: reset.username });
});

app.post("/reset-password", noReferrer, async (req, res) => {
  const token = String(req.body.token || "");
  const password = String(req.body.password || "");
  const db = getDb();
  const reset = getValidPasswordReset(db, token);
  if (!reset) {
    db.close();
    res.status(400).render("reset_password", { title: "Reset password", error: "This reset link is invalid, already used or expired. Ask for a new one.", token: "", account: null });
    return;
  }
  let error = "";
  if (password.length < PASSWORD_MIN_LENGTH) error = `Use at least ${PASSWORD_MIN_LENGTH} characters.`;
  else if (password !== String(req.body.confirm_password || "")) error = "Password confirmation does not match.";
  if (error) {
    db.close();
    res.status(400).render("reset_password", { title: "Reset password", error, token, account: reset.username });
    return;
  }
  const salt = crypto.randomBytes(16).toString("hex");
  const now = utcNow();
  db.exec("BEGIN");
  try {
    db.prepare("UPDATE users SET password_salt = ?, password_hash = ?, failed_login_count = 0, lockout_level = 0, locked_until = NULL WHERE id = ?").run(salt, hashPassword(password, salt), reset.user_id);
    db.prepare("UPDATE password_resets SET used_at = ? WHERE user_id = ? AND used_at IS NULL").run(now, reset.user_id);
    db.exec("COMMIT");
  } catch (err) {
    db.exec("ROLLBACK");
    db.close();
    throw err;
  }
  const user = db.prepare("SELECT id, username, jira_email FROM users WHERE id = ?").get(reset.user_id);
  db.close();
  console.log(`Password reset completed for user ${reset.user_id} from ${getClientIp(req)}`);
  clearSession(res);
  clearJiraUpdateRequired(res);
  if (user && getUserEmail(user)) {
    sendMail({
      to: getUserEmail(user),
      subject: "CA Management: your password was changed",
      text: `Hello ${user.username},\n\nThe password for your CA Management account was changed at ${now} UTC using a reset link. All other sessions were logged out.\n\nIf this was not you, tell a CA Management manager straight away.`,
    }).catch((err) => console.error(`Password-changed notice to user ${user.id} failed: ${err.message}`));
  }
  res.redirect("/login?flash=Password+updated.+Log+in+with+your+new+password.");
});

app.get("/register", (req, res) => {
  res.render("register", { title: "Register", error: "", values: {} });
});

app.post("/register", (req, res) => {
  const jiraEmail = (req.body.jira_email || "").trim().toLowerCase();
  const values = { jira_email: jiraEmail };
  const jiraApiToken = (req.body.jira_api_token || "").trim();
  const sshPublicKey = (req.body.ssh_public_key || "").trim();
  const sshKeyName = (req.body.ssh_key_name || "").trim();
  if (!req.body.password || !jiraEmail || !jiraApiToken || !sshPublicKey) {
    values.jira_email = jiraEmail;
    values.ssh_public_key = sshPublicKey;
    values.ssh_key_name = sshKeyName;
    res.status(400).render("register", { title: "Register", error: "Email, password, JIRA API token, and one SSH public key are required.", values });
    return;
  }
  if (!isValidEmail(jiraEmail)) {
    values.ssh_public_key = sshPublicKey;
    values.ssh_key_name = sshKeyName;
    res.status(400).render("register", { title: "Register", error: "Please enter a valid email address.", values });
    return;
  }
  if (req.body.password !== req.body.confirm_password) {
    values.jira_email = jiraEmail;
    values.ssh_public_key = sshPublicKey;
    values.ssh_key_name = sshKeyName;
    res.status(400).render("register", { title: "Register", error: "Password confirmation does not match.", values });
    return;
  }
  if (!isValidSshPublicKey(sshPublicKey)) {
    values.jira_email = jiraEmail;
    values.ssh_public_key = sshPublicKey;
    values.ssh_key_name = sshKeyName;
    res.status(400).render("register", { title: "Register", error: "Please provide a valid SSH public key.", values });
    return;
  }
  const db = getDb();
  const existing = db.prepare("SELECT id FROM users WHERE LOWER(username) = ? OR LOWER(jira_email) = ?").get(jiraEmail, jiraEmail);
  if (existing) {
    db.close();
    values.jira_email = jiraEmail;
    values.ssh_public_key = sshPublicKey;
    values.ssh_key_name = sshKeyName;
    res.status(400).render("register", { title: "Register", error: "Email is already registered.", values });
    return;
  }
  const userCount = db.prepare("SELECT COUNT(*) AS count FROM users").get().count || 0;
  const role = userCount === 0 ? "manager" : "user";
  seedUser(db, jiraEmail, req.body.password, role, jiraEmail, jiraApiToken);
  const user = db.prepare("SELECT id FROM users WHERE username = ?").get(jiraEmail);
  createUserSshKey(db, user.id, sshKeyName || "Primary SSH Key", sshPublicKey, true);
  db.close();
  if (role === "manager") {
    setEmptyUsersFlag(false);
    res.redirect("/login?flash=First+account+created+as+manager.");
    return;
  }
  res.redirect("/login");
});

app.get("/ssh-keys", requireAuth, (req, res) => {
  const db = getDb();
  const keys = getUserSshKeys(db, req.user.id);
  db.close();
  res.render("ssh_keys", {
    title: "SSH Keys",
    error: "",
    values: {},
    keys,
  });
});

app.post("/ssh-keys", requireAuth, (req, res) => {
  const values = {
    name: (req.body.name || "").trim(),
    ssh_public_key: (req.body.ssh_public_key || "").trim(),
    make_default: req.body.make_default === "1",
  };
  const db = getDb();
  const keys = getUserSshKeys(db, req.user.id);
  const renderError = (message) => {
    db.close();
    res.status(400).render("ssh_keys", {
      title: "SSH Keys",
      error: message,
      values,
      keys,
    });
  };
  if (!values.ssh_public_key) return renderError("SSH public key is required.");
  if (!isValidSshPublicKey(values.ssh_public_key)) return renderError("Please provide a valid SSH public key.");
  const duplicate = db.prepare("SELECT id FROM user_ssh_keys WHERE user_id = ? AND ssh_public_key = ?").get(req.user.id, values.ssh_public_key);
  if (duplicate) return renderError("That SSH public key is already saved on your account.");
  createUserSshKey(db, req.user.id, values.name || deriveSshKeyName(values.ssh_public_key, `SSH Key ${keys.length + 1}`), values.ssh_public_key, values.make_default);
  db.close();
  res.redirect("/ssh-keys?flash=SSH+key+saved.");
});

app.post("/ssh-keys/:id/default", requireAuth, (req, res) => {
  const keyId = Number(req.params.id);
  if (!Number.isInteger(keyId)) {
    res.status(404).render("error", { title: "Not Found", message: "SSH key not found." });
    return;
  }
  const db = getDb();
  const key = db.prepare("SELECT id FROM user_ssh_keys WHERE id = ? AND user_id = ?").get(keyId, req.user.id);
  if (!key) {
    db.close();
    res.status(404).render("error", { title: "Not Found", message: "SSH key not found." });
    return;
  }
  db.prepare("UPDATE user_ssh_keys SET is_default = 0 WHERE user_id = ?").run(req.user.id);
  db.prepare("UPDATE user_ssh_keys SET is_default = 1 WHERE id = ?").run(keyId);
  db.close();
  res.redirect("/ssh-keys?flash=Default+SSH+key+updated.");
});

app.get("/jira-token", requireAuth, (req, res) => {
  const db = getDb();
  const row = db.prepare("SELECT jira_email, jira_api_token FROM users WHERE id = ?").get(req.user.id);
  db.close();
  const token = row?.jira_api_token || "";
  res.render("jira_token", {
    title: "JIRA API Token",
    error: "",
    values: { jira_email: row?.jira_email || "" },
    hasToken: !!token,
    tokenPreview: maskToken(token),
  });
});

app.post("/jira-token", requireAuth, async (req, res) => {
  const jiraEmail = (req.body.jira_email || "").trim().toLowerCase();
  const jiraApiToken = (req.body.jira_api_token || "").trim();
  if (!jiraEmail || !jiraApiToken) {
    const db = getDb();
    const row = db.prepare("SELECT jira_email, jira_api_token FROM users WHERE id = ?").get(req.user.id);
    db.close();
    const token = row?.jira_api_token || "";
    res.status(400).render("jira_token", {
      title: "JIRA API Token",
      error: "JIRA email and API token are required.",
      values: { jira_email: jiraEmail || row?.jira_email || "" },
      hasToken: !!token,
      tokenPreview: maskToken(token),
    });
    return;
  }
  if (!isValidEmail(jiraEmail)) {
    const db = getDb();
    const row = db.prepare("SELECT jira_api_token FROM users WHERE id = ?").get(req.user.id);
    db.close();
    const token = row?.jira_api_token || "";
    res.status(400).render("jira_token", {
      title: "JIRA API Token",
      error: "Please enter a valid email address.",
      values: { jira_email: jiraEmail },
      hasToken: !!token,
      tokenPreview: maskToken(token),
    });
    return;
  }

  try {
    const jiraCredentialsAreValid = await validateJiraCredentials({ jira_email: jiraEmail, jira_api_token: jiraApiToken });
    if (!jiraCredentialsAreValid) {
      const db = getDb();
      const row = db.prepare("SELECT jira_api_token FROM users WHERE id = ?").get(req.user.id);
      db.close();
      const token = row?.jira_api_token || "";
      res.status(400).render("jira_token", {
        title: "JIRA API Token",
        error: "JIRA rejected that email or API token. Enter valid credentials to continue.",
        values: { jira_email: jiraEmail },
        hasToken: !!token,
        tokenPreview: maskToken(token),
      });
      return;
    }
  } catch (error) {
    const db = getDb();
    const row = db.prepare("SELECT jira_api_token FROM users WHERE id = ?").get(req.user.id);
    db.close();
    const token = row?.jira_api_token || "";
    res.status(503).render("jira_token", {
      title: "JIRA API Token",
      error: error.message,
      values: { jira_email: jiraEmail },
      hasToken: !!token,
      tokenPreview: maskToken(token),
    });
    return;
  }

  const db = getDb();
  const duplicate = db.prepare("SELECT id FROM users WHERE id != ? AND (LOWER(username) = ? OR LOWER(jira_email) = ?)").get(req.user.id, jiraEmail, jiraEmail);
  if (duplicate) {
    const row = db.prepare("SELECT jira_api_token FROM users WHERE id = ?").get(req.user.id);
    db.close();
    const token = row?.jira_api_token || "";
    res.status(400).render("jira_token", {
      title: "JIRA API Token",
      error: "That email is already used by another account.",
      values: { jira_email: jiraEmail },
      hasToken: !!token,
      tokenPreview: maskToken(token),
    });
    return;
  }
  db.prepare("UPDATE users SET username = ?, jira_email = ?, jira_api_token = ? WHERE id = ?").run(jiraEmail, jiraEmail, jiraApiToken, req.user.id);
  db.close();
  clearJiraUpdateRequired(res);
  res.redirect("/jira-token?flash=JIRA%20API%20token%20updated.");
});

app.get("/preferences", requireAuth, (req, res) => {
  const db = getDb();
  const account = db.prepare("SELECT default_timezone FROM users WHERE id = ?").get(req.user.id);
  db.close();
  res.render("preferences", {
    title: "Preferences",
    error: "",
    values: { default_timezone: normalizeTimezonePreference(account?.default_timezone) },
    timezoneOptions: getTimezoneOptions(),
  });
});

app.post("/preferences", requireAuth, (req, res) => {
  const defaultTimezone = (req.body.default_timezone || "").trim();
  if (!isValidTimezone(defaultTimezone)) {
    res.status(400).render("preferences", {
      title: "Preferences",
      error: "Please choose a valid timezone.",
      values: { default_timezone: defaultTimezone },
      timezoneOptions: getTimezoneOptions(),
    });
    return;
  }
  const db = getDb();
  db.prepare("UPDATE users SET default_timezone = ? WHERE id = ?").run(defaultTimezone, req.user.id);
  db.close();
  res.redirect(makeFlashRedirect("/preferences", "Default timezone updated."));
});

app.get("/dashboard", requireAuth, (req, res) => {
  const db = getDb();
  if (req.user.role === "manager") {
    const metrics = db.prepare(`
      SELECT
        COUNT(*) AS total_requests,
        SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) AS pending_requests,
        SUM(CASE WHEN status = 'approved' THEN 1 ELSE 0 END) AS approved_requests,
        SUM(CASE WHEN emergency_request = 1 THEN 1 ELSE 0 END) AS emergency_requests,
        SUM(CASE WHEN status = 'approved' AND valid_from <= ? AND valid_until > ? THEN 1 ELSE 0 END) AS active_certificates,
        SUM(CASE WHEN manager_id = ? AND status = 'approved' THEN 1 ELSE 0 END) AS approved_by_me
      FROM certificate_requests
    `).get(utcNow(), utcNow(), req.user.id);
    const pendingRequests = db.prepare(`
      SELECT r.id, c.name AS customer_name, c.code AS customer_code, r.request_type, r.certificate_principal, r.status, r.purpose, r.created_at,
             r.signed_certificate, r.timezone, r.validity_days, r.emergency_request, r.approved_at, r.valid_from, r.valid_until, u.username AS requester_name, COALESCE(r.manager_note, '') AS manager_note
      FROM certificate_requests r
      JOIN users u ON u.id = r.requester_id
      JOIN customers c ON c.id = r.customer_id
      WHERE r.status = 'pending'
      ORDER BY r.created_at ASC
    `).all();
    const pendingCustomerRequests = db.prepare(`
      SELECT cr.id, cr.requested_name, cr.requested_code, cr.requested_timezone, cr.status, cr.purpose, cr.created_at,
             COALESCE(cr.manager_note, '') AS manager_note, u.username AS requester_name, '' AS ca_public_key
      FROM customer_requests cr
      JOIN users u ON u.id = cr.requester_id
      WHERE cr.status = 'pending'
      ORDER BY cr.created_at ASC
    `).all();
    const customers = db.prepare(`
      SELECT id, name, code, timezone, ca_key_path, ca_public_key,
             root_password, opanga_password, opanga_operator_password, created_at
      FROM customers
      ORDER BY name
    `).all();
    const recentRequests = db.prepare(`
      SELECT r.id, c.name AS customer_name, c.code AS customer_code, r.request_type, r.certificate_principal, r.status, r.purpose, r.created_at,
             r.signed_certificate, r.timezone, r.validity_days, r.emergency_request, r.approved_at, r.valid_from, r.valid_until, u.username AS requester_name, COALESCE(r.manager_note, '') AS manager_note
      FROM certificate_requests r
      JOIN users u ON u.id = r.requester_id
      JOIN customers c ON c.id = r.customer_id
      ORDER BY r.created_at DESC
      LIMIT 20
    `).all();
    const emergencyNotifications = db.prepare(`
      SELECT r.id, c.name AS customer_name, c.code AS customer_code, r.request_type, r.certificate_principal, r.status, r.purpose, r.created_at,
             r.signed_certificate, r.timezone, r.validity_days, r.emergency_request, r.approved_at, r.valid_from, r.valid_until, u.username AS requester_name,
             COALESCE(r.manager_note, '') AS manager_note
      FROM certificate_requests r
      JOIN users u ON u.id = r.requester_id
      JOIN customers c ON c.id = r.customer_id
      WHERE r.emergency_request = 1
      ORDER BY r.created_at DESC
      LIMIT 20
    `).all();
    const recentCustomerRequests = db.prepare(`
      SELECT cr.id, cr.requested_name, cr.requested_code, cr.requested_timezone, cr.status, cr.purpose, cr.created_at, cr.customer_id,
             COALESCE(cr.manager_note, '') AS manager_note, u.username AS requester_name,
             COALESCE(c.ca_public_key, '') AS ca_public_key,
             COALESCE(c.root_password, '') AS root_password,
             COALESCE(c.opanga_password, '') AS opanga_password,
             COALESCE(c.opanga_operator_password, '') AS opanga_operator_password
      FROM customer_requests cr
      JOIN users u ON u.id = cr.requester_id
      LEFT JOIN customers c ON c.id = cr.customer_id
      ORDER BY cr.created_at DESC
      LIMIT 20
    `).all();
    const users = db.prepare(`
      SELECT id, username, role, jira_email, created_at
      FROM users
      ORDER BY CASE WHEN role = 'manager' THEN 0 ELSE 1 END, username COLLATE NOCASE ASC
      LIMIT 12
    `).all();
    db.close();
    res.render("manager_dashboard", {
      title: "Manager Dashboard",
      metrics: {
        total: metricValue(metrics.total_requests),
        pending: metricValue(metrics.pending_requests),
        approved: metricValue(metrics.approved_requests),
        emergency: metricValue(metrics.emergency_requests),
        active: metricValue(metrics.active_certificates),
        approvedByMe: metricValue(metrics.approved_by_me),
      },
      pendingRequests: decorateCertificateRows(pendingRequests),
      emergencyNotifications: decorateCertificateRows(emergencyNotifications),
      pendingCustomerRequests,
      customers,
      users,
      recentRequests: decorateCertificateRows(recentRequests),
      recentCustomerRequests,
      principalOptions: getPrincipalOptions(),
      opangaValidityOptions: getOpangaValidityOptions(),
      operatorValidityOptions: getOperatorValidityOptions(),
    });
    return;
  }

  const metrics = db.prepare(`
    SELECT
      COUNT(*) AS total_requests,
      SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) AS pending_requests,
      SUM(CASE WHEN status = 'approved' THEN 1 ELSE 0 END) AS approved_requests,
      SUM(CASE WHEN status = 'approved' AND valid_from <= ? AND valid_until > ? THEN 1 ELSE 0 END) AS active_certificates
    FROM certificate_requests
    WHERE requester_id = ?
  `).get(utcNow(), utcNow(), req.user.id);
  const requests = db.prepare(`
    SELECT r.id, c.name AS customer_name, c.code AS customer_code, r.request_type, r.certificate_principal,
           r.status, r.purpose, r.created_at, r.signed_certificate, r.timezone, r.validity_days, r.emergency_request, r.approved_at, r.valid_from, r.valid_until
    FROM certificate_requests r
    JOIN customers c ON c.id = r.customer_id
    WHERE r.requester_id = ?
    ORDER BY r.created_at DESC
  `).all(req.user.id);
    const customerRequests = db.prepare(`
    SELECT id, requested_name, requested_code, requested_timezone, status, purpose, created_at
    FROM customer_requests
    WHERE requester_id = ?
    ORDER BY created_at DESC
  `).all(req.user.id);
  db.close();
  res.render("user_dashboard", {
    title: "User Dashboard",
    metrics: {
      total: metricValue(metrics.total_requests),
      pending: metricValue(metrics.pending_requests),
      approved: metricValue(metrics.approved_requests),
      active: metricValue(metrics.active_certificates),
    },
    requests: decorateCertificateRows(requests),
    activeRequests: decorateCertificateRows(requests).filter((row) => row.active_now),
    customerRequests,
    principalOptions: getPrincipalOptions(),
    opangaValidityOptions: getOpangaValidityOptions(),
    operatorValidityOptions: getOperatorValidityOptions(),
    timezoneOptions: getTimezoneOptions(),
  });
});

app.get("/certificates/active", requireAuth, (req, res) => {
  const db = getDb();
  const rows = getPersonalCertificateRows(db, req.user).filter((row) => row.active_now);
  db.close();
  res.render("certificate_list", {
    title: "Active Certificates",
    heading: "Active Certificate",
    description: "Your SSH certificates that are currently valid.",
    rows,
    managerView: false,
    showLoginManual: true,
    filters: null,
  });
});

app.get("/certificates/all", requireAuth, (req, res) => {
  const db = getDb();
  const rows = getPersonalCertificateRows(db, req.user);
  db.close();
  res.render("certificate_list", {
    title: "Certificate History",
    heading: "History Certificate",
    description: "Your certificate request history, including pending, expired, and approved records.",
    rows,
    managerView: false,
    showLoginManual: false,
    filters: null,
  });
});

const CERTIFICATE_VALIDITY_FILTERS = [
  { value: "all", label: "All certificates" },
  { value: "valid", label: "Valid now" },
  { value: "not-valid", label: "Not valid" },
  { value: "expired", label: "Expired" },
  { value: "scheduled", label: "Scheduled (not started)" },
  { value: "waiting", label: "Pending or rejected" },
];

function matchesValidityFilter(row, validity) {
  switch (validity) {
    case "valid": return row.certificate_state === "Valid";
    case "not-valid": return row.certificate_state !== "Valid";
    case "expired": return row.certificate_state === "Expired";
    case "scheduled": return row.certificate_state === "Scheduled";
    case "waiting": return row.certificate_state === "Waiting";
    default: return true;
  }
}

app.get("/certificates/company", requireManager, (req, res) => {
  const requester = String(req.query.requester || "").trim().toLowerCase();
  const customerId = String(req.query.customer || "").trim();
  const validityParam = String(req.query.validity || "").trim();
  // The page opens on certificates that are valid now; "all" shows everything.
  const validity = CERTIFICATE_VALIDITY_FILTERS.some((option) => option.value === validityParam) ? validityParam : "valid";
  const db = getDb();
  const requesters = db.prepare(`
    SELECT DISTINCT u.username
    FROM certificate_requests r
    JOIN users u ON u.id = r.requester_id
    ORDER BY u.username COLLATE NOCASE
  `).all();
  const customers = db.prepare(`
    SELECT DISTINCT c.id, c.name, c.code
    FROM certificate_requests r
    JOIN customers c ON c.id = r.customer_id
    ORDER BY c.name COLLATE NOCASE
  `).all();
  const rows = getCompanyCertificateRows(db, requester, customerId).filter((row) => matchesValidityFilter(row, validity));
  db.close();
  res.render("certificate_list", {
    title: "All Certificates",
    heading: "All Certificate",
    description: "Company-wide certificate requests for all users and customers.",
    rows,
    managerView: true,
    showLoginManual: false,
    filters: { requester, customerId, requesters, customers, validity, validityOptions: CERTIFICATE_VALIDITY_FILTERS },
  });
});

app.get("/certificates/active/manual/download", requireAuth, (req, res) => {
  const filename = `active-certificate-login-manual-${utcNow().slice(0, 10)}.txt`;
  res.setHeader("Content-Type", "text/plain; charset=utf-8");
  res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
  res.send(buildCertificateLoginManual());
});

app.get("/requests/new", requireAuth, (req, res) => {
  const db = getDb();
  const customers = db.prepare("SELECT id, name, code FROM customers ORDER BY name").all();
  const savedKeys = getUserSshKeys(db, req.user.id);
  const account = db.prepare("SELECT default_timezone FROM users WHERE id = ?").get(req.user.id);
  db.close();
  res.render("new_request", {
    title: "Create SSH Certificate Request",
    error: "",
    values: {
      certificate_principal: "opanga",
      valid_from_date: todayDateInput(),
      validity_days: 3,
      operator_validity_days: 90,
      timezone: normalizeTimezonePreference(account?.default_timezone),
      emergency_request: false,
      ssh_key_source: savedKeys.length ? "saved" : "new",
      saved_ssh_key_id: savedKeys.find((row) => row.is_default)?.id || savedKeys[0]?.id || "",
      save_new_ssh_key: false,
    },
    customers,
    savedKeys,
    principalOptions: getPrincipalOptions(),
    opangaValidityOptions: getOpangaValidityOptions(),
    operatorValidityOptions: getOperatorValidityOptions(),
    timezoneOptions: getTimezoneOptions(),
  });
});

app.post("/requests/new", requireAuth, (req, res) => {
  const values = {
    customer_id: (req.body.customer_id || "").trim(),
    certificate_principal: (req.body.certificate_principal || "").trim(),
    purpose: (req.body.purpose || "").trim(),
    ssh_key_source: (req.body.ssh_key_source || "").trim(),
    saved_ssh_key_id: (req.body.saved_ssh_key_id || "").trim(),
    ssh_public_key: (req.body.ssh_public_key || "").trim(),
    ssh_key_name: (req.body.ssh_key_name || "").trim(),
    save_new_ssh_key: req.body.save_new_ssh_key === "1",
    valid_from_date: (req.body.valid_from_date || "").trim(),
    validity_days: Number(req.body.validity_days || 0),
    operator_validity_days: Number(req.body.operator_validity_days || 0),
    timezone: (req.body.timezone || "").trim(),
    emergency_request: req.body.emergency_request === "1",
  };
  const db = getDb();
  const customers = db.prepare("SELECT id, name, code FROM customers ORDER BY name").all();
  const savedKeys = getUserSshKeys(db, req.user.id);
  const renderError = (message) => {
    db.close();
    res.status(400).render("new_request", {
      title: "Create SSH Certificate Request",
      error: message,
      values,
      customers,
      savedKeys,
      principalOptions: getPrincipalOptions(),
      opangaValidityOptions: getOpangaValidityOptions(),
      operatorValidityOptions: getOperatorValidityOptions(),
      timezoneOptions: getTimezoneOptions(),
    });
  };
  if (!values.customer_id || !values.purpose) return renderError("Customer and purpose are required.");
  if (!isValidPrincipal(values.certificate_principal)) return renderError("Please choose a valid SSH principal.");
  if (!isValidTimezone(values.timezone)) return renderError("Please choose a valid timezone.");
  if (!values.valid_from_date) return renderError("Please choose a validity start date.");
  if (!/^\d{4}-\d{2}-\d{2}$/.test(values.valid_from_date)) return renderError("Please choose a valid start date.");
  if (values.certificate_principal === "opanga") {
    if (!isValidOpangaValidity(values.validity_days)) {
      return renderError("For opanga, choose 3 days, 7 days, or 14 days.");
    }
  } else {
    values.validity_days = values.operator_validity_days;
    if (!isValidOperatorValidity(values.validity_days)) {
      return renderError("For opanga_operator, choose 3 months, 6 months, or 12 months.");
    }
  }

  const customer = db.prepare("SELECT id FROM customers WHERE id = ?").get(values.customer_id);
  if (!customer) return renderError("Please choose a valid customer.");
  let sshPublicKey = "";
  if (values.ssh_key_source === "saved") {
    const savedKey = db.prepare(`
      SELECT id, ssh_public_key
      FROM user_ssh_keys
      WHERE id = ? AND user_id = ?
    `).get(values.saved_ssh_key_id, req.user.id);
    if (!savedKey) return renderError("Please choose one of your saved SSH keys.");
    sshPublicKey = savedKey.ssh_public_key;
  } else if (values.ssh_key_source === "new") {
    if (!values.ssh_public_key) return renderError("Please provide an SSH public key.");
    if (!isValidSshPublicKey(values.ssh_public_key)) return renderError("Please submit a valid SSH public key.");
    sshPublicKey = values.ssh_public_key;
    if (values.save_new_ssh_key) {
      const duplicate = db.prepare("SELECT id FROM user_ssh_keys WHERE user_id = ? AND ssh_public_key = ?").get(req.user.id, sshPublicKey);
      if (!duplicate) {
        createUserSshKey(db, req.user.id, values.ssh_key_name || deriveSshKeyName(sshPublicKey, `SSH Key ${savedKeys.length + 1}`), sshPublicKey, savedKeys.length === 0);
      }
    }
  } else {
    return renderError("Please choose whether to use a saved SSH key or provide a new one.");
  }

  const now = utcNow();
  const validFrom = dateInputToIso(values.valid_from_date);
  const validUntil = addDaysIso(validFrom, values.validity_days);
  const requestType = "customer_access";
  if (req.user.role === "manager") {
    const insert = db.prepare(`
      INSERT INTO certificate_requests (
        requester_id, customer_id, request_type, certificate_principal, ssh_public_key, purpose,
        timezone, validity_days, emergency_request, emergency_notified_at, approved_at, valid_from, valid_until, status, manager_id, manager_note, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'approved', ?, ?, ?, ?)
    `).run(req.user.id, customer.id, requestType, values.certificate_principal, sshPublicKey, values.purpose, values.timezone, values.validity_days, toBooleanFlag(values.emergency_request), values.emergency_request ? now : null, now, validFrom, validUntil, req.user.id, values.emergency_request ? "Manager emergency request auto-approved" : "Auto-approved by manager", now, now);
    const requestRow = db.prepare(`
      SELECT r.*, c.ca_key_path
      FROM certificate_requests r
      JOIN customers c ON c.id = r.customer_id
      WHERE r.id = ?
    `).get(insert.lastInsertRowid);
    const { certificate, serialNumber } = issueCertificate(requestRow, values.certificate_principal);
    db.prepare(`
      UPDATE certificate_requests
      SET signed_certificate = ?, serial_number = ?, updated_at = ?
      WHERE id = ?
    `).run(certificate, serialNumber, utcNow(), insert.lastInsertRowid);
    db.close();
    res.redirect("/dashboard?flash=Manager+request+created,+approved,+and+signed.");
    return;
  }

  if (values.emergency_request) {
    const insert = db.prepare(`
      INSERT INTO certificate_requests (
        requester_id, customer_id, request_type, certificate_principal, ssh_public_key, purpose,
        timezone, validity_days, emergency_request, emergency_notified_at, approved_at, valid_from, valid_until, status, manager_note, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, 'approved', ?, ?, ?)
    `).run(
      req.user.id,
      customer.id,
      requestType,
      values.certificate_principal,
      sshPublicKey,
      values.purpose,
      values.timezone,
      values.validity_days,
      now,
      now,
      validFrom,
      validUntil,
      "Emergency auto-approved; manager notified",
      now,
      now
    );
    const requestRow = db.prepare(`
      SELECT r.*, c.ca_key_path
      FROM certificate_requests r
      JOIN customers c ON c.id = r.customer_id
      WHERE r.id = ?
    `).get(insert.lastInsertRowid);
    const { certificate, serialNumber } = issueCertificate(requestRow, values.certificate_principal);
    db.prepare(`
      UPDATE certificate_requests
      SET signed_certificate = ?, serial_number = ?, updated_at = ?
      WHERE id = ?
    `).run(certificate, serialNumber, utcNow(), insert.lastInsertRowid);
    db.close();
    res.redirect("/dashboard?flash=Emergency+request+auto-approved+and+manager+notified.");
    return;
  }

  db.prepare(`
    INSERT INTO certificate_requests (
      requester_id, customer_id, request_type, certificate_principal, ssh_public_key, purpose,
      timezone, validity_days, emergency_request, valid_from, valid_until, status, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, 'pending', ?, ?)
  `).run(req.user.id, customer.id, requestType, values.certificate_principal, sshPublicKey, values.purpose, values.timezone, values.validity_days, validFrom, validUntil, now, now);
  db.close();
  res.redirect("/dashboard?flash=Request+submitted+for+manager+approval.");
});

app.get("/customers", requireAuth, async (req, res) => {
  const selectedStatus = (req.query.status || "").trim();
  const searchQuery = (req.query.q || "").trim();
  const db = getDb();
  let jiraCustomers = [];
  let jiraError = "";
  try {
    const generatedByKey = getGeneratedCustomersByJiraKey(db);
    jiraCustomers = attachGeneratedCustomerState(await fetchJiraCustomersForUser(db, req.user.id), generatedByKey);
    syncGeneratedCustomerState(db, jiraCustomers);
  } catch (error) {
    jiraError = error.message;
  }
  db.close();
  const statusOptions = [...new Set(jiraCustomers.map((customer) => customer.status))].sort();
  res.render("customer_nested", {
    title: "Customer List",
    heading: "Customer List",
    description: "Customers are loaded from JIRA in nested groups. CA generation and downloads are handled locally.",
    nestedCustomers: buildNestedJiraCustomers(jiraCustomers, selectedStatus, searchQuery),
    statusOptions,
    selectedStatus,
    searchQuery,
    jiraError,
    managerView: req.user.role === "manager",
  });
});

app.get("/customers/nested", requireAuth, (req, res) => {
  const query = new URLSearchParams(req.query).toString();
  res.redirect(query ? `/customers?${query}` : "/customers");
});

app.get("/customers/manage", requireAuth, (req, res) => {
  res.redirect("/customers");
});

app.get("/customers/request", requireAuth, (req, res) => {
  res.redirect("/customers");
});

app.post("/customers/manage", requireAuth, (req, res) => {
  res.redirect(303, "/customers");
});

app.post("/customers/request", requireAuth, (req, res) => {
  res.redirect(303, "/customers");
});

app.post("/customers/:issueKey/generate-ca", requireAuth, async (req, res) => {
  const issueKey = String(req.params.issueKey || "").trim().toUpperCase();
  if (!/^OPG-\d+$/.test(issueKey)) {
    res.status(404).render("error", { title: "Not Found", message: "JIRA customer was not found." });
    return;
  }

  const db = getDb();
  try {
    const jiraCustomer = (await fetchJiraCustomersForUser(db, req.user.id)).find((customer) => customer.key === issueKey);
    if (!jiraCustomer) {
      db.close();
      res.redirect(makeFlashRedirect("/customers", `JIRA issue ${issueKey} was not found.`));
      return;
    }

    const existing = db.prepare("SELECT id FROM customers WHERE jira_issue_key = ? OR code = ?").get(jiraCustomer.key, jiraCustomer.code);
    if (existing) {
      db.prepare("UPDATE customers SET name = ?, jira_status = ? WHERE id = ?").run(jiraCustomer.name, jiraCustomer.status, existing.id);
      db.close();
      res.redirect(makeFlashRedirect("/customers", `CA already exists for ${jiraCustomer.key}.`));
      return;
    }

    seedCustomer(db, jiraCustomer.name, jiraCustomer.code, {
      jiraIssueKey: jiraCustomer.key,
      jiraStatus: jiraCustomer.status,
    });
    db.close();
    res.redirect(makeFlashRedirect("/customers", `CA generated for ${jiraCustomer.key}.`));
  } catch (error) {
    db.close();
    res.redirect(makeFlashRedirect("/customers", error.message));
  }
});

app.get("/manager/requests", requireManager, (req, res) => {
  const db = getDb();
  const pendingRequests = db.prepare(`
      SELECT r.id, c.name AS customer_name, c.code AS customer_code, r.request_type, r.certificate_principal, r.status, r.purpose, r.created_at,
           r.signed_certificate, r.timezone, r.validity_days, r.emergency_request, r.approved_at, r.valid_from, r.valid_until, u.username AS requester_name, COALESCE(r.manager_note, '') AS manager_note
    FROM certificate_requests r
    JOIN users u ON u.id = r.requester_id
    JOIN customers c ON c.id = r.customer_id
    WHERE r.status = 'pending'
    ORDER BY r.created_at ASC
  `).all();
  const pendingCustomerRequests = db.prepare(`
    SELECT cr.id, cr.requested_name, cr.requested_code, cr.requested_timezone, cr.status, cr.purpose, cr.created_at,
           COALESCE(cr.manager_note, '') AS manager_note, u.username AS requester_name, '' AS ca_public_key
    FROM customer_requests cr
    JOIN users u ON u.id = cr.requester_id
    WHERE cr.status = 'pending'
    ORDER BY cr.created_at ASC
  `).all();
  db.close();
  res.render("manager_requests", {
    title: "Pending Approvals",
    pendingRequests: decorateCertificateRows(pendingRequests),
    pendingCustomerRequests,
  });
});

app.get("/manager/history", requireManager, (req, res) => {
  const db = getDb();
  const requests = db.prepare(`
    SELECT r.id, c.name AS customer_name, c.code AS customer_code, r.request_type, r.certificate_principal, r.status, r.purpose, r.created_at,
           r.signed_certificate, r.timezone, r.validity_days, r.emergency_request, r.approved_at, r.valid_from, r.valid_until, u.username AS requester_name, COALESCE(r.manager_note, '') AS manager_note
    FROM certificate_requests r
    JOIN users u ON u.id = r.requester_id
    JOIN customers c ON c.id = r.customer_id
    ORDER BY r.created_at DESC
  `).all();
  const customerRequests = db.prepare(`
    SELECT cr.id, cr.requested_name, cr.requested_code, cr.requested_timezone, cr.status, cr.purpose, cr.created_at, cr.customer_id,
           COALESCE(cr.manager_note, '') AS manager_note, u.username AS requester_name,
           COALESCE(c.ca_public_key, '') AS ca_public_key,
           COALESCE(c.root_password, '') AS root_password,
           COALESCE(c.opanga_password, '') AS opanga_password,
           COALESCE(c.opanga_operator_password, '') AS opanga_operator_password
    FROM customer_requests cr
    JOIN users u ON u.id = cr.requester_id
    LEFT JOIN customers c ON c.id = cr.customer_id
    ORDER BY cr.created_at DESC
  `).all();
  db.close();
  res.render("manager_history", { title: "All History", requests: decorateCertificateRows(requests), customerRequests });
});

app.get("/manager/customer-ca-keys", requireManager, (req, res) => {
  const db = getDb();
  const customers = db.prepare(`
    SELECT id, name, code, timezone, ca_public_key,
           root_password, opanga_password, opanga_operator_password, created_at
    FROM customers
    ORDER BY name
  `).all();
  db.close();
  res.render("manager_customer_ca_keys", {
    title: "Customer SSH CA Keys",
    customers,
  });
});

app.get("/manager/customer-ca-keys/manual/download", requireManager, (req, res) => {
  const filename = `rocky-linux-customer-ssh-ca-manual-${utcNow().slice(0, 10)}.txt`;
  res.setHeader("Content-Type", "text/plain; charset=utf-8");
  res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
  res.send(buildRockyLinuxProvisioningManual());
});

app.get("/manager/users", requireManager, (req, res) => {
  const db = getDb();
  const users = db.prepare(`
    SELECT id, username, role, jira_email, created_at, failed_login_count, lockout_level, locked_until
    FROM users
    ORDER BY CASE WHEN role = 'manager' THEN 0 ELSE 1 END, username COLLATE NOCASE ASC
  `).all().map((row) => ({ ...row, lockLabel: describeLock(row) }));
  db.close();
  res.render("manager_users", {
    title: "User Roles",
    users,
    passwordResetEnabled: isPasswordResetEnabled(),
    passwordResetTtlMinutes: PASSWORD_RESET_TTL_MINUTES,
  });
});

app.post("/manager/users/:id/unlock", requireManager, (req, res) => {
  const userId = Number(req.params.id);
  const db = getDb();
  const user = Number.isInteger(userId) ? db.prepare("SELECT id, username FROM users WHERE id = ?").get(userId) : null;
  if (!user) {
    db.close();
    res.redirect(makeFlashRedirect("/manager/users", "User not found."));
    return;
  }
  clearLoginLock(db, user.id);
  db.close();
  console.log(`User ${user.id} unlocked by manager ${req.user.id}`);
  res.redirect(makeFlashRedirect("/manager/users", `${user.username} unlocked.`));
});

app.post("/manager/users/:id/send-reset", requireManager, async (req, res) => {
  const userId = Number(req.params.id);
  if (!isPasswordResetEnabled()) {
    res.redirect(makeFlashRedirect("/manager/users", "Password reset by e-mail is not configured on this server."));
    return;
  }
  const db = getDb();
  const user = Number.isInteger(userId) ? db.prepare("SELECT id, username, jira_email FROM users WHERE id = ?").get(userId) : null;
  if (!user || !getUserEmail(user)) {
    db.close();
    res.redirect(makeFlashRedirect("/manager/users", "User not found or has no valid e-mail address."));
    return;
  }
  const link = createPasswordResetLink(db, user, req.user.id, getClientIp(req));
  db.close();
  try {
    await sendPasswordResetEmail(user, link, req.user.username);
    console.log(`Password reset link for user ${user.id} sent by manager ${req.user.id}`);
    res.redirect(makeFlashRedirect("/manager/users", `Reset link sent to ${getUserEmail(user)}.`));
  } catch (error) {
    console.error(`Password reset e-mail to user ${user.id} failed: ${error.message}`);
    res.redirect(makeFlashRedirect("/manager/users", `Could not send the e-mail: ${error.message}`));
  }
});

app.post("/manager/users/:id/promote", requireManager, (req, res) => {
  const userId = Number(req.params.id);
  if (!Number.isInteger(userId)) {
    res.status(404).render("error", { title: "Not Found", message: "User not found." });
    return;
  }
  const db = getDb();
  const user = db.prepare("SELECT id, username, role FROM users WHERE id = ?").get(userId);
  if (!user) {
    db.close();
    res.status(404).render("error", { title: "Not Found", message: "User not found." });
    return;
  }
  if (user.role === "manager") {
    db.close();
    res.redirect("/manager/users?flash=User+is+already+a+manager.");
    return;
  }
  db.prepare("UPDATE users SET role = 'manager' WHERE id = ?").run(userId);
  db.close();
  res.redirect(`/manager/users?flash=${encodeURIComponent(`${user.username} promoted to manager.`)}`);
});

app.post("/manager/users/:id/demote", requireManager, (req, res) => {
  const userId = Number(req.params.id);
  if (!Number.isInteger(userId)) {
    res.status(404).render("error", { title: "Not Found", message: "User not found." });
    return;
  }
  if (userId === req.user.id) {
    res.redirect("/manager/users?flash=You+cannot+demote+your+own+account.");
    return;
  }

  const db = getDb();
  const user = db.prepare("SELECT id, username, role FROM users WHERE id = ?").get(userId);
  if (!user) {
    db.close();
    res.status(404).render("error", { title: "Not Found", message: "User not found." });
    return;
  }
  if (user.role !== "manager") {
    db.close();
    res.redirect("/manager/users?flash=Account+is+already+a+user.");
    return;
  }
  const managerCount = db.prepare("SELECT COUNT(*) AS count FROM users WHERE role = 'manager'").get().count;
  if (managerCount <= 1) {
    db.close();
    res.redirect("/manager/users?flash=The+last+manager+cannot+be+demoted.");
    return;
  }
  db.prepare("UPDATE users SET role = 'user' WHERE id = ?").run(userId);
  db.close();
  res.redirect(`/manager/users?flash=${encodeURIComponent(`${user.username} demoted to user.`)}`);
});

app.get("/manager/backup", requireManager, (req, res) => {
  res.render("manager_backup", {
    title: "Backup & Restore",
    error: "",
    values: { backup_payload: "" },
  });
});

app.get("/manager/backup/download", requireManager, (req, res) => {
  const payload = buildBackupPayload();
  const filename = `ca-management-backup-${utcNow().replace(/[:]/g, "-")}.json`;
  res.setHeader("Content-Type", "application/json");
  res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
  res.send(`${JSON.stringify(payload, null, 2)}\n`);
});

app.post("/manager/backup/restore", requireManager, (req, res) => {
  const backupPayload = (req.body.backup_payload || "").trim();
  if (!backupPayload) {
    res.status(400).render("manager_backup", {
      title: "Backup & Restore",
      error: "Paste a backup JSON payload to restore.",
      values: { backup_payload: "" },
    });
    return;
  }
  try {
    const result = restoreBackupPayload(JSON.parse(backupPayload));
    const message = `Backup restored: ${result.counts.users} users, ${result.counts.customers} customers, ${result.counts.certificate_requests} certificate requests. Previous data saved to ${path.basename(result.preRestorePath)}.`;
    res.redirect(makeFlashRedirect("/manager/backup", message));
  } catch (error) {
    res.status(400).render("manager_backup", {
      title: "Backup & Restore",
      error: error.message || "Backup restore failed.",
      values: { backup_payload: backupPayload },
    });
  }
});

app.get("/customers/:id/download", requireAuth, (req, res) => {
  const customerId = Number(req.params.id);
  if (!Number.isInteger(customerId)) {
    res.status(404).render("error", { title: "Not Found", message: "Customer not found." });
    return;
  }
  const db = getDb();
  const customer = db.prepare(`
    SELECT id, code, ca_key_path
    FROM customers
    WHERE id = ?
  `).get(customerId);
  db.close();
  if (!customer) {
    res.status(404).render("error", { title: "Not Found", message: "Customer not found." });
    return;
  }
  sendCustomerCaDownload(res, customer);
});

app.get("/manager/customers/:id/download", requireManager, (req, res) => {
  res.redirect(`/customers/${req.params.id}/download`);
});

app.get("/certificates/:id/download", requireAuth, (req, res) => {
  const certificateId = Number(req.params.id);
  if (!Number.isInteger(certificateId)) {
    res.status(404).render("error", { title: "Not Found", message: "Certificate not found." });
    return;
  }
  const db = getDb();
  const row = db.prepare(`
    SELECT r.id, c.code AS customer_code, c.name AS customer_name, r.certificate_principal, r.signed_certificate, r.valid_from, r.valid_until,
           u.username AS requester_name, r.requester_id
    FROM certificate_requests r
    JOIN customers c ON c.id = r.customer_id
    JOIN users u ON u.id = r.requester_id
    WHERE r.id = ?
  `).get(certificateId);
  db.close();
  if (!row || !row.signed_certificate) {
    res.status(404).render("error", { title: "Not Found", message: "Certificate not found." });
    return;
  }
  if (req.user.role !== "manager" && row.requester_id !== req.user.id) {
    res.status(403).render("error", { title: "Forbidden", message: "You do not have access to this certificate." });
    return;
  }
  res.setHeader("Content-Type", "application/octet-stream");
  res.setHeader("Content-Disposition", `attachment; filename="${buildCertificateFilename(row)}"`);
  res.send(`${row.signed_certificate}\n`);
});

app.post("/manager/requests/:id/:decision", requireManager, (req, res) => {
  const requestId = Number(req.params.id);
  const decision = req.params.decision;
  const managerNote = (req.body.manager_note || "").trim();
  if (!["approve", "reject"].includes(decision) || !Number.isInteger(requestId)) {
    res.status(404).render("error", { title: "Not Found", message: "Request not found." });
    return;
  }
  const db = getDb();
  const requestRow = db.prepare(`
    SELECT r.*, u.username AS requester_name, c.ca_key_path
    FROM certificate_requests r
    JOIN users u ON u.id = r.requester_id
    JOIN customers c ON c.id = r.customer_id
    WHERE r.id = ?
  `).get(requestId);
  if (!requestRow) {
    db.close();
    res.status(404).render("error", { title: "Not Found", message: "Request not found." });
    return;
  }
  if (requestRow.status !== "pending") {
    db.close();
    res.redirect("/manager/requests?flash=Request+was+already+processed.");
    return;
  }
  const now = utcNow();
  if (decision === "approve") {
    const { certificate, serialNumber } = issueCertificate(requestRow, requestRow.certificate_principal);
    db.prepare(`
      UPDATE certificate_requests
      SET status = 'approved', manager_id = ?, manager_note = ?, signed_certificate = ?, serial_number = ?, approved_at = ?, valid_until = ?, updated_at = ?
      WHERE id = ?
    `).run(req.user.id, managerNote || "Approved", certificate, serialNumber, now, addDaysIso(requestRow.valid_from || now, requestRow.validity_days), now, requestId);
    db.close();
    res.redirect(`/manager/requests?flash=Request+%23${requestId}+approved+and+signed.`);
    return;
  }
  db.prepare(`
    UPDATE certificate_requests
    SET status = 'rejected', manager_id = ?, manager_note = ?, updated_at = ?
    WHERE id = ?
  `).run(req.user.id, managerNote || "Rejected", now, requestId);
  db.close();
  res.redirect(`/manager/requests?flash=Request+%23${requestId}+rejected.`);
});

app.post("/manager/customers/:id/:decision", requireManager, (req, res) => {
  const requestId = Number(req.params.id);
  const decision = req.params.decision;
  const managerNote = (req.body.manager_note || "").trim();
  if (!["approve", "reject"].includes(decision) || !Number.isInteger(requestId)) {
    res.status(404).render("error", { title: "Not Found", message: "Customer request not found." });
    return;
  }
  const db = getDb();
  const requestRow = db.prepare(`
    SELECT *
    FROM customer_requests
    WHERE id = ?
  `).get(requestId);
  if (!requestRow) {
    db.close();
    res.status(404).render("error", { title: "Not Found", message: "Customer request not found." });
    return;
  }
  if (requestRow.status !== "pending") {
    db.close();
    res.redirect("/manager/requests?flash=Customer+request+was+already+processed.");
    return;
  }
  const now = utcNow();
    if (decision === "approve") {
    seedCustomer(db, requestRow.requested_name, requestRow.requested_code);
    db.prepare("UPDATE customers SET timezone = ? WHERE code = ?").run(requestRow.requested_timezone, requestRow.requested_code);
    const customer = db.prepare("SELECT id FROM customers WHERE code = ?").get(requestRow.requested_code);
    db.prepare(`
      UPDATE customer_requests
      SET status = 'approved', manager_id = ?, manager_note = ?, customer_id = ?, updated_at = ?
      WHERE id = ?
    `).run(req.user.id, managerNote || "Approved", customer.id, now, requestId);
    db.close();
    res.redirect(`/manager/requests?flash=Customer+request+%23${requestId}+approved.`);
    return;
  }
  db.prepare(`
    UPDATE customer_requests
    SET status = 'rejected', manager_id = ?, manager_note = ?, updated_at = ?
    WHERE id = ?
  `).run(req.user.id, managerNote || "Rejected", now, requestId);
  db.close();
  res.redirect(`/manager/requests?flash=Customer+request+%23${requestId}+rejected.`);
});

app.use((error, req, res, next) => {
  if (error && error.type === "entity.too.large") {
    if (req.path === "/manager/backup/restore") {
      res.status(413).render("manager_backup", {
        title: "Backup & Restore",
        error: "Backup payload is too large for the current form submission. Try again after restarting with the updated server or use a smaller backup.",
        values: { backup_payload: "" },
      });
      return;
    }
    res.status(413).render("error", { title: "Payload Too Large", message: "The submitted data was too large to process." });
    return;
  }
  next(error);
});

app.use((req, res) => {
  res.status(404).render("error", { title: "Not Found", message: "The page you requested does not exist." });
});

initStorage();
ensureSchema();

if (require.main === module) {
  const port = Number(process.env.PORT || 8000);
  const host = process.env.HOST || "0.0.0.0";
  app.listen(port, host, () => {
    console.log(`CA Management app running on http://${host}:${port}`);
  });
}

module.exports = {
  app,
  getDb,
  initStorage,
  ensureSchema,
  issueCertificate,
  DATA_DIR,
  BACKUP_DIR,
  CUSTOMER_CA_DIR,
  DB_PATH,
  EMPTY_USERS_FLAG_PATH,
  setEmptyUsersFlag,
  buildBackupPayload,
  restoreBackupPayload,
  writeBackupFile,
  clearLoginLock,
  sendMail,
  isMailConfigured,
  isPasswordResetEnabled,
  setMailTransportForTests,
  SMTP_HOST,
  SMTP_PORT,
  SMTP_USER,
  SMTP_FROM,
  PUBLIC_BASE_URL,
  PASSWORD_RESET_TTL_MINUTES,
};
