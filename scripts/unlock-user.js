// Clears the failed-login lock for one account, e.g. when the only manager is locked out.
// Usage: docker exec ca-management node scripts/unlock-user.js user@example.com
const path = require("node:path");

const ROOT_DIR = path.resolve(__dirname, "..");
const { getDb, clearLoginLock } = require(path.join(ROOT_DIR, "app.js"));

const email = (process.argv[2] || "").trim().toLowerCase();
if (!email) {
  console.error("Usage: node scripts/unlock-user.js <email>");
  process.exit(2);
}
const db = getDb();
const user = db.prepare("SELECT id, username, lockout_level, locked_until FROM users WHERE LOWER(username) = ? OR LOWER(jira_email) = ?").get(email, email);
if (!user) {
  db.close();
  console.error(`No account for ${email}`);
  process.exit(1);
}
clearLoginLock(db, user.id);
db.close();
console.log(`Unlocked ${user.username} (was lock level ${user.lockout_level}${user.locked_until ? `, until ${user.locked_until}` : ""}).`);
