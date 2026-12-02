const path = require("node:path");

const ROOT_DIR = path.resolve(__dirname, "..");
const {
  getDb,
  setEmptyUsersFlag,
  ensureSchema,
} = require(path.join(ROOT_DIR, "app.js"));

const db = getDb();
db.exec("BEGIN");
try {
  db.exec("DELETE FROM certificate_requests");
  db.exec("DELETE FROM customer_requests");
  db.exec("DELETE FROM user_ssh_keys");
  db.exec("DELETE FROM users");
  db.exec("COMMIT");
  db.close();
} catch (error) {
  db.exec("ROLLBACK");
  db.close();
  throw error;
}

setEmptyUsersFlag(true);
ensureSchema();

console.log("Removed all users and user-linked entries. The next registered account will be created as manager.");
