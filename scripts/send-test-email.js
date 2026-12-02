// Usage: docker exec ca-management node scripts/send-test-email.js you@example.com
const path = require("node:path");

const ROOT_DIR = path.resolve(__dirname, "..");
const mail = require(path.join(ROOT_DIR, "app.js"));

async function main() {
  const to = process.argv[2];
  if (!to) {
    console.error("Usage: node scripts/send-test-email.js <recipient@example.com>");
    process.exit(2);
  }
  console.log(`SMTP server : ${mail.SMTP_HOST}:${mail.SMTP_PORT}`);
  console.log(`SMTP user   : ${mail.SMTP_USER || "(not set)"}`);
  console.log(`From        : ${mail.SMTP_FROM || "(not set)"}`);
  console.log(`Reset links : ${mail.PUBLIC_BASE_URL || "(PUBLIC_BASE_URL not set)"}  valid ${mail.PASSWORD_RESET_TTL_MINUTES} min`);
  console.log(`Reset ready : ${mail.isPasswordResetEnabled() ? "yes" : "no"}`);
  if (!mail.isMailConfigured()) {
    console.error("SMTP_USER and SMTP_PASS are not set. Run deploy/configure-smtp.sh on the server.");
    process.exit(1);
  }
  const info = await mail.sendMail({
    to,
    subject: "CA Management: test e-mail",
    text: `This is a test e-mail from CA Management.\n\nPassword reset links will start with: ${mail.PUBLIC_BASE_URL || "(not set)"}\n`,
  });
  console.log(`Sent. Server response: ${info.response}`);
}

main().catch((error) => {
  console.error(`Sending failed: ${error.message}`);
  if (/535|Username and Password not accepted/i.test(error.message)) {
    console.error("Gmail rejected the login. SMTP_PASS must be an app password (https://myaccount.google.com/apppasswords), not the normal password.");
  }
  process.exit(1);
});
