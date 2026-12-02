# CA Management (CAmgmt)

Internal web app that issues **short-lived SSH user certificates** for customer servers.
Each customer gets its own SSH Certificate Authority (ed25519). Engineers request access,
a manager approves, and the app signs the engineer's public key for the `opanga` or
`opanga_operator` principal with a fixed validity window.

This is a clean rebuild of `~/scripts/CA Management`. It is **backup-compatible** with the
original: backups downloaded from the old tool restore here unchanged, and vice versa.

## What changed from the original

| Area | Change |
|---|---|
| Secrets | Hard-coded Jira API token and email removed. Optional `DEFAULT_USER_JIRA_*` env vars instead. |
| Repo hygiene | No CA keys, database, image tars, `node_modules` or `__pycache__`. `.gitignore`/`.dockerignore` cover them. |
| Restore | Upload a backup **file** (or paste JSON). Snapshot of current data saved to `backup/pre-restore-*.json` first. Customer codes validated (blocks path traversal). CA files staged and swapped in only after the DB commit succeeds. |
| CLI restore | `node scripts/restore-backup.js <file> [--yes]` (dry run without `--yes`). |
| Backups | Written with mode `0600`. `backup/` is a persistent volume in Docker. |
| Cookies | `COOKIE_SECURE=true` adds the `Secure` flag when served over HTTPS. |
| Docker | Scripts included in the image, healthcheck added, `backup/` volume, image tag via `.env`. |
| Deploy | `deploy/build-image.sh` (build + gzip tar + sha256) and `deploy/server-deploy.sh` (load, snapshot, restart; handles SELinux + ownership on Rocky). |

## Quick start (local)

```bash
npm ci
npm start                     # http://localhost:8000
```

The first account registered becomes **manager**. Registration needs an email, password,
Jira API token (validated against opanga.atlassian.net) and one SSH public key.

## Layout

```
app.js                 Express app: routes, SQLite schema, signing, backup/restore
views/  static/        EJS templates and CSS
scripts/
  generate-backup.js   write backup JSON to backup/
  restore-backup.js    restore a backup JSON (dry run unless --yes)
  clear-users.js       remove all users (next registration becomes manager)
  clear-all.js         wipe DB + customer CAs
deploy/
  build-image.sh       build image, export dist/ca-management-<tag>.tar.gz
  server-deploy.sh     run on the server: load archive, restart container
data/        (runtime, git-ignored) ca_management.db, session.secret, customer_ca/<code>[.pub]
backup/      (runtime, git-ignored) backup JSON files
```

## Environment variables

| Variable | Default | Purpose |
|---|---|---|
| `PORT` / `HOST` | `8000` / `0.0.0.0` | Listen address |
| `DATA_DIR` | `./data` | Database, session secret, customer CA keys |
| `BACKUP_DIR` | `./backup` | Backup output and pre-restore snapshots |
| `COOKIE_SECURE` | `false` | Set `true` behind HTTPS |
| `DEFAULT_USER_JIRA_EMAIL` / `DEFAULT_USER_JIRA_API_TOKEN` | empty | Optional Jira login for the account named `user` |
| `SMTP_HOST` / `SMTP_PORT` | `smtp.gmail.com` / `465` | Outgoing mail server |
| `SMTP_USER` / `SMTP_PASS` / `SMTP_FROM` | empty | Gmail address, app password, From header. Mail is off until set |
| `PUBLIC_BASE_URL` | empty | Start of password-reset links, e.g. `http://10.20.30.40:8000` |
| `PASSWORD_RESET_TTL_MINUTES` | `30` | Reset link validity (5–1440) |

See **README-SW-DEVELOPMENT.md** for rebuild, deploy and migration steps.

## Security notes

- `data/customer_ca/` holds **CA private keys**. Anyone with them can sign logins to that customer's servers.
- Backup JSON files contain those private keys, password hashes, Jira API tokens and the customer
  root/opanga passwords **in plain text**. Treat each backup like the keys themselves (encrypt at rest,
  e.g. `age` or `gpg`, and don't email or commit them).
- Login calls the Jira API; if Jira is unreachable nobody can log in.
