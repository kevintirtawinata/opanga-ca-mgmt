# Rebuild, deploy and migrate

## 1. Rebuild the image (on your Mac)

Requirements: Docker Desktop.

```bash
cd ~/Claude/CAmgmt
./deploy/build-image.sh            # tag defaults to YYYYMMDD-HHMM
# or: ./deploy/build-image.sh 1.7.0
```

Output in `dist/`:

```
ca-management-<tag>.tar.gz
ca-management-<tag>.tar.gz.sha256
```

The script builds for `linux/amd64` (Rocky servers) even on Apple Silicon. Override with
`PLATFORM=linux/arm64 ./deploy/build-image.sh` if needed.

## 2. First-time server setup (Rocky Linux 8/9)

```bash
sudo dnf -y install dnf-plugins-core
sudo dnf config-manager --add-repo https://download.docker.com/linux/rhel/docker-ce.repo
sudo dnf -y install docker-ce docker-ce-cli containerd.io docker-compose-plugin
sudo systemctl enable --now docker

sudo mkdir -p /opt/ca-management && sudo chown "$USER" /opt/ca-management
```

From your Mac, copy the deployment files:

```bash
scp compose.yaml .env.example deploy/server-deploy.sh \
    dist/ca-management-<tag>.tar.gz dist/ca-management-<tag>.tar.gz.sha256 \
    user@server:/opt/ca-management/
```

On the server:

```bash
cd /opt/ca-management
cp .env.example .env            # edit HOST_PORT, BIND_ADDRESS, COOKIE_SECURE
./server-deploy.sh ca-management-<tag>.tar.gz
```

Open the firewall (or, preferably, put it behind an HTTPS reverse proxy and set `COOKIE_SECURE=true`):

```bash
sudo firewall-cmd --permanent --add-port=8000/tcp && sudo firewall-cmd --reload
```

## 3. Migrate data from the old CA Management server

On the **old** server, make a backup. Either download it in the UI
(*Manager → Backup & Restore → Download backup JSON*), or:

```bash
docker exec ca-management node scripts/generate-backup.js
docker cp ca-management:/app/backup/. ./old-backups/    # old image keeps backups inside the container
```

Stop the old container (it uses the same name and port):

```bash
docker stop ca-management && docker rm ca-management    # its data/ folder is left untouched
```

Deploy the new image (section 2), then restore **one** of these ways:

- **Web:** log in, *Manager → Backup & Restore*, choose the file, *Restore backup*.
  On an empty install, register a temporary account first (it becomes manager); the restore replaces it.
- **CLI:**
  ```bash
  cp old-backups/ca-management-backup-*.json /opt/ca-management/backup/
  docker exec ca-management node scripts/restore-backup.js /app/backup/<file>.json         # dry run
  docker exec ca-management node scripts/restore-backup.js /app/backup/<file>.json --yes   # restore
  ```

After restore, users log in with their existing passwords. Sessions from the old server are not
carried over (the session secret is not in the backup), so everyone signs in once.

## 4. Routine update

```bash
# Mac
./deploy/build-image.sh
scp dist/ca-management-<tag>.tar.gz* user@server:/opt/ca-management/
# Server
cd /opt/ca-management && ./server-deploy.sh ca-management-<tag>.tar.gz
```

`server-deploy.sh` takes a backup of the running instance before replacing it, then sets
`IMAGE_TAG` in `.env` and runs `docker compose up -d --no-build`.

**Rollback:** `sed -i 's/^IMAGE_TAG=.*/IMAGE_TAG=<previous-tag>/' .env && docker compose up -d --no-build`
(older images stay loaded until you `docker image prune`). To roll back data, restore the
`backup/pre-restore-*.json` or the pre-deploy backup.

## 5. Day-to-day operations

| Task | Command |
|---|---|
| Logs | `docker logs -f ca-management` |
| Health | `docker inspect --format '{{.State.Health.Status}}' ca-management` |
| Backup now | `docker exec ca-management node scripts/generate-backup.js` (lands in `/opt/ca-management/backup/`) |
| Nightly backup | cron: `15 2 * * * docker exec ca-management node scripts/generate-backup.js` |
| Reset users | `docker exec ca-management node scripts/clear-users.js` |

Back up `/opt/ca-management/data` and `/opt/ca-management/backup` off the server, encrypted.

## 6. Local development

```bash
npm ci
npm start                                   # uses ./data and ./backup
DATA_DIR=/tmp/ca-test npm start             # throw-away data
node --check app.js                         # quick syntax check
```

Start version control with `git init && git add -A && git commit -m "CAmgmt clean rebuild"`.
`.gitignore` already keeps keys, data, backups and image archives out.
