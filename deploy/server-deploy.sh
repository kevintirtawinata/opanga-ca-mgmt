#!/usr/bin/env bash
# Run ON THE SERVER from the deployment folder (default /opt/ca-management).
# Loads an image archive and (re)starts the container, keeping data/ and backup/.
# Usage: ./server-deploy.sh ca-management-<tag>.tar.gz
set -euo pipefail
ARCHIVE="${1:?Usage: $0 ca-management-<tag>.tar.gz}"
APP_DIR="${APP_DIR:-$(cd "$(dirname "$0")" && pwd)}"
cd "$APP_DIR"

if [ -f "${ARCHIVE}.sha256" ]; then
  (sha256sum -c "${ARCHIVE}.sha256")
fi

TAG="$(basename "$ARCHIVE" .tar.gz)"; TAG="${TAG#ca-management-}"
mkdir -p data backup
# Container runs as uid/gid 1000 ("node"); it must own the bind-mounted folders.
chown -R 1000:1000 data backup 2>/dev/null || sudo chown -R 1000:1000 data backup
# Rocky Linux runs SELinux enforcing: label the folders so the container may use them.
if command -v selinuxenabled >/dev/null && selinuxenabled; then
  chcon -R -t container_file_t data backup 2>/dev/null || sudo chcon -R -t container_file_t data backup
fi

# Safety snapshot of the running instance before replacing it.
if docker ps --format '{{.Names}}' | grep -qx ca-management; then
  docker exec ca-management node scripts/generate-backup.js || echo "WARN: pre-deploy backup failed"
fi

gunzip -c "$ARCHIVE" | docker load
sed -i "s/^IMAGE_TAG=.*/IMAGE_TAG=${TAG}/" .env 2>/dev/null || echo "IMAGE_TAG=${TAG}" >> .env
docker compose up -d --no-build
docker compose ps
echo "Deployed ca-management:${TAG}"
