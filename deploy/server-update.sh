#!/usr/bin/env bash
# Run ON THE SERVER. Pulls the repo from git, builds the image on this machine
# and restarts the app. data/, backup/ and .env are never touched by git.
#
# Layout:  /opt/ca-management/ is the git clone. data/, backup/ and .env live
#          in the same folder and are git-ignored, so git never touches them.
#
# Usage:   /opt/ca-management/deploy/server-update.sh            # newest vX.Y.Z tag
#          /opt/ca-management/deploy/server-update.sh v1.7.1     # a specific tag
#          /opt/ca-management/deploy/server-update.sh main       # latest commit on main
set -euo pipefail

main() {
  local APP_DIR="${APP_DIR:-/opt/ca-management}"
  local SRC_DIR="${SRC_DIR:-$APP_DIR}"

  cd "$SRC_DIR"
  git fetch --tags --prune --force origin
  local REF="${1:-$(git tag --list 'v*' --sort=-v:refname | head -1)}"
  [ -n "$REF" ] || { echo "No vX.Y.Z tag found in the repo"; exit 1; }

  local TAG
  if git rev-parse -q --verify "refs/tags/$REF" >/dev/null; then
    git checkout --quiet --detach "refs/tags/$REF"
    TAG="${REF#v}"
  else
    git checkout --quiet --detach "origin/$REF"
    TAG="${REF//\//-}-$(git rev-parse --short HEAD)"
  fi
  echo "==> Building ca-management:${TAG} from ${REF} ($(git rev-parse --short HEAD))"
  docker build -t "ca-management:${TAG}" "$SRC_DIR"

  cd "$APP_DIR"
  if ! cmp -s "$SRC_DIR/compose.yaml" compose.yaml; then
    echo "NOTE: compose.yaml in the repo differs from $APP_DIR/compose.yaml (not copied automatically)."
  fi

  mkdir -p data backup
  # Container runs as uid/gid 1000 ("node"); it must own the bind-mounted folders.
  chown -R 1000:1000 data backup 2>/dev/null || sudo chown -R 1000:1000 data backup
  # Rocky Linux runs SELinux enforcing: label the folders so the container may use them.
  if command -v selinuxenabled >/dev/null && selinuxenabled; then
    chcon -R -t container_file_t data backup 2>/dev/null || sudo chcon -R -t container_file_t data backup
  fi

  local PREV
  PREV="$(grep -E '^IMAGE_TAG=' .env | cut -d= -f2- || true)"
  cp -p .env ".env.$(date +%Y%m%d-%H%M%S)"
  if docker ps --format '{{.Names}}' | grep -qx ca-management; then
    echo "==> Pre-deploy backup"
    docker exec ca-management node scripts/generate-backup.js || echo "WARN: pre-deploy backup failed"
  fi

  if grep -qE '^IMAGE_TAG=' .env; then
    sed -i "s/^IMAGE_TAG=.*/IMAGE_TAG=${TAG}/" .env
  else
    echo "IMAGE_TAG=${TAG}" >> .env
  fi
  docker compose up -d --no-build

  echo "==> Waiting for the container to be healthy"
  local STATUS=""
  for _ in $(seq 1 30); do
    STATUS="$(docker inspect --format '{{.State.Health.Status}}' ca-management 2>/dev/null || true)"
    [ "$STATUS" = "healthy" ] && break
    sleep 2
  done
  docker compose ps
  if [ "$STATUS" = "healthy" ]; then
    echo "Deployed ca-management:${TAG} (previous: ${PREV:-none})"
  else
    echo "WARNING: container is '${STATUS:-unknown}' after 60s. Check: docker logs --tail 50 ca-management"
    echo "Roll back: sed -i 's/^IMAGE_TAG=.*/IMAGE_TAG=${PREV}/' .env && docker compose up -d --no-build"
    exit 1
  fi
}

main "$@"
