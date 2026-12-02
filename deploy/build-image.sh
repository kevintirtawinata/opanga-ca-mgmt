#!/usr/bin/env bash
# Build the Docker image and export it as a dated tar in dist/ for offline deployment.
# Usage: ./deploy/build-image.sh [tag]     (default tag: YYYYMMDD-HHMM)
set -euo pipefail
cd "$(dirname "$0")/.."

TAG="${1:-$(date +%Y%m%d-%H%M)}"
PLATFORM="${PLATFORM:-linux/amd64}"   # Rocky Linux servers are x86_64; override for ARM
mkdir -p dist

docker build --platform "$PLATFORM" -t "ca-management:${TAG}" -t ca-management:latest .
docker save "ca-management:${TAG}" | gzip > "dist/ca-management-${TAG}.tar.gz"
( cd dist && sha256sum "ca-management-${TAG}.tar.gz" > "ca-management-${TAG}.tar.gz.sha256" 2>/dev/null \
  || shasum -a 256 "ca-management-${TAG}.tar.gz" > "ca-management-${TAG}.tar.gz.sha256" )

echo "Built ca-management:${TAG}"
echo "Image archive: dist/ca-management-${TAG}.tar.gz"
