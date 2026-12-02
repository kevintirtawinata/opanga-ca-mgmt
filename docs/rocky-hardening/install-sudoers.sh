#!/bin/bash
# install-sudoers.sh - safely install the opanga sudoers file on a Rocky Linux host.
# Usage (as root, or with sudo, from the folder holding the file):
#   ./install-sudoers.sh [opanga-controlled-access]
#
# Safety:
#   - the new file is checked with visudo BEFORE it goes live; on failure nothing changes
#   - the current file is backed up first, and restored if the full sudo config fails to parse
#   - root login / sshd are not touched
set -euo pipefail

SRC="${1:-opanga-controlled-access}"
DEST="/etc/sudoers.d/opanga-controlled-access"
STAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP="/root/sudoers-backup/opanga-controlled-access.${STAMP}"

[[ $EUID -eq 0 ]] || { echo "Run as root (or with sudo)." >&2; exit 1; }
[[ -f $SRC ]] || { echo "File not found: $SRC" >&2; exit 1; }

# 1. Check the new file on its own, from a temp copy.
tmp="$(mktemp)"; trap 'rm -f "$tmp"' EXIT
cp "$SRC" "$tmp"
if ! visudo -cf "$tmp"; then
  echo "ABORTED: $SRC has a syntax error. Nothing was changed." >&2
  exit 1
fi

# 2. Back up the current file, if any.
if [[ -f $DEST ]]; then
  install -d -m 0700 /root/sudoers-backup
  cp -p "$DEST" "$BACKUP"
  echo "Backed up current file to $BACKUP"
fi

# 3. Put the new file in place with the permissions sudo expects.
install -m 0440 -o root -g root "$tmp" "$DEST"

# 4. Check the whole sudo configuration; roll back if it no longer parses.
if ! visudo -c >/dev/null; then
  echo "Full sudo config failed to parse - rolling back." >&2
  if [[ -f $BACKUP ]]; then install -m 0440 -o root -g root "$BACKUP" "$DEST"; else rm -f "$DEST"; fi
  visudo -c
  exit 1
fi

echo "Installed $DEST"
cat <<'MSG'

Before closing this session, check from a NEW terminal:
  ssh opanga@<host>           sudo -l     # should list the opanga commands
  ssh opanga_operator@<host>  sudo -l     # should list the operator commands
If either login or sudo -l fails, fix or roll back from THIS session:
  install -m 0440 -o root -g root /root/sudoers-backup/<latest> /etc/sudoers.d/opanga-controlled-access
MSG
