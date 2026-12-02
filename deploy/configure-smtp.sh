#!/usr/bin/env bash
# Run ON THE SERVER. Sets up Gmail SMTP and the password-reset link address in .env,
# restarts the container and can send a test e-mail.
#
# Usage:   /opt/ca-management/deploy/configure-smtp.sh               # interactive setup
#          /opt/ca-management/deploy/configure-smtp.sh --show        # print current settings
#          /opt/ca-management/deploy/configure-smtp.sh --test a@b.c # send a test e-mail
#          /opt/ca-management/deploy/configure-smtp.sh --disable     # turn e-mail off
#
# Gmail needs an APP PASSWORD, not the account password:
#   1. Turn on 2-Step Verification for the Gmail / Google Workspace account.
#   2. Create one at https://myaccount.google.com/apppasswords (16 letters).
# The server must be able to reach smtp.gmail.com on TCP 465.
set -euo pipefail

APP_DIR="${APP_DIR:-/opt/ca-management}"
ENV_FILE="$APP_DIR/.env"

get_env() {
  local v
  v="$(grep -E "^$1=" "$ENV_FILE" 2>/dev/null | tail -1 | cut -d= -f2- || true)"
  v="${v%\'}"; v="${v#\'}"
  printf '%s' "$v"
}

set_env() {   # set_env KEY VALUE [quote]
  local key="$1" value="$2" line tmp
  if [ "${3:-}" = quote ]; then line="$key='${value//\'/}'"; else line="$key=$value"; fi
  tmp="$(mktemp "$APP_DIR/.env.tmp.XXXXXX")"
  grep -vE "^$key=" "$ENV_FILE" > "$tmp" || true
  printf '%s\n' "$line" >> "$tmp"
  cat "$tmp" > "$ENV_FILE"
  rm -f "$tmp"
}

detect_ip() {
  local ip
  ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')"
  [ -n "$ip" ] || ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
  printf '%s' "$ip"
}

restart_app() {
  echo "==> Restarting ca-management with the new settings"
  (cd "$APP_DIR" && docker compose up -d --no-build)
  for _ in $(seq 1 30); do
    [ "$(docker inspect --format '{{.State.Health.Status}}' ca-management 2>/dev/null)" = healthy ] && { echo "Container is healthy."; return; }
    sleep 2
  done
  echo "WARNING: container not healthy after 60s. Check: docker logs --tail 50 ca-management"
}

show() {
  local pass; pass="$(get_env SMTP_PASS)"
  echo "SMTP_HOST=$(get_env SMTP_HOST)"
  echo "SMTP_PORT=$(get_env SMTP_PORT)"
  echo "SMTP_USER=$(get_env SMTP_USER)"
  echo "SMTP_PASS=$([ -n "$pass" ] && echo "(set, ${#pass} chars)" || echo "(not set)")"
  echo "SMTP_FROM=$(get_env SMTP_FROM)"
  echo "PUBLIC_BASE_URL=$(get_env PUBLIC_BASE_URL)"
  echo "PASSWORD_RESET_TTL_MINUTES=$(get_env PASSWORD_RESET_TTL_MINUTES)"
}

send_test() {
  docker exec ca-management node scripts/send-test-email.js "$1"
}

[ -f "$ENV_FILE" ] || { echo "No $ENV_FILE. Create it from .env.example first."; exit 1; }

case "${1:-}" in
  --show) show; exit 0 ;;
  --test) [ -n "${2:-}" ] || { echo "Usage: $0 --test you@example.com"; exit 2; }; send_test "$2"; exit $? ;;
  --disable)
    backup="$ENV_FILE.$(date +%Y%m%d-%H%M%S)"; cp -p "$ENV_FILE" "$backup"; chmod 600 "$backup"
    set_env SMTP_PASS ""; chmod 600 "$ENV_FILE"; restart_app
    echo "E-mail and password reset are off (SMTP_PASS cleared)."; exit 0 ;;
  "") ;;
  *) echo "Unknown option: $1"; exit 2 ;;
esac

echo "Gmail SMTP setup for CA Management ($ENV_FILE)"
echo "Press Enter to keep the value in [brackets]."
echo

cur_user="$(get_env SMTP_USER)"
read -r -p "Gmail address that sends the mail [${cur_user}]: " smtp_user
smtp_user="${smtp_user:-$cur_user}"
[[ "$smtp_user" =~ ^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$ ]] || { echo "Not a valid e-mail address."; exit 1; }

cur_pass="$(get_env SMTP_PASS)"
read -r -s -p "Google app password (16 letters, spaces ok)$([ -n "$cur_pass" ] && echo ' [keep current]'): " smtp_pass; echo
smtp_pass="${smtp_pass// /}"
smtp_pass="${smtp_pass:-$cur_pass}"
[ -n "$smtp_pass" ] || { echo "An app password is required."; exit 1; }
[[ "$smtp_pass" =~ ^[A-Za-z0-9]+$ ]] || { echo "App password should contain only letters (and spaces)."; exit 1; }

cur_from="$(get_env SMTP_FROM)"; def_from="${cur_from:-CA Management <$smtp_user>}"
read -r -p "From header [${def_from}]: " smtp_from
smtp_from="${smtp_from:-$def_from}"

port="$(get_env HOST_PORT)"; port="${port:-8000}"
bind="$(get_env BIND_ADDRESS)"
if [ -n "$bind" ] && [ "$bind" != "0.0.0.0" ]; then ip="$bind"; else ip="$(detect_ip)"; fi
cur_url="$(get_env PUBLIC_BASE_URL)"; def_url="$cur_url"
[ -n "$def_url" ] || { [ -n "$ip" ] && def_url="http://${ip}:${port}"; }
echo
echo "Reset links in e-mails start with the address users open the app on."
echo "Detected server IP: ${ip:-unknown}, app port: ${port}. Use https://name if there is a reverse proxy."
read -r -p "Public address [${def_url}]: " base_url
base_url="${base_url:-$def_url}"; base_url="${base_url%/}"
[[ "$base_url" =~ ^https?://[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?(/[^?#[:space:]]*)?$ ]] || { echo "Must look like http://10.0.0.5:8000 or https://ca.example.com"; exit 1; }

cur_ttl="$(get_env PASSWORD_RESET_TTL_MINUTES)"; def_ttl="${cur_ttl:-30}"
read -r -p "Reset link valid for how many minutes (5-1440) [${def_ttl}]: " ttl
ttl="${ttl:-$def_ttl}"
[[ "$ttl" =~ ^[0-9]+$ ]] && [ "$ttl" -ge 5 ] && [ "$ttl" -le 1440 ] || { echo "Minutes must be 5-1440."; exit 1; }

backup="$ENV_FILE.$(date +%Y%m%d-%H%M%S)"; cp -p "$ENV_FILE" "$backup"; chmod 600 "$backup"
set_env SMTP_HOST smtp.gmail.com
set_env SMTP_PORT 465
set_env SMTP_USER "$smtp_user"
set_env SMTP_PASS "$smtp_pass"
set_env SMTP_FROM "$smtp_from" quote
set_env PUBLIC_BASE_URL "$base_url"
set_env PASSWORD_RESET_TTL_MINUTES "$ttl"
chmod 600 "$ENV_FILE"
echo
show
echo

if ! (cd "$APP_DIR" && docker compose config 2>/dev/null | grep -q SMTP_USER); then
  echo "WARNING: $APP_DIR/compose.yaml does not pass SMTP_* to the container."
  echo "         Update compose.yaml from the repo (v1.8.0 or later) before restarting."
  exit 1
fi
restart_app

echo
read -r -p "Send a test e-mail to (blank to skip): " test_to
[ -z "$test_to" ] || send_test "$test_to"
echo
echo "Done. Users now see 'Forgot password?' on the login page; managers can send a link from User Roles."
