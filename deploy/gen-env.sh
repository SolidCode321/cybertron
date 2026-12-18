#!/usr/bin/env bash
# Create deploy/.env from deploy/.env.example with random secrets.
#
#   deploy/gen-env.sh                          # local dev: http://localhost
#   deploy/gen-env.sh --domain example.com     # server: https://example.com, ENV=prod
#   deploy/gen-env.sh --prod                   # ENV=prod without a domain
#
# Sign-up is self-serve in dev and prod (ALLOW_REGISTRATION=true): email verification and the
# sign-up rate limit (5/hour per IP in prod) protect it. Set ALLOW_REGISTRATION=false in .env
# for an invite-only console. Dev relaxes the rate limit so `make e2e` can run repeatedly.
#
# Never overwrites an existing deploy/.env.
set -euo pipefail

DEPLOY_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EXAMPLE="$DEPLOY_DIR/.env.example"
TARGET="${CYBERTRON_ENV_FILE:-$DEPLOY_DIR/.env}"

DOMAIN=""
PROD=0

usage() { sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) DOMAIN="${2:-}"; shift 2 ;;
    --domain=*) DOMAIN="${1#*=}"; shift ;;
    --prod) PROD=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "gen-env: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -f "$TARGET" ]]; then
  echo "gen-env: $TARGET already exists; leaving it untouched (delete it to regenerate)."
  exit 0
fi

if [[ ! -f "$EXAMPLE" ]]; then
  echo "gen-env: missing $EXAMPLE" >&2
  exit 1
fi

rand_hex() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "$1"
  else
    head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'
  fi
}

SECRET_KEY="$(rand_hex 32)"
POSTGRES_PASSWORD="$(rand_hex 24)"

ENV_VALUE="dev"
SITE_ADDRESS=":80"
PUBLIC_URL="http://localhost"
if [[ -n "$DOMAIN" ]]; then
  # strip scheme / trailing slash if the user pasted a URL
  DOMAIN="${DOMAIN#http://}"; DOMAIN="${DOMAIN#https://}"; DOMAIN="${DOMAIN%/}"
  ENV_VALUE="prod"
  SITE_ADDRESS="$DOMAIN"
  PUBLIC_URL="https://$DOMAIN"
fi
[[ "$PROD" -eq 1 ]] && ENV_VALUE="prod"

ALLOW_REGISTRATION="true"
REGISTER_LIMIT="50"
if [[ "$ENV_VALUE" == "prod" ]]; then
  REGISTER_LIMIT="5"
fi

umask 077
tmp="$(mktemp "${TARGET}.XXXXXX")"
trap 'rm -f -- "$tmp"' EXIT
while IFS= read -r line || [[ -n "$line" ]]; do
  case "$line" in
    ENV=*) echo "ENV=$ENV_VALUE" ;;
    SITE_ADDRESS=*) echo "SITE_ADDRESS=$SITE_ADDRESS" ;;
    PUBLIC_URL=*) echo "PUBLIC_URL=$PUBLIC_URL" ;;
    SECRET_KEY=*) echo "SECRET_KEY=$SECRET_KEY" ;;
    POSTGRES_PASSWORD=*) echo "POSTGRES_PASSWORD=$POSTGRES_PASSWORD" ;;
    ALLOW_REGISTRATION=*) echo "ALLOW_REGISTRATION=$ALLOW_REGISTRATION" ;;
    RATE_LIMIT_REGISTER_PER_HOUR=*) echo "RATE_LIMIT_REGISTER_PER_HOUR=$REGISTER_LIMIT" ;;
    *) printf '%s\n' "$line" ;;
  esac
done < "$EXAMPLE" > "$tmp"
# Prod never falls back to the dev Mailpit: empty SMTP_HOST = log emails until the operator
# sets a real provider (SMTP_* in .env).
if [[ "$ENV_VALUE" == "prod" ]]; then
  printf 'SMTP_HOST=\n' >> "$tmp"
fi
mv "$tmp" "$TARGET"
trap - EXIT
chmod 600 "$TARGET"

echo "gen-env: wrote $TARGET (ENV=$ENV_VALUE, SITE_ADDRESS=$SITE_ADDRESS, PUBLIC_URL=$PUBLIC_URL, ALLOW_REGISTRATION=$ALLOW_REGISTRATION)"
