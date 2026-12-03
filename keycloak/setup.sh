#!/usr/bin/env bash
#
# One-shot Keycloak setup for the saml-stepup example.
#
# Usage:
#   ./keycloak/setup.sh                                # Keycloak installed locally
#   KC_CONTAINER=keycloak ./keycloak/setup.sh          # Keycloak in a podman/docker container
#   KC_SERVER=http://localhost:8080 KC_ADMIN=admin KC_ADMIN_PASSWORD=admin ./keycloak/setup.sh
#
# Requires: curl, python3, a Keycloak admin user.
set -euo pipefail

KC_SERVER="${KC_SERVER:-http://localhost:8080}"
KC_ADMIN="${KC_ADMIN:-admin}"
KC_ADMIN_PASSWORD="${KC_ADMIN_PASSWORD:-admin}"
KC_CONTAINER="${KC_CONTAINER:-}"
APP_DIR="$(cd "$(dirname "$0")/.." && pwd)"

if [ -n "$KC_CONTAINER" ]; then
    # detect podman or docker
    if command -v podman >/dev/null 2>&1; then RUNTIME=podman; else RUNTIME=docker; fi
    REALM_FILE=/tmp/stepup-realm.json
    kcadm() { $RUNTIME exec "$KC_CONTAINER" /opt/keycloak/bin/kcadm.sh "$@"; }
    copy_realm() { $RUNTIME cp "${APP_DIR}/keycloak/stepup-realm.json" "$KC_CONTAINER:$REALM_FILE"; }
else
    kcadm() { /opt/keycloak/bin/kcadm.sh "$@"; }
    REALM_FILE="${APP_DIR}/keycloak/stepup-realm.json"
    copy_realm() { true; }
fi

echo "==> Authenticating as ${KC_ADMIN} against ${KC_SERVER}"
kcadm config credentials --server "${KC_SERVER}" --realm master \
  --user "${KC_ADMIN}" --password "${KC_ADMIN_PASSWORD}"

echo "==> Allowing plain HTTP (sslRequired=none) on the master realm"
kcadm update realms/master -s sslRequired=none

echo "==> Creating (or updating) the stepup realm"
# delete first so re-runs are idempotent (fresh signing key on each import!)
kcadm delete realms/stepup 2>/dev/null || true
copy_realm
kcadm create realms -f "$REALM_FILE"

echo "==> Allowing plain HTTP on the stepup realm (already in the import, kept for safety)"
kcadm update realms/stepup -s sslRequired=none

echo "==> Extracting the realm signing certificate -> src/main/resources/idp-certificate.pem"
curl -s "${KC_SERVER}/realms/stepup/protocol/saml/descriptor" \
  | python3 -c "import sys,re; c=re.search(r'<ds:X509Certificate>([^<]+)', sys.stdin.read()).group(1); \
print('-----BEGIN CERTIFICATE-----'); [print(c[i:i+64]) for i in range(0,len(c),64)]; print('-----END CERTIFICATE-----')" \
  > "${APP_DIR}/src/main/resources/idp-certificate.pem"

echo ""
echo "Done. Remember to:"
echo "  1. restart the Spring Boot app so it picks up the new idp-certificate.pem"
echo "  2. register an OTP authenticator for the users (first login prompts for it)"
