#!/bin/sh
# Create the per-install credentials Secret for the plain manifests, BEFORE
# `kubectl apply -k k8s/` (Keycloak and the dashboard read it; without it
# their pods don't start). Idempotent: an existing Secret is left untouched.
#
#   sh k8s/create-credentials.sh            # namespace "poirot"
#   NAMESPACE=other sh k8s/create-credentials.sh
#
# Values: KC_ADMIN_PASSWORD, KC_API_CLIENT_SECRET, API_KEY_SECRET,
# POIROT_INITIAL_PASSWORD from the environment if set, otherwise random.
# Upgrading an install that predates this Secret (poirot-secret exists, so
# Keycloak was already initialized) keeps the previous admin password and
# the old client secret / API key salt so logins and API keys keep working;
# rotate them afterwards.
set -eu

NS=${NAMESPACE:-poirot}
NAME=poirot-credentials

if kubectl -n "$NS" get secret "$NAME" >/dev/null 2>&1; then
    echo "Secret $NS/$NAME already exists; nothing to do."
    exit 0
fi

rand() { LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c "$1"; }

kubectl get namespace "$NS" >/dev/null 2>&1 || kubectl create namespace "$NS"

# An install from before this Secret: poirot-secret still carries
# KC_ADMIN_PASSWORD (old manifests), or a Keycloak ReplicaSet was created
# reading it from there (old manifests that already ran, even if the new
# ones were applied first). A poirot-secret from the new manifests alone
# (applied before running this script) is a fresh install.
old_admin=$(kubectl -n "$NS" get secret poirot-secret -o jsonpath='{.data.KC_ADMIN_PASSWORD}' 2>/dev/null | base64 -d 2>/dev/null || true)
old_rs=$(kubectl -n "$NS" get rs -l app=keycloak -o jsonpath='{range .items[*]}{.spec.template.spec.containers[*].env[?(@.name=="KC_BOOTSTRAP_ADMIN_PASSWORD")].valueFrom.secretKeyRef.name}{"\n"}{end}' 2>/dev/null | grep -x poirot-secret || true)
if [ -n "$old_admin" ] || [ -n "$old_rs" ]; then
    echo "Existing install detected: keeping the previous credentials (old public defaults)."
    KC_ADMIN_PASSWORD=${KC_ADMIN_PASSWORD:-${old_admin:-admin}}
    KC_API_CLIENT_SECRET=${KC_API_CLIENT_SECRET:--change-me-in-production}
    API_KEY_SECRET=${API_KEY_SECRET:-poirot-default-salt-change-me}
    upgrade=1
fi

KC_ADMIN_PASSWORD=${KC_ADMIN_PASSWORD:-$(rand 32)}
KC_API_CLIENT_SECRET=${KC_API_CLIENT_SECRET:-$(rand 32)}
API_KEY_SECRET=${API_KEY_SECRET:-$(rand 32)}
POIROT_INITIAL_PASSWORD=${POIROT_INITIAL_PASSWORD:-$(rand 24)}

kubectl -n "$NS" create secret generic "$NAME" \
    --from-literal=KC_ADMIN_PASSWORD="$KC_ADMIN_PASSWORD" \
    --from-literal=KC_API_CLIENT_SECRET="$KC_API_CLIENT_SECRET" \
    --from-literal=API_KEY_SECRET="$API_KEY_SECRET" \
    --from-literal=POIROT_INITIAL_PASSWORD="$POIROT_INITIAL_PASSWORD" >/dev/null

echo "Created $NS/$NAME."
if [ -n "${upgrade:-}" ]; then
    echo "Rotate the old defaults: change the Keycloak admin password, regenerate the"
    echo "poirot-api client secret in Keycloak and update KC_API_CLIENT_SECRET in $NAME."
else
    echo "Keycloak admin : admin / $KC_ADMIN_PASSWORD"
    echo "Initial user password (must be changed at first login): $POIROT_INITIAL_PASSWORD"
    echo "Read them later: kubectl -n $NS get secret $NAME -o jsonpath='{.data.KC_ADMIN_PASSWORD}' | base64 -d"
fi
