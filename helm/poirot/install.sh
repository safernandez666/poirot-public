#!/usr/bin/env bash
# ── Poirot Helm Install Helper ───────────────────────────────────────────────
# Installs or upgrades the chart. ConfigMaps (patterns, connection template,
# Keycloak realm/theme) are built by the chart from helm/poirot/files/.
#
# Usage: ./helm/poirot/install.sh [RELEASE_NAME] [EXTRA_HELM_ARGS...]
#
# Prerequisites: helm, kubectl, a running Kubernetes cluster (minikube, kind, etc.)
set -euo pipefail

RELEASE="${1:-poirot}"
shift 2>/dev/null || true
NAMESPACE="poirot"
CHART_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "==> Poirot Helm Installer"
echo "    Release:   $RELEASE"
echo "    Namespace: $NAMESPACE"
echo "    Chart:     $CHART_DIR"
echo ""

echo "==> Running helm upgrade --install..."
helm upgrade --install "$RELEASE" "$CHART_DIR" \
  --namespace "$NAMESPACE" \
  --create-namespace \
  "$@"

echo ""
echo "==> Done! Run 'helm status $RELEASE -n $NAMESPACE' to check."
