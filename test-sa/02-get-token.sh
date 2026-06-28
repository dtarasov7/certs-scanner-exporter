#!/usr/bin/env bash
set -euo pipefail

SA_NAMESPACE="${SA_NAMESPACE:-cert-scanner}"
SERVICE_ACCOUNT="${SERVICE_ACCOUNT:-cert-scanner}"
DURATION="${DURATION:-8760h}"

kubectl -n "$SA_NAMESPACE" create token "$SERVICE_ACCOUNT" --duration "$DURATION"
