#!/usr/bin/env bash
set -euo pipefail

SA_NAMESPACE="${SA_NAMESPACE:-cert-scanner}"
SERVICE_ACCOUNT="${SERVICE_ACCOUNT:-cert-scanner}"
ROLE_NAME="${ROLE_NAME:-cert-scanner-read}"

kubectl delete clusterrolebinding "$ROLE_NAME" --ignore-not-found
kubectl delete clusterrole "$ROLE_NAME" --ignore-not-found

kubectl -n "$SA_NAMESPACE" delete serviceaccount "$SERVICE_ACCOUNT" --ignore-not-found

if [[ "$SA_NAMESPACE" == "cert-scanner" ]]; then
  kubectl delete namespace "$SA_NAMESPACE" --ignore-not-found
else
  echo "Left ServiceAccount namespace untouched: $SA_NAMESPACE"
fi
