#!/usr/bin/env bash
set -euo pipefail

SA_NAMESPACE="${SA_NAMESPACE:-cert-scanner}"
SERVICE_ACCOUNT="${SERVICE_ACCOUNT:-cert-scanner}"
AS_USER="system:serviceaccount:${SA_NAMESPACE}:${SERVICE_ACCOUNT}"

check_cluster() {
  local verb="$1"
  local resource="$2"

  kubectl auth can-i "$verb" "$resource" --as "$AS_USER" --all-namespaces
}

check_cluster list secrets
check_cluster get secrets
check_cluster watch secrets
check_cluster list configmaps
check_cluster get configmaps
check_cluster watch configmaps
