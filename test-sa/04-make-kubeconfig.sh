#!/usr/bin/env bash
set -euo pipefail

SA_NAMESPACE="${SA_NAMESPACE:-cert-scanner}"
SERVICE_ACCOUNT="${SERVICE_ACCOUNT:-cert-scanner}"
DURATION="${DURATION:-8760h}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUTPUT="${OUTPUT:-${SCRIPT_DIR}/cert-scanner.kubeconfig}"
CURRENT_CONTEXT="$(kubectl config current-context)"
CONTEXT_NAME="${CONTEXT_NAME:-${SERVICE_ACCOUNT}@${CURRENT_CONTEXT}}"
CLUSTER_NAME="$(kubectl config view --raw -o jsonpath='{.contexts[?(@.name=="'"${CURRENT_CONTEXT}"'")].context.cluster}')"
APISERVER="$(kubectl config view --raw -o jsonpath='{.clusters[?(@.name=="'"${CLUSTER_NAME}"'")].cluster.server}')"
CA_DATA="$(kubectl config view --raw -o jsonpath='{.clusters[?(@.name=="'"${CLUSTER_NAME}"'")].cluster.certificate-authority-data}')"
TOKEN="$(kubectl -n "$SA_NAMESPACE" create token "$SERVICE_ACCOUNT" --duration "$DURATION")"

if [[ -z "$CLUSTER_NAME" || -z "$APISERVER" ]]; then
  echo "Cannot resolve current kubectl cluster settings" >&2
  exit 1
fi

cat > "$OUTPUT" <<EOF
apiVersion: v1
kind: Config
clusters:
  - name: ${CLUSTER_NAME}
    cluster:
      server: ${APISERVER}
      certificate-authority-data: ${CA_DATA}
users:
  - name: ${SERVICE_ACCOUNT}
    user:
      token: ${TOKEN}
contexts:
  - name: ${CONTEXT_NAME}
    context:
      cluster: ${CLUSTER_NAME}
      user: ${SERVICE_ACCOUNT}
      namespace: ${SA_NAMESPACE}
current-context: ${CONTEXT_NAME}
EOF

chmod 0600 "$OUTPUT"
echo "Wrote $OUTPUT"
