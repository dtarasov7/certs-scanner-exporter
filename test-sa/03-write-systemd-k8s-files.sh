#!/usr/bin/env bash
set -euo pipefail

SA_NAMESPACE="${SA_NAMESPACE:-cert-scanner}"
SERVICE_ACCOUNT="${SERVICE_ACCOUNT:-cert-scanner}"
DURATION="${DURATION:-8760h}"
OUTPUT_DIR="${OUTPUT_DIR:-.}"
TOKEN_FILE="${TOKEN_FILE:-${OUTPUT_DIR}/kubernetes-token}"
CA_FILE="${CA_FILE:-${OUTPUT_DIR}/kubernetes-ca.crt}"
API_URL_FILE="${API_URL_FILE:-${OUTPUT_DIR}/kubernetes-api-url}"

CURRENT_CONTEXT="$(kubectl config current-context)"
CLUSTER_NAME="$(kubectl config view --raw -o jsonpath='{.contexts[?(@.name=="'"${CURRENT_CONTEXT}"'")].context.cluster}')"
APISERVER="$(kubectl config view --raw -o jsonpath='{.clusters[?(@.name=="'"${CLUSTER_NAME}"'")].cluster.server}')"
CA_DATA="$(kubectl config view --raw -o jsonpath='{.clusters[?(@.name=="'"${CLUSTER_NAME}"'")].cluster.certificate-authority-data}')"
CA_PATH="$(kubectl config view --raw -o jsonpath='{.clusters[?(@.name=="'"${CLUSTER_NAME}"'")].cluster.certificate-authority}')"

if [[ -z "$CLUSTER_NAME" || -z "$APISERVER" ]]; then
  echo "Cannot resolve current kubectl cluster settings" >&2
  exit 1
fi

install -d -m 0750 "$OUTPUT_DIR"

kubectl -n "$SA_NAMESPACE" create token "$SERVICE_ACCOUNT" --duration "$DURATION" > "$TOKEN_FILE"
chmod 0600 "$TOKEN_FILE"

if [[ -n "$CA_DATA" ]]; then
  printf '%s' "$CA_DATA" | base64 -d > "$CA_FILE"
elif [[ -n "$CA_PATH" && -f "$CA_PATH" ]]; then
  install -m 0644 "$CA_PATH" "$CA_FILE"
else
  echo "Cannot find Kubernetes cluster CA in current kubeconfig" >&2
  exit 1
fi
chmod 0644 "$CA_FILE"

printf '%s\n' "$APISERVER" > "$API_URL_FILE"
chmod 0644 "$API_URL_FILE"

echo "Wrote token: $TOKEN_FILE"
echo "Wrote CA: $CA_FILE"
echo "Wrote API URL: $API_URL_FILE"
echo "Use kubernetes_api_url: \"${APISERVER}\" in certs_scanner_exporter.yml"
