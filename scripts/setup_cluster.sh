#!/usr/bin/env bash
# Create the kind cluster "sentrymesh" with its own kubeconfig and apply the demo manifests.
# Usage: scripts/setup_cluster.sh [--audit]
set -euo pipefail
cd "$(dirname "$0")/.."
PROJECT_DIR="$(pwd)"
export KUBECONFIG="$PROJECT_DIR/sentrymesh.kubeconfig"
mkdir -p runtime

CONFIG="kind/cluster.yaml"
if [ "${1:-}" = "--audit" ]; then
  CONFIG="$(mktemp)"
  sed "s#__PROJECT_DIR__#$PROJECT_DIR#g" kind/cluster-audit.yaml > "$CONFIG"
  : > runtime/audit.log
fi

if kind get clusters | grep -qx sentrymesh; then
  echo "kind cluster 'sentrymesh' already exists; reusing it."
  kind export kubeconfig --name sentrymesh --kubeconfig "$KUBECONFIG"
else
  kind create cluster --name sentrymesh --kubeconfig "$KUBECONFIG" --config "$CONFIG"
fi

kubectl config use-context kind-sentrymesh >/dev/null
CTX="$(kubectl config current-context)"
if [ "$CTX" != "kind-sentrymesh" ]; then echo "Wrong context: $CTX. Stopping." >&2; exit 1; fi

kubectl apply -f kind/demo/namespace.yaml
kubectl apply -f kind/demo/
kubectl -n sentrymesh-demo rollout status deployment --timeout=180s || true
kubectl -n sentrymesh-demo get pods
echo "Done. Use: export KUBECONFIG=$KUBECONFIG"
