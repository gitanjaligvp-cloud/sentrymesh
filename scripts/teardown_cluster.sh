#!/usr/bin/env bash
# Delete only the kind cluster this project created.
set -euo pipefail
cd "$(dirname "$0")/.."
kind delete cluster --name sentrymesh --kubeconfig ./sentrymesh.kubeconfig
