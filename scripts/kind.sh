#!/usr/bin/env bash
# Installs the chart on a throwaway kind cluster, for every tenant and for one, and calls it as Rampart does. IMAGE is a tag of the image that kind
# was given (kind load docker-image). It runs in CI.
#
# It refuses to run unless the current kubectl context is a local kind cluster.
set -euo pipefail
: "${IMAGE:?the image, as repository:tag}"
here=$(cd "$(dirname "$0")/.." && pwd)
chart="$here/charts/rampart-tracker-github"
ctx=$(kubectl config current-context)
server=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
case "$ctx" in kind-*) ;; *) echo "refusing to run on context '$ctx': this test only runs on a kind cluster" >&2; exit 2 ;; esac
case "$server" in https://127.0.0.1:*|https://localhost:*) ;; *) echo "refusing to run against '$server': not a local API server" >&2; exit 2 ;; esac

forward=
trap '[ -z "$forward" ] || kill "$forward" 2>/dev/null || true' EXIT
trap 'kubectl -n tools get all,events 2>&1 | tail -40; kubectl -n tools logs --all-containers --prefix -l app.kubernetes.io/part-of=rampart --tail=40 2>&1 | tail -40' ERR
common=(--namespace tools --set "image.repository=${IMAGE%:*}" --set "image.tag=${IMAGE##*:}" --set image.pullPolicy=Never --wait --timeout 3m)

kubectl create namespace tools
kubectl create namespace acme
kubectl apply --server-side -f "$here/testdata/crds"
kubectl wait --for=condition=Established crd/clusterexternaltrackers.rampart.aspm.dev crd/externaltrackers.rampart.aspm.dev --timeout=60s

helm install every "$chart" "${common[@]}" --set fullnameOverride=every
helm install one "$chart" "${common[@]}" --set fullnameOverride=one --set tracker.scope=namespace --set tracker.namespace=acme --set replicaCount=2
kubectl get clusterexternaltracker every -o jsonpath='{.spec}{"\n"}'
kubectl -n acme get externaltracker one -o jsonpath='{.spec}{"\n"}'

for name in every one; do
  kubectl -n tools port-forward "svc/$name" 50551:50051 >/dev/null & forward=$!
  for _ in $(seq 1 30); do (exec 3<>/dev/tcp/127.0.0.1/50551) 2>/dev/null && break; sleep 1; done
  (cd "$here" && LIVE_ADDR=127.0.0.1:50551 go test -tags live -run TestSmoke -v -count=1 .)
  kill "$forward"; wait "$forward" 2>/dev/null || true; forward=
done
echo "OK"
