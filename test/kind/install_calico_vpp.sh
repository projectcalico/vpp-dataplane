#!/bin/bash
set -o errexit

VERBOSE=${VERBOSE:-false}
WAIT=${WAIT:-false}

SCRIPTDIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" >/dev/null 2>&1 && pwd )"

if [ "${VERBOSE}" == "true" ]; then
set -x
fi

: "${CLUSTER_NAME:?Set CLUSTER_NAME to the kind cluster to install}"
KIND=${KIND:-kind}
# Give both this script and the overlay a kubeconfig scoped to the named kind
# cluster, even if the caller's current context points at another cluster.
kind_kubeconfig=$(mktemp)
trap 'rm -f "$kind_kubeconfig"' EXIT
${KIND} get kubeconfig --name "${CLUSTER_NAME}" > "$kind_kubeconfig"
export KUBECONFIG="$kind_kubeconfig"
kubectl --context "kind-${CLUSTER_NAME}" --request-timeout=10s get --raw=/readyz > /dev/null

kubectl apply --server-side -f "https://raw.githubusercontent.com/projectcalico/calico/${TIGERA_OPERATOR_VERSION}/manifests/tigera-operator.yaml"

for crd in installations.operator.tigera.io apiservers.operator.tigera.io; do
  kubectl wait --for=create --for=condition=Established "crd/${crd}" --timeout=180s
done

export TAG=${TAG:-latest}

export CALICO_AGENT_IMAGE=localhost:5000/calicovpp/agent:${TAG}
export MULTINET_MONITOR_IMAGE=localhost:5000/calicovpp/multinet-monitor:${TAG}
if [[ "${DEBUG}" = "true" ]]; then
	export CALICO_VPP_IMAGE=localhost:5000/calicovpp/vpp:dbg-${TAG}
else
	export CALICO_VPP_IMAGE=localhost:5000/calicovpp/vpp:${TAG}
fi

export IMAGE_PULL_POLICY=Always # Always Never IfNotPresent
export CALICOVPP_ENABLE_MEMIF=true
export CALICOVPP_ENABLE_VCL=true
export CALICOVPP_PROMETHEUS_ENABLED=true
export CALICOVPP_LOG_LEVEL=debug

# ---------------- interfaces ----------------
export CALICOVPP_MAIN_INTERFACE=eth0
export CALICOVPP_INTERFACES='{
    "defaultPodIfSpec": {
      "rx": 1,
      "tx": 1,
      "rxqsz": 128,
      "txqsz": 128,
      "isl3": true,
      "rxMode": "interrupt"
    },
    "vppHostTapSpec": {
      "rx": 1,
      "tx": 1,
      "rxqsz": 512,
      "txqsz": 512,
      "isl3": false,
      "rxMode": "interrupt"
    },
  "uplinkInterfaces": [
    {
      "interfaceName": "eth0",
      "vppDriver": "af_packet",
      "rxMode": "interrupt"
    }
  ]
}'

export CALICO_ENCAPSULATION_V4=IPIP # VXLAN IPIP None
export CALICO_ENCAPSULATION_V6=VXLAN # VXLAN IPIP None

export CALICO_NAT_OUTGOING=Enabled
export CALICOVPP_DISABLE_HUGEPAGES=true

CNAT_SESSION_CLEANUP_TIMEOUT=${CNAT_SESSION_CLEANUP_TIMEOUT:-}
CNAT_CONFIG_BLOCK=""
if [[ -n "$CNAT_SESSION_CLEANUP_TIMEOUT" ]]; then
    CNAT_CONFIG_BLOCK="cnat {
  session-cleanup-timeout ${CNAT_SESSION_CLEANUP_TIMEOUT}
}"
fi

export CALICOVPP_CONFIG_TEMPLATE="unix {
  nodaemon
  full-coredump
  log /var/run/vpp/vpp.log
  cli-listen /var/run/vpp/cli.sock
  pidfile /run/vpp/vpp.pid
}
cpu {
  workers 0
}
socksvr {
  socket-name /var/run/vpp/vpp-api.sock
}
buffers {
  buffers-per-numa 16384
  page-size 4K
}
plugins {
    plugin default { enable }
    plugin dpdk_plugin.so { disable }
}
${CNAT_CONFIG_BLOCK}
"

CALICOVPP_APPLY=true "${SCRIPTDIR}/../../yaml/overlays/dev/kustomize.sh" up

if [ "${WAIT}" == "true" ]; then
kubectl wait --for=condition=Ready nodes --all --timeout=600s
fi
