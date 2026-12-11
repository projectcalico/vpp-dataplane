# Testing with kind

## Calico Kubernetes versions matrix

The table shows Kubernetes versions tested by each Calico minor release and
the kind versions that default to those Kubernetes minors.

- Calico version `3.X`
- k8s versions `1.X`
- kind versions `0.X`

| k8s  | 3.33 | 3.32 | 3.31 | 3.30 | 3.29 | 3.28 | 3.27 | 3.26 | Kind      |
| :--: | :--: | :--: | :--: | :--: | :--: | :--: | :--: | :--: | :-------: |
| 1.37 |  X   |      |      |      |      |      |      |      | 0.33      |
| 1.36 |  X   |  X   |  X   |  X   |      |      |      |      | 0.32      |
| 1.35 |  X   |  X   |  X   |  X   |      |      |      |      | 0.31      |
| 1.34 |      |  X   |  X   |  X   |      |      |      |      | 0.30      |
| 1.33 |      |      |  X   |  X   |      |      |      |      | 0.29      |
| 1.32 |      |      |  X   |  X   |  X   |      |      |      | 0.26-0.28 |
| 1.31 |      |      |      |  X   |  X   |      |      |      | 0.24-0.25 |
| 1.30 |      |      |      |  X   |  X   |   X  |      |      | 0.23      |
| 1.29 |      |      |      |  X   |  X   |   X  |  X   |      | 0.21-0.22 |
| 1.28 |      |      |      |      |      |   X  |  X   |  X   | 0.20      |
| 1.27 |      |      |      |      |      |   X  |  X   |  X   | 0.19      |
| 1.26 |      |      |      |      |      |      |      |  X   | 0.18      |
| 1.25 |      |      |      |      |      |      |      |  X   | 0.16-0.17 |
| 1.24 |      |      |      |      |      |      |      |  X   | 0.15      |

[Source](https://docs.tigera.io/calico/latest/getting-started/kubernetes/requirements#kubernetes-requirements)

## Validating a Calico upgrade with kind

Update `KIND_CALICO_VERSION` in `test/kind/Makefile` and select a compatible
`KIND_VERSION` in `common.mk` using the matrix above. Run `make test` for the
Go and VPP integration suites, then run the kind networking tests from the
repository root with a dedicated kubeconfig.

```sh
export KUBECONFIG="$(mktemp)"
make kind CLUSTER_NAME=calico-vpp-upgrade
kubectl -n calico-vpp-dataplane rollout status ds/calico-vpp-node --timeout=10m
kubectl wait --for=condition=Ready nodes --all --timeout=10m
make run-main-tests
make run-tests-v6
make kind-rm-cluster CLUSTER_NAME=calico-vpp-upgrade
```

## Upgrading from Calico v3.32

Roll out the updated Calico VPP agent on all nodes before upgrading Felix
to Calico v3.33. The updated agent accepts host metadata from both releases.
Once the agent rollout is ready, upgrade Calico. To roll back both components,
roll back Calico to v3.32 first, then roll back the agent.
