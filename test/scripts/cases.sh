#!/bin/bash

# Copyright (c) 2020 Cisco and/or its affiliates.
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at:
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

SCRIPTDIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" >/dev/null 2>&1 && pwd )"
source $SCRIPTDIR/cases_util.sh

# This file contains integration test scenarios. They take the form
# of kubectl commands to be run on a running cluster with CNI and
# test framework installed

function test_vpp_restart_v4 ()
{
	load_parameters
	NS=iperf
	POD=iperf-client
	kill_local_vpp
	test "iperf ServiceName -P4" iperf -c iperf-service                              -t 1 -P4 -i1
	kill_local_agent
	test "iperf ServiceName -P4" iperf -c iperf-service                              -t 1 -P4 -i1
}

function test_vpp_restart_v6 ()
{
	load_parameters
	NS=iperf
	POD=iperf-client
	kill_local_vpp
	test "iperf ServiceName -P4" iperf -V -c iperf-service                           -t 1 -P4 -i1
	kill_local_agent
	test "iperf ServiceName -P4" iperf -V -c iperf-service                           -t 1 -P4 -i1
}

function test_snat_ip4 ()
{
	load_parameters
	NS=iperf
	POD=iperf-client-samehost
	configure_nodessh_ip4
	start_iperf4
	test "iperf 20.0.0.2 -P4" iperf -c 20.0.0.2                                      -t 1 -P1 -i1
	stop_iperf
	assert_test_output_contains "connected with 20.0.0.1"
}

function test_snat_ip6 ()
{
	load_parameters
	NS=iperf
	POD=iperf-client-samehost
	configure_nodessh_ip6
	start_iperf6
	test "iperf fd11::2 -P4" iperf -V -c fd11::2                                     -t 1 -P1 -i1
	stop_iperf
	assert_test_output_contains "connected with fd11::1"
}

function test_nodeport_ip4 ()
{
	load_parameters
	NS=iperf
	SVC=iperf-service-nodeport-v4
	PROTO=TCP
	configure_nodessh_ip4
	sshtest "Nodeport v4" iperf -c $(getNodeIP node1) -p $(getServiceNodePort) -t 1 -P1 -i1
	assert_test_output_contains_not "connect failed"
}

function test_nodeport_ip6 ()
{
	load_parameters
	NS=iperf
	SVC=iperf-service-nodeport-v6
	PROTO=TCP
	configure_nodessh_ip6
	sshtest "Nodeport v6" iperf -V -c $(getNodeIP node1) -p $(getServiceNodePort) -t 1 -P1 -i1
	assert_test_output_contains_not "connect failed"
}

function test_metallb ()
{
	if kubectl -n calico-vpp-dataplane exec -it $(kubectl -n calico-vpp-dataplane get pods -owide | awk '$0 ~  /node1/ {print $1}') gobgp global rib |grep 172.217.3.4/32; then
	  green "Assert OK (specific loadBalancerIP advertised)"
	else
	  red "Assert FAILED (specific loadBalancerIP not advertised)"
	fi
	if kubectl -n calico-vpp-dataplane exec -it $(kubectl -n calico-vpp-dataplane get pods -owide | awk '$0 ~  /node1/ {print $1}') gobgp global rib |grep 192.168.3.0/24; then
	  green "Assert OK (externalIPs advertised)"
	else
	  red "Assert FAILED (externalIPs not advertised)"
	fi
}

function test_ipv4 ()
{
	NS=iperf
	POD=iperf-client
	echo "--Cross node TCP tests--"
	test "DNS lookup" nslookup kubernetes.default
	test "iperf PodIP"           iperf -c $(NS=iperf POD=iperf-server onePodIP)      -t 1 -P1 -i1
	assert_test_output_contains_not "connect failed"
	test "iperf ServiceIP"       iperf -c $(NS=iperf SVC=iperf-service getClusterIP) -t 1 -P1 -i1
	assert_test_output_contains_not "connect failed"
	test "iperf ServiceName -P4" iperf -c iperf-service                              -t 1 -P4 -i1
	assert_test_output_contains_not "connect failed"

	echo "--Cross node UDP tests--"
	test "iperf PodIP"           iperf -c $(NS=iperf POD=iperf-server onePodIP)      -t 1 -P1 -i1 -u -l1000 -p5003
	assert_test_output_contains_not WARNING
	test "iperf ServiceIP"       iperf -c $(NS=iperf SVC=iperf-service getClusterIP) -t 1 -P1 -i1 -u -l1000 -p5003
	assert_test_output_contains_not WARNING
	test "iperf ServiceName -P4" iperf -c iperf-service                              -t 1 -P4 -i1 -u -l1000 -p5003
	assert_test_output_contains_not WARNING

	POD=iperf-client-samehost
	echo "--Same host TCP tests--"
	test "DNS lookup" nslookup kubernetes.default
	test "iperf PodIP"           iperf -c $(NS=iperf POD=iperf-server onePodIP)      -t 1 -P1 -i1
	assert_test_output_contains_not "connect failed"
	test "iperf ServiceIP"       iperf -c $(NS=iperf SVC=iperf-service getClusterIP) -t 1 -P1 -i1
	assert_test_output_contains_not "connect failed"
	test "iperf ServiceName -P4" iperf -c iperf-service                              -t 1 -P4 -i1
	assert_test_output_contains_not "connect failed"

	echo "--Same host UDP tests--"
	test "iperf PodIP"           iperf -c $(NS=iperf POD=iperf-server onePodIP)      -t 1 -P1 -i1 -u -l1000 -p5003
	assert_test_output_contains_not WARNING
	test "iperf ServiceIP"       iperf -c $(NS=iperf SVC=iperf-service getClusterIP) -t 1 -P1 -i1 -u -l1000 -p5003
	assert_test_output_contains_not WARNING
	test "iperf ServiceName -P4" iperf -c iperf-service                              -t 1 -P4 -i1 -u -l1000 -p5003
	assert_test_output_contains_not WARNING
}

function test_ipv6 ()
{
	NS=iperf
	POD=iperf-client
	echo "--Cross node TCP tests--"
	test "DNS lookup" nslookup kubernetes.default
	test "iperf PodIP"           iperf -V -c $(NS=iperf POD=iperf-server onePodIP_V6)      -t 1 -P1 -i1
	test "iperf ServiceIP"       iperf -V -c $(NS=iperf SVC=iperf-service-v6 getClusterIP) -t 1 -P1 -i1
	test "iperf ServiceName -P4" iperf -V -c iperf-service-v6                              -t 1 -P4 -i1

	echo "--Cross node UDP tests--"
	test "iperf PodIP"           iperf -V -c $(NS=iperf POD=iperf-server onePodIP_V6)      -t 1 -P1 -i1 -u -l1000 -p5003
	assert_test_output_contains_not WARNING
	test "iperf ServiceIP"       iperf -V -c $(NS=iperf SVC=iperf-service-v6 getClusterIP) -t 1 -P1 -i1 -u -l1000 -p5003
	assert_test_output_contains_not WARNING
	test "iperf ServiceName -P4" iperf -V -c iperf-service-v6                              -t 1 -P4 -i1 -u -l1000 -p5003
	assert_test_output_contains_not WARNING

	POD=iperf-client-samehost
	echo "--Same host tests--"
	test "DNS lookup" nslookup kubernetes.default
	test "iperf PodIP"           iperf -V -c $(NS=iperf POD=iperf-server onePodIP_V6)      -t 1 -P1 -i1
	test "iperf ServiceIP"       iperf -V -c $(NS=iperf SVC=iperf-service-v6 getClusterIP) -t 1 -P1 -i1
	test "iperf ServiceName -P4" iperf -V -c iperf-service-v6                              -t 1 -P4 -i1

	echo "--Same host UDP tests--"
	test "iperf PodIP"           iperf -V -c $(NS=iperf POD=iperf-server onePodIP_V6)      -t 1 -P1 -i1 -u -l1000 -p5003
	assert_test_output_contains_not WARNING
	test "iperf ServiceIP"       iperf -V -c $(NS=iperf SVC=iperf-service-v6 getClusterIP) -t 1 -P1 -i1 -u -l1000 -p5003
	assert_test_output_contains_not WARNING
	test "iperf ServiceName -P4" iperf -V -c iperf-service-v6                              -t 1 -P4 -i1 -u -l1000 -p5003
	assert_test_output_contains_not WARNING
}

function test_ipv4_vcl ()
{
	NS=iperf3-vcl
	POD=iperf3-client
	echo "--Cross node VCL TCP tests--"
	test "DNS lookup" nslookup kubernetes.default
	test "iperf PodIP"           iperf3-vcl -c $(NS=$NS POD=iperf3-server onePodIP)      -t 1 -P1 -i1
	assert_test_output_contains_not "connect failed"
	test "iperf ServiceIP"       iperf3-vcl -c $(NS=$NS SVC=iperf3-service getClusterIP) -t 1 -P1 -i1
	assert_test_output_contains_not "connect failed"
}

function test_policy_ipv4 ()
{
    NS=policy
    SVC=policy-service
    POLICY_SVC_IP=$(getClusterIP)

    # ---- Baseline: no policies, all traffic should be allowed ----
    echo "--Baseline: no policies--"
    POD=policy-client-samehost
    test "Baseline TCP same-node"    curl -s --max-time 3 http://${POLICY_SVC_IP}
    assert_test_output_contains "Welcome to nginx"

    POD=policy-client
    test "Baseline TCP cross-node"   curl -s --max-time 3 http://${POLICY_SVC_IP}
    assert_test_output_contains "Welcome to nginx"

    # ---- Calico: Ingress Deny All ----
    echo "--Calico ingress deny all--"
    cat <<EOF | apply_and_wait_policy
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: calico-ingress-deny-all
  namespace: policy
spec:
  selector: role == 'server'
  types: [Ingress]
  ingress: []
EOF

    POD=policy-client-samehost
    test_expect_fail "Calico ingress deny same-node"   curl -s --max-time 3 http://${POLICY_SVC_IP}

    POD=policy-client
    test_expect_fail "Calico ingress deny cross-node"  curl -s --max-time 3 http://${POLICY_SVC_IP}

    cat <<EOF | delete_and_wait_policy
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: calico-ingress-deny-all
  namespace: policy
EOF

    # ---- Calico: Ingress Allow TCP:80 from clients ----
    echo "--Calico ingress allow TCP:80--"
    cat <<EOF | apply_and_wait_policy
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: calico-ingress-allow-tcp80
  namespace: policy
spec:
  selector: role == 'server'
  ingress:
  - action: Allow
    protocol: TCP
    source:
      selector: role == 'client'
    destination:
      ports:
        - 80
EOF

    POD=policy-client-samehost
    test "Calico ingress allow TCP:80 same-node"   curl -s --max-time 3 http://${POLICY_SVC_IP}
    assert_test_output_contains "Welcome to nginx"

    POD=policy-client
    test "Calico ingress allow TCP:80 cross-node"  curl -s --max-time 3 http://${POLICY_SVC_IP}
    assert_test_output_contains "Welcome to nginx"

    cat <<EOF | delete_and_wait_policy
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: calico-ingress-allow-tcp80
  namespace: policy
EOF

    # ---- Calico: Egress Deny All ----
    echo "--Calico egress deny all--"
    cat <<EOF | apply_and_wait_policy
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: calico-egress-deny-all
  namespace: policy
spec:
  selector: role == 'client'
  types: [Egress]
  egress: []
EOF

    POD=policy-client-samehost
    test_expect_fail "Calico egress deny same-node"  curl -s --max-time 3 http://${POLICY_SVC_IP}

    POD=policy-client
    test_expect_fail "Calico egress deny cross-node"  curl -s --max-time 3 http://${POLICY_SVC_IP}

    cat <<EOF | delete_and_wait_policy
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: calico-egress-deny-all
  namespace: policy
EOF

    # ---- Calico: Egress Allow TCP:80 to server pods (post-DNAT) ----
    # Policy is enforced post-DNAT: destination is the backend pod IP, not the ClusterIP.
    echo "--Calico egress allow TCP:80 (post-DNAT selector)--"
    cat <<EOF | apply_and_wait_policy
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: calico-egress-allow-tcp80
  namespace: policy
spec:
  selector: role == 'client'
  egress:
  - action: Allow
    protocol: TCP
    destination:
      selector: role == 'server'
      ports:
        - 80
EOF

    POD=policy-client-samehost
    test "Calico egress allow TCP:80 same-node"   curl -s --max-time 3 http://${POLICY_SVC_IP}
    assert_test_output_contains "Welcome to nginx"

    POD=policy-client
    test "Calico egress allow TCP:80 cross-node"  curl -s --max-time 3 http://${POLICY_SVC_IP}
    assert_test_output_contains "Welcome to nginx"

    cat <<EOF | delete_and_wait_policy
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: calico-egress-allow-tcp80
  namespace: policy
EOF

    # ---- Kubernetes NetworkPolicy: Ingress Deny All ----
    echo "--K8s ingress deny all--"
    cat <<EOF | apply_and_wait_policy
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: k8s-ingress-deny-all
  namespace: policy
spec:
  podSelector:
    matchLabels:
      role: server
  policyTypes:
    - Ingress
EOF

    POD=policy-client-samehost
    test_expect_fail "K8s ingress deny same-node"   curl -s --max-time 3 http://${POLICY_SVC_IP}

    POD=policy-client
    test_expect_fail "K8s ingress deny cross-node"  curl -s --max-time 3 http://${POLICY_SVC_IP}

    cat <<EOF | delete_and_wait_policy
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: k8s-ingress-deny-all
  namespace: policy
EOF

    # ---- Kubernetes NetworkPolicy: Ingress Allow TCP:80 from clients ----
    # One K8s pair to verify the K8s→Calico translation in the agent; VPP path is
    # identical to Calico policies so we don't repeat egress/deny variants.
    echo "--K8s ingress allow TCP:80--"
    cat <<EOF | apply_and_wait_policy
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: k8s-ingress-allow-tcp80
  namespace: policy
spec:
  podSelector:
    matchLabels:
      role: server
  policyTypes:
    - Ingress
  ingress:
  - from:
    - podSelector:
        matchLabels:
          role: client
    ports:
    - protocol: TCP
      port: 80
EOF

    POD=policy-client-samehost
    test "K8s ingress allow TCP:80 same-node"   curl -s --max-time 3 http://${POLICY_SVC_IP}
    assert_test_output_contains "Welcome to nginx"

    POD=policy-client
    test "K8s ingress allow TCP:80 cross-node"  curl -s --max-time 3 http://${POLICY_SVC_IP}
    assert_test_output_contains "Welcome to nginx"

    cat <<EOF | delete_and_wait_policy
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: k8s-ingress-allow-tcp80
  namespace: policy
EOF

    # ---- Session tracking: established session survives a mid-flight deny policy ----
    # Start a rate-limited download before applying the deny policy so the TCP session
    # is active in VPP's session table when the policy lands. Existing sessions should
    # continue (stateful enforcement); only new connections should be dropped.
    echo "--Session tracking: established session survives new deny policy--"
    POD=policy-client-samehost

    # --limit-rate 100 means ~8s to transfer nginx's ~800-byte response, giving enough
    # time to apply the policy mid-flight.
    kubectl exec -n $NS $POD -- sh -c \
        "nohup curl -s --max-time 30 --limit-rate 100 http://${POLICY_SVC_IP}/ \
         -o /tmp/session_track.out 2>/tmp/session_track.err &"
    sleep 1  # Allow TCP handshake and session entry to be created in VPP

    # Apply ingress deny-all while the session is in flight
    cat <<EOF | apply_and_wait_policy
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: calico-session-deny
  namespace: policy
spec:
  selector: role == 'server'
  types: [Ingress]
  ingress: []
EOF

    # New connections must be blocked immediately
    test_expect_fail "New connection denied while session active"   curl -s --max-time 3 http://${POLICY_SVC_IP}

    # Wait for the in-flight download to finish (started ~5s ago, running for ~8s total)
    sleep 6

    # The established session should have completed and delivered the response
    echo "-----------TESTCASE Established session completed successfully-----------" > $LAST_TEST_LOGFILE
    kubectl exec -n $NS $POD -- cat /tmp/session_track.out >> $LAST_TEST_LOGFILE 2>&1
    cat $LAST_TEST_LOGFILE >> $LOGFILE
    assert_test_output_contains "Welcome to nginx"

    cat <<EOF | delete_and_wait_policy
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: calico-session-deny
  namespace: policy
EOF

    # ---- Cleanup & verify connectivity restored ----
    echo "--Cleanup: verify all policies removed--"
    kubectl -n policy delete networkpolicies.networking.k8s.io --all --ignore-not-found || TEST_FAILED=1
    kubectl -n policy delete networkpolicies.projectcalico.org --all --ignore-not-found || TEST_FAILED=1
    sleep ${POLICY_PROPAGATION_DELAY:-3}

    POD=policy-client
    test "Post-cleanup TCP cross-node" curl -s --max-time 3 http://${POLICY_SVC_IP}
    assert_test_output_contains "Welcome to nginx"
}

function test_nat_ipv4 ()
{
       NS=nat
       SVC=nat-service
       NAT_SVC_IP=$(getClusterIP)
       SVC=nat-udp-service
       NAT_UDP_SVC_IP=$(getClusterIP)

       echo "--DNAT same-node TCP: client -> ClusterIP -> nginx--"
       POD=nat-client-samehost
       test "DNAT same-node via ClusterIP (TCP)"    curl -s --max-time 3 http://${NAT_SVC_IP}
       assert_test_output_contains "Welcome to nginx"

       echo "--DNAT same-node DNS+TCP: client -> ServiceName -> nginx--"
       test "DNAT same-node via ServiceName (DNS)"  curl -s --max-time 3 http://nat-service
       assert_test_output_contains "Welcome to nginx"

       echo "--DNAT same-node UDP: client -> ClusterIP -> echo server--"
       test "DNAT same-node via ClusterIP (UDP)"    sh -c "echo hello | nc -u -w2 ${NAT_UDP_SVC_IP} 9999"
       assert_test_output_contains "hello"

       echo "--DNAT cross-node TCP: client -> ClusterIP -> nginx--"
       POD=nat-client
       test "DNAT cross-node via ClusterIP (TCP)"   curl -s --max-time 3 http://${NAT_SVC_IP}
       assert_test_output_contains "Welcome to nginx"

       echo "--DNAT cross-node DNS+TCP: client -> ServiceName -> nginx--"
       test "DNAT cross-node via ServiceName (DNS)" curl -s --max-time 3 http://nat-service
       assert_test_output_contains "Welcome to nginx"

       echo "--DNAT cross-node UDP: client -> ClusterIP -> echo server--"
       test "DNAT cross-node via ClusterIP (UDP)"   sh -c "echo hello | nc -u -w2 ${NAT_UDP_SVC_IP} 9999"
       assert_test_output_contains "hello"

       echo "--ICMP same-node: client -> pod IP--"
       POD=nat-server
       NAT_SERVER_POD_IP=$(getPodIP)
       POD=nat-client-samehost
       test "ICMP same-node (ping pod)"             ping -c 1 -W 3 ${NAT_SERVER_POD_IP}
       assert_test_output_contains "1 received"

       echo "--ICMP cross-node: client -> pod IP--"
       POD=nat-client
       test "ICMP cross-node (ping pod)"            ping -c 1 -W 3 ${NAT_SERVER_POD_IP}
       assert_test_output_contains "1 received"

       echo "--Hairpin NAT: pod -> service -> itself--"
       POD=nat-hairpin
       SVC=nat-hairpin-service
       NAT_HAIRPIN_SVC_IP=$(getClusterIP)
       test "Hairpin NAT (pod via service to itself)"  curl -s -o /dev/null -w "%{http_code}" --max-time 3 http://${NAT_HAIRPIN_SVC_IP}:8080
       assert_test_output_contains "200"

       echo "--NodePort DNAT: pod -> nodeIP:nodePort -> nginx--"
       SVC=nat-nodeport-service
       PROTO=TCP
       NAT_NODEPORT=$(getServiceNodePort)
       NAT_SERVER_NODE=$(kubectl get pods -n nat -l app=nat-server -o jsonpath='{.items[0].spec.nodeName}')
       NAT_SERVER_NODE_IP=$(getNodeIP ${NAT_SERVER_NODE})

       POD=nat-client
       test "NodePort DNAT cross-node"               curl -s --max-time 3 http://${NAT_SERVER_NODE_IP}:${NAT_NODEPORT}
       assert_test_output_contains "Welcome to nginx"

       POD=nat-client-samehost
       test "NodePort DNAT same-node"                curl -s --max-time 3 http://${NAT_SERVER_NODE_IP}:${NAT_NODEPORT}
       assert_test_output_contains "Welcome to nginx"

       echo "--SNAT: pod -> outside cluster--"
       POD=nat-client
       test "SNAT external connectivity"             curl -fsS --max-time 3 http://checkip.amazonaws.com

       echo "--ICMP SNAT: pod -> outside cluster--"
       test "ICMP SNAT external connectivity"        ping -c 1 -W 3 8.8.8.8
       assert_test_output_contains "1 received"
}

function test_nat_policy_ipv4 ()
{
    NS=nat-policy
    SVC=np-service
    NP_SVC_IP=$(getClusterIP)
    SVC=np-udp-service
    NP_UDP_SVC_IP=$(getClusterIP)
    SVC=np-hairpin-service
    NP_HAIRPIN_SVC_IP=$(getClusterIP)

    # ---- Baseline: no policies, all DNAT traffic should pass ----
    echo "--Baseline: no policies--"
    POD=np-client-samehost
    test "NP baseline DNAT same-node TCP"   curl -s --max-time 3 http://${NP_SVC_IP}
    assert_test_output_contains "Welcome to nginx"

    POD=np-client
    test "NP baseline DNAT cross-node TCP"  curl -s --max-time 3 http://${NP_SVC_IP}
    assert_test_output_contains "Welcome to nginx"

    # ---- Group 1: DNAT + Calico ingress deny on server ----
    echo "--DNAT + Calico ingress deny all on server--"
    cat <<EOF | apply_and_wait_policy
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: calico-ingress-deny-all
  namespace: nat-policy
spec:
  selector: role == 'server'
  types: [Ingress]
  ingress: []
EOF

    POD=np-client-samehost
    test_expect_fail "DNAT + Calico ingress deny same-node"   curl -s --max-time 3 http://${NP_SVC_IP}

    POD=np-client
    test_expect_fail "DNAT + Calico ingress deny cross-node"  curl -s --max-time 3 http://${NP_SVC_IP}

    cat <<EOF | delete_and_wait_policy
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: calico-ingress-deny-all
  namespace: nat-policy
EOF

    # ---- Group 1b: DNAT + Calico ingress allow TCP:80 from clients ----
    echo "--DNAT + Calico ingress allow TCP:80 from clients--"
    cat <<EOF | apply_and_wait_policy
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: calico-ingress-allow-tcp80
  namespace: nat-policy
spec:
  selector: role == 'server'
  ingress:
  - action: Allow
    protocol: TCP
    source:
      selector: role == 'client'
    destination:
      ports:
        - 80
EOF

    POD=np-client-samehost
    test "DNAT + Calico ingress allow TCP:80 same-node"   curl -s --max-time 3 http://${NP_SVC_IP}
    assert_test_output_contains "Welcome to nginx"

    POD=np-client
    test "DNAT + Calico ingress allow TCP:80 cross-node"  curl -s --max-time 3 http://${NP_SVC_IP}
    assert_test_output_contains "Welcome to nginx"

    cat <<EOF | delete_and_wait_policy
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: calico-ingress-allow-tcp80
  namespace: nat-policy
EOF

    # ---- Group 2: DNAT + Calico egress deny on client ----
    echo "--DNAT + Calico egress deny all on client--"
    cat <<EOF | apply_and_wait_policy
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: calico-egress-deny-all
  namespace: nat-policy
spec:
  selector: role == 'client'
  types: [Egress]
  egress: []
EOF

    POD=np-client-samehost
    test_expect_fail "DNAT + Calico egress deny same-node"   curl -s --max-time 3 http://${NP_SVC_IP}

    POD=np-client
    test_expect_fail "DNAT + Calico egress deny cross-node"  curl -s --max-time 3 http://${NP_SVC_IP}

    cat <<EOF | delete_and_wait_policy
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: calico-egress-deny-all
  namespace: nat-policy
EOF

    # ---- Group 2b: DNAT + Calico egress allow TCP:80 to server pods (post-DNAT) ----
    # Policy is enforced post-DNAT: destination is the backend pod IP, not the ClusterIP.
    echo "--DNAT + Calico egress allow TCP:80 (post-DNAT selector)--"
    cat <<EOF | apply_and_wait_policy
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: calico-egress-allow-tcp80
  namespace: nat-policy
spec:
  selector: role == 'client'
  egress:
  - action: Allow
    protocol: TCP
    destination:
      selector: role == 'server'
      ports:
        - 80
EOF

    POD=np-client-samehost
    test "DNAT + Calico egress allow TCP:80 same-node"   curl -s --max-time 3 http://${NP_SVC_IP}
    assert_test_output_contains "Welcome to nginx"

    POD=np-client
    test "DNAT + Calico egress allow TCP:80 cross-node"  curl -s --max-time 3 http://${NP_SVC_IP}
    assert_test_output_contains "Welcome to nginx"

    cat <<EOF | delete_and_wait_policy
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: calico-egress-allow-tcp80
  namespace: nat-policy
EOF

    # ---- Group 3: SNAT + Calico egress deny on client ----
    echo "--SNAT + Calico egress deny all on client--"
    cat <<EOF | apply_and_wait_policy
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: calico-egress-deny-all
  namespace: nat-policy
spec:
  selector: role == 'client'
  types: [Egress]
  egress: []
EOF

    POD=np-client
    test_expect_fail "SNAT + Calico egress deny external"   curl -s --max-time 3 http://1.1.1.1

    cat <<EOF | delete_and_wait_policy
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: calico-egress-deny-all
  namespace: nat-policy
EOF

    # ---- Group 3b: SNAT + Calico egress allow external ----
    echo "--SNAT + Calico egress allow external--"
    cat <<EOF | apply_and_wait_policy
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: calico-egress-allow-external
  namespace: nat-policy
spec:
  selector: role == 'client'
  egress:
  - action: Allow
    protocol: TCP
    destination:
      nets:
        - 1.1.1.1/32
      ports:
        - 80
EOF

    POD=np-client
    test "SNAT + Calico egress allow external"   curl -s --max-time 3 http://1.1.1.1
    assert_test_output_contains_not "curl: ("

    cat <<EOF | delete_and_wait_policy
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: calico-egress-allow-external
  namespace: nat-policy
EOF

    # ---- Group 4: Hairpin NAT + Calico ingress deny on hairpin pod ----
    echo "--Hairpin NAT + Calico ingress deny on pod--"
    cat <<EOF | apply_and_wait_policy
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: calico-hairpin-ingress-deny
  namespace: nat-policy
spec:
  selector: role == 'hairpin'
  types: [Ingress]
  ingress: []
EOF

    POD=np-hairpin
    test_expect_fail "Hairpin NAT + Calico ingress deny"   curl -s -o /dev/null -w "%{http_code}" --max-time 3 http://${NP_HAIRPIN_SVC_IP}:8080

    cat <<EOF | delete_and_wait_policy
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: calico-hairpin-ingress-deny
  namespace: nat-policy
EOF

    # ---- Group 4b: Hairpin NAT + Calico egress deny on hairpin pod ----
    echo "--Hairpin NAT + Calico egress deny on pod--"
    cat <<EOF | apply_and_wait_policy
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: calico-hairpin-egress-deny
  namespace: nat-policy
spec:
  selector: role == 'hairpin'
  types: [Egress]
  egress: []
EOF

    POD=np-hairpin
    test_expect_fail "Hairpin NAT + Calico egress deny"   curl -s -o /dev/null -w "%{http_code}" --max-time 3 http://${NP_HAIRPIN_SVC_IP}:8080

    cat <<EOF | delete_and_wait_policy
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: calico-hairpin-egress-deny
  namespace: nat-policy
EOF

    # ---- Group 5: ICMP + Calico ingress deny on server ----
    echo "--ICMP + Calico ingress deny on server--"
    POD=np-server
    NP_SERVER_POD_IP=$(getPodIP)

    cat <<EOF | apply_and_wait_policy
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: calico-icmp-ingress-deny
  namespace: nat-policy
spec:
  selector: role == 'server'
  types: [Ingress]
  ingress: []
EOF

    POD=np-client-samehost
    test_expect_fail "ICMP + Calico ingress deny same-node"   ping -c 1 -W 3 ${NP_SERVER_POD_IP}

    POD=np-client
    test_expect_fail "ICMP + Calico ingress deny cross-node"  ping -c 1 -W 3 ${NP_SERVER_POD_IP}

    cat <<EOF | delete_and_wait_policy
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: calico-icmp-ingress-deny
  namespace: nat-policy
EOF

    # ---- Group 5b: ICMP + Calico ingress allow ICMP from clients ----
    echo "--ICMP + Calico ingress allow ICMP from clients--"
    cat <<EOF | apply_and_wait_policy
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: calico-icmp-ingress-allow
  namespace: nat-policy
spec:
  selector: role == 'server'
  ingress:
  - action: Allow
    protocol: ICMP
    source:
      selector: role == 'client'
EOF

    POD=np-client-samehost
    test "ICMP + Calico ingress allow same-node"   ping -c 1 -W 3 ${NP_SERVER_POD_IP}
    assert_test_output_contains "1 received"

    POD=np-client
    test "ICMP + Calico ingress allow cross-node"  ping -c 1 -W 3 ${NP_SERVER_POD_IP}
    assert_test_output_contains "1 received"

    cat <<EOF | delete_and_wait_policy
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: calico-icmp-ingress-allow
  namespace: nat-policy
EOF

    # ---- Cleanup & verify connectivity restored ----
    echo "--Cleanup: verify all policies removed--"
    kubectl -n nat-policy delete networkpolicies.networking.k8s.io --all --ignore-not-found || TEST_FAILED=1
    kubectl -n nat-policy delete networkpolicies.projectcalico.org --all --ignore-not-found || TEST_FAILED=1
    sleep ${POLICY_PROPAGATION_DELAY:-3}

    POD=np-client
    SVC=np-service
    NP_SVC_IP=$(getClusterIP)
    test "NP post-cleanup DNAT cross-node" curl -s --max-time 3 http://${NP_SVC_IP}
    assert_test_output_contains "Welcome to nginx"
}

function test_hep_ipv4 ()
{
    NS=hep

    HEP_NODE=$(kubectl get pods -n hep hep-host-listener -o jsonpath='{.spec.nodeName}')
    HEP_NODE_IP=$(getNodeIP ${HEP_NODE})

    SVC=hep-nodeport-service
    PROTO=TCP
    HEP_NODEPORT=$(getServiceNodePort)

    POD=hep-client

    # ---- Test 1: Terminated traffic ----
    # Empty HEP activates the tap policy plane with default-deny on all non-failsafe terminated traffic.

    echo "--Terminated baseline: pod can reach host port 7777--"
    test "Terminated baseline (host reachable)"    curl -s --max-time 3 http://${HEP_NODE_IP}:7777
    assert_test_output_contains "hep-listener"

    echo "--Empty HEP: terminated traffic blocked--"
    cat <<EOF | kubectl apply -f -
apiVersion: projectcalico.org/v3
kind: HostEndpoint
metadata:
  name: hep-wildcard
  labels:
    host-endpoint: enabled
spec:
  node: ${HEP_NODE}
  interfaceName: "*"
  expectedIPs:
    - "${HEP_NODE_IP}"
EOF
    sleep ${POLICY_PROPAGATION_DELAY:-3}

    test_expect_fail "Terminated blocked by empty HEP"    curl -s --max-time 3 http://${HEP_NODE_IP}:7777

    # ---- Test 1b: HEP + explicit allow policy restores terminated traffic ----
    # Add an allow rule to the still-active HEP. Proves user-defined tap policies
    # are evaluated — if policies were silently dropped, the default-deny would still block.
    echo "--HEP + explicit allow TCP:7777: terminated traffic allowed--"
    cat <<EOF | kubectl apply -f -
apiVersion: projectcalico.org/v3
kind: GlobalNetworkPolicy
metadata:
  name: hep-allow-terminated-tcp7777
spec:
  selector: host-endpoint == 'enabled'
  applyOnForward: false
  types:
    - Ingress
  ingress:
    - action: Allow
      protocol: TCP
      destination:
        ports:
          - 7777
EOF
    sleep ${POLICY_PROPAGATION_DELAY:-3}

    test "Terminated allowed by explicit policy"    curl -s --max-time 3 http://${HEP_NODE_IP}:7777
    assert_test_output_contains "hep-listener"

    kubectl delete globalnetworkpolicy hep-allow-terminated-tcp7777 --ignore-not-found
    kubectl delete hostendpoint hep-wildcard --ignore-not-found
    sleep ${POLICY_PROPAGATION_DELAY:-3}

    test "Terminated restored after HEP delete"    curl -s --max-time 3 http://${HEP_NODE_IP}:7777
    assert_test_output_contains "hep-listener"

    # ---- Test 2: Forwarded traffic (applyOnForward) ----
    # HEP + GlobalNetworkPolicy with applyOnForward=true enforces on the uplink
    # (ForwardTiers, invertRxTx=1) — a distinct VPP path from the tap policy plane.
    # The policy denies the nodePort itself (traffic arrives on the uplink before DNAT,
    # so the destination port seen is the nodePort, not the backend port 80).

    echo "--Forward baseline: NodePort reachable--"
    test "Forward baseline (NodePort works)"    curl -s --max-time 3 http://${HEP_NODE_IP}:${HEP_NODEPORT}
    assert_test_output_contains "Welcome to nginx"

    echo "--HEP + applyOnForward policy: forwarded traffic blocked--"
    # Policy is evaluated post-DNAT: the destination port seen by the forward policy
    # is the backend port (80), not the nodePort. See docs/policies/host_endpoints.md.
    cat <<EOF | kubectl apply -f -
apiVersion: projectcalico.org/v3
kind: HostEndpoint
metadata:
  name: hep-wildcard
  labels:
    host-endpoint: enabled
spec:
  node: ${HEP_NODE}
  interfaceName: "*"
  expectedIPs:
    - "${HEP_NODE_IP}"
---
apiVersion: projectcalico.org/v3
kind: GlobalNetworkPolicy
metadata:
  name: hep-deny-forward-tcp80
spec:
  selector: host-endpoint == 'enabled'
  applyOnForward: true
  types:
    - Ingress
  ingress:
    - action: Deny
      protocol: TCP
      destination:
        ports:
          - 80
EOF
    sleep ${POLICY_PROPAGATION_DELAY:-3}

    test_expect_fail "Forward blocked by applyOnForward policy"    curl -s --max-time 3 http://${HEP_NODE_IP}:${HEP_NODEPORT}

    kubectl delete globalnetworkpolicy hep-deny-forward-tcp80 --ignore-not-found
    kubectl delete hostendpoint hep-wildcard --ignore-not-found
    sleep ${POLICY_PROPAGATION_DELAY:-3}

    test "Forward restored after policy+HEP delete"    curl -s --max-time 3 http://${HEP_NODE_IP}:${HEP_NODEPORT}
    assert_test_output_contains "Welcome to nginx"
}

if [ $# = 0 ]; then
	echo "Usage"
	for f in $(declare -F); do
		if [[ x$(echo $f | grep -e "^test_" ) != x ]]; then
			echo "cases $(echo $f | sed s/test_//g)"
		fi
	done
else
	mkdir -p $LOG_DIR
	TEST_FAILED=0
	"test_$1" || TEST_FAILED=1
	exit "$TEST_FAILED"
fi
