// Copyright (C) 2026 Cisco Systems Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package watchers

import (
	"errors"
	"fmt"
	"net"
	"runtime"
	"slices"
	"syscall"
	"testing"

	"github.com/projectcalico/calico/felix/proto"
	"github.com/projectcalico/vpp-dataplane/v3/calico-vpp-agent/common"
	"github.com/projectcalico/vpp-dataplane/v3/config"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

func useRouteTestNamespace(t *testing.T) {
	t.Helper()
	runtime.LockOSThread()
	t.Cleanup(runtime.UnlockOSThread)
	originalNS, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { originalNS.Close() })
	testNS, err := netns.New()
	if errors.Is(err, syscall.EPERM) {
		t.Skip("creating a test network namespace requires CAP_SYS_ADMIN")
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		defer testNS.Close()
		if err := netns.Set(originalNS); err != nil {
			t.Errorf("restore network namespace: %v", err)
		}
	})
}

func newRouteTestLink(t *testing.T, name string) netlink.Link {
	t.Helper()
	tap := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, MTU: 1500}}
	if err := netlink.LinkAdd(tap); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(tap); err != nil {
		t.Fatal(err)
	}
	return tap
}

func routeTestUplink(t *testing.T, name, physicalNet string, main, ipv6 bool) config.UplinkStatus {
	t.Helper()
	tap := newRouteTestLink(t, name)
	index := tap.Attrs().Index
	host := byte(4 * index)
	addRouteTestAddress(t, tap, net.IPv4(192, 0, 2, host+1), net.CIDRMask(30, 32))
	uplink := config.UplinkStatus{
		LinkIndex: index, IsMain: main, Mtu: tap.Attrs().MTU, PhysicalNetworkName: physicalNet,
		FakeNextHopIP4: net.IPv4(192, 0, 2, host+2), FakeNextHopIP6: net.IPv6zero,
	}
	if ipv6 {
		addRouteTestAddress(t, tap, net.ParseIP(fmt.Sprintf("fd42:%x::1", index)), net.CIDRMask(64, 128))
		uplink.FakeNextHopIP6 = net.ParseIP(fmt.Sprintf("fd42:%x::2", index))
	}
	return uplink
}

func addRouteTestAddress(t *testing.T, link netlink.Link, ip net.IP, mask net.IPMask) {
	t.Helper()
	addr := &netlink.Addr{IPNet: &net.IPNet{IP: ip, Mask: mask}, Flags: unix.IFA_F_NODAD}
	if err := netlink.AddrAdd(link, addr); err != nil {
		t.Fatalf("add address %s to %s: %v", addr, link.Attrs().Name, err)
	}
}

func setRouteTestUplinks(t *testing.T, uplinks map[string]config.UplinkStatus) {
	t.Helper()
	previousInfo := common.VppManagerInfo
	t.Cleanup(func() { common.VppManagerInfo = previousInfo })
	common.VppManagerInfo = &config.VppManagerInfo{UplinkStatuses: uplinks}
}

func assertRouteTestCount(t *testing.T, watcher *RouteWatcher, cidr string, want int) []netlink.Route {
	t.Helper()
	_, dst, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatal(err)
	}
	family := netlink.FAMILY_V4
	if dst.IP.To4() == nil {
		family = netlink.FAMILY_V6
	}
	routes, err := netlink.RouteListFiltered(family, &netlink.Route{Dst: dst}, netlink.RT_FILTER_DST)
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != want || len(watcher.routes) != want {
		t.Fatalf("prefix %s has %d kernel routes and %d cached routes, want %d each", cidr, len(routes), len(watcher.routes), want)
	}
	for _, route := range routes {
		if watcher.routes[keyForRoute(route)] == nil {
			t.Fatalf("kernel route is missing from restore cache: %s", route)
		}
	}
	return routes
}

func TestRoutesForPrefixSelectsGatewaysByFamily(t *testing.T) {
	setRouteTestUplinks(t, map[string]config.UplinkStatus{
		"eth0": {LinkIndex: 2, FakeNextHopIP4: net.IPv4(192, 0, 2, 1), FakeNextHopIP6: net.IPv6zero},
		"eth1": {
			LinkIndex: 3, IsMain: true, FakeNextHopIP4: net.IPv4zero, FakeNextHopIP6: net.ParseIP("fe80::1"),
			UplinkAddresses: []*net.IPNet{{IP: net.ParseIP("2001:db8::2"), Mask: net.CIDRMask(64, 128)}},
		},
		"eth2": {LinkIndex: 4, FakeNextHopIP4: net.ParseIP("2001:db8::1"), FakeNextHopIP6: net.IPv4(192, 0, 2, 1)},
		"eth3": {LinkIndex: 5},
	})
	for _, tc := range []struct {
		cidr string
		link int
	}{
		{"10.96.0.0/12", 2},
		{"fd96::/112", 3},
	} {
		_, prefix, _ := net.ParseCIDR(tc.cidr)
		routes := routesForPrefix(prefix, nil)
		if len(routes) != 1 || routes[0].LinkIndex != tc.link {
			t.Errorf("routes for %s = %v, want one route through link %d", tc.cidr, routes, tc.link)
		}
	}
}

func TestIPv6ServiceRouteWithIPv4OnlyBackup(t *testing.T) {
	for _, tc := range []struct {
		name        string
		unreachable bool
	}{
		{name: "skip unspecified gateway"},
		{name: "continue after rejected gateway", unreachable: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useRouteTestNamespace(t)
			backup := routeTestUplink(t, "eth0", "", false, false)
			main := routeTestUplink(t, "eth1", "", true, true)
			if tc.unreachable {
				backup.FakeNextHopIP6 = net.ParseIP("fd43::1")
			}
			setRouteTestUplinks(t, map[string]config.UplinkStatus{"eth0": backup, "eth1": main})

			const cidr = "fd96::/112"
			_, prefix, _ := net.ParseCIDR(cidr)
			watcher := &RouteWatcher{}
			owner := routeOwner{source: serviceRoute, name: cidr}
			err := watcher.setRoutes(owner, routesForPrefix(prefix, nil))
			if (err != nil) != tc.unreachable {
				t.Errorf("install IPv6 service routes: %v, want gateway error: %v", err, tc.unreachable)
			}
			routes := assertRouteTestCount(t, watcher, cidr, 1)
			route := &routes[0]
			if route.LinkIndex != main.LinkIndex || !route.Gw.Equal(main.FakeNextHopIP6) || route.Priority != defaultIPv6RouteMetric {
				t.Fatalf("expected IPv6 service route through the main uplink: %s", route)
			}
			if err := netlink.RouteDel(route); err != nil {
				t.Fatal(err)
			}
			if err := watcher.RestoreAllRoutes(); (err != nil) != tc.unreachable {
				t.Fatalf("restore IPv6 service routes: %v, want gateway error: %v", err, tc.unreachable)
			}
			assertRouteTestCount(t, watcher, cidr, 1)
		})
	}
}

func TestIPv4ServiceRouteWithGatewaylessUplink(t *testing.T) {
	useRouteTestNamespace(t)
	tap := newRouteTestLink(t, "eth0")
	hostIP := net.IPv4(192, 0, 2, 10)
	addRouteTestAddress(t, tap, hostIP, net.CIDRMask(32, 32))
	state, err := config.LoadInterfaceConfigFromLinux(tap.Attrs().Name, config.IPFamilyV4)
	if err != nil {
		t.Fatal(err)
	}
	if routes := state.GetRoutes(); len(routes) != 0 {
		t.Fatalf("expected a gatewayless /32 uplink with no main-table routes, got %v", routes)
	}
	setRouteTestUplinks(t, map[string]config.UplinkStatus{
		"eth0": {
			LinkIndex: tap.Attrs().Index, IsMain: true, Mtu: tap.Attrs().MTU,
			FakeNextHopIP4: net.IPv4zero, FakeNextHopIP6: net.IPv6zero,
			UplinkAddresses: state.GetAddressesAsIPNet(),
		},
	})

	const cidr = "10.96.0.0/12"
	_, prefix, _ := net.ParseCIDR(cidr)
	dest := net.IPv4(10, 96, 0, 1)
	if routes, err := netlink.RouteGet(dest); !errors.Is(err, syscall.ENETUNREACH) {
		t.Fatalf("expected no path before installing the service route, got %v, %v", routes, err)
	}
	watcher := &RouteWatcher{}
	owner := routeOwner{source: serviceRoute, name: cidr}
	if err := watcher.setRoutes(owner, routesForPrefix(prefix, nil)); err != nil {
		t.Fatal(err)
	}
	routes := assertRouteTestCount(t, watcher, cidr, 1)
	if route := routes[0]; route.LinkIndex != tap.Attrs().Index || route.Gw != nil || route.Scope != netlink.SCOPE_LINK {
		t.Fatalf("expected a direct route through the /32 uplink, got %s", route)
	}
	if err := netlink.RouteDel(&routes[0]); err != nil {
		t.Fatal(err)
	}
	if err := watcher.RestoreAllRoutes(); err != nil {
		t.Fatal(err)
	}
	paths, err := netlink.RouteGet(dest)
	if err != nil || len(paths) != 1 || paths[0].LinkIndex != tap.Attrs().Index || !paths[0].Src.Equal(hostIP) {
		t.Fatalf("expected restored path through %s with source %s, got %v, %v", tap.Attrs().Name, hostIP, paths, err)
	}
}

func TestIPAMPoolRouteLifecycle(t *testing.T) {
	useRouteTestNamespace(t)
	setRouteTestUplinks(t, map[string]config.UplinkStatus{"main": routeTestUplink(t, "pool-tap", "", true, false)})

	const cidr = "10.30.0.0/24"
	watcher := &RouteWatcher{}
	initial := &proto.IPAMPool{Cidr: cidr}
	masquerading := &proto.IPAMPool{Cidr: cidr, Masquerade: true}
	loadBalancer := &proto.IPAMPool{Cidr: cidr, AllowedUses: []string{"LoadBalancer"}}
	for _, change := range []struct {
		old, new *proto.IPAMPool
		want     int
	}{
		{nil, initial, 1},
		{nil, initial, 1}, // A replayed add must leave one cached route.
		{initial, masquerading, 1},
		{masquerading, loadBalancer, 1},
		{loadBalancer, nil, 0},
		{nil, loadBalancer, 1},
		{loadBalancer, nil, 0},
		{loadBalancer, nil, 0}, // The kernel may already have removed it.
	} {
		if err := watcher.updateIPAMPoolRoutes(change.old, change.new); err != nil {
			t.Fatal(err)
		}
		assertRouteTestCount(t, watcher, cidr, change.want)
		if err := watcher.RestoreAllRoutes(); err != nil {
			t.Fatal(err)
		}
		assertRouteTestCount(t, watcher, cidr, change.want)
	}
}

func TestLoadBalancerPoolDeletesRecordedRoutes(t *testing.T) {
	for _, family := range []struct {
		name, cidr   string
		mainPriority int
	}{
		{"IPv4", "10.30.0.0/24", 0},
		{"IPv6", "fd20:2::/64", 1024},
	} {
		t.Run(family.name, func(t *testing.T) {
			testLoadBalancerPoolRoutes(t, family.cidr, family.mainPriority)
		})
	}
}

func testLoadBalancerPoolRoutes(t *testing.T, cidr string, mainPriority int) {
	t.Helper()
	useRouteTestNamespace(t)
	main := routeTestUplink(t, "main-tap", "", true, true)
	backupA := routeTestUplink(t, "backup-a", "", false, true)
	backupB := routeTestUplink(t, "backup-b", "", false, true)
	uplinks := map[string]config.UplinkStatus{"main-tap": main, "backup-b": backupB, "backup-a": backupA}
	setRouteTestUplinks(t, uplinks)

	pool := &proto.IPAMPool{Cidr: cidr, AllowedUses: []string{"LoadBalancer"}}
	watcher := &RouteWatcher{}
	wantPriority := map[int]int{main.LinkIndex: mainPriority, backupA.LinkIndex: mainPriority + 1, backupB.LinkIndex: mainPriority + 2}
	for range 8 {
		if err := watcher.updateIPAMPoolRoutes(nil, pool); err != nil {
			t.Fatal(err)
		}
		for _, route := range assertRouteTestCount(t, watcher, cidr, 3) {
			if priority, known := wantPriority[route.LinkIndex]; !known || route.Priority != priority {
				t.Fatalf("unexpected backup route priority: %s", route)
			}
		}
	}

	// Keep both kernel links present. Regenerating from this uplink list would
	// omit backup-a and would give backup-b a different metric.
	delete(uplinks, "backup-a")
	if err := watcher.updateIPAMPoolRoutes(pool, nil); err != nil {
		t.Fatal(err)
	}
	assertRouteTestCount(t, watcher, cidr, 0)
	if err := watcher.RestoreAllRoutes(); err != nil {
		t.Fatal(err)
	}
	assertRouteTestCount(t, watcher, cidr, 0)
}

func TestMultinetRoutesRemainUntilLastOwnerIsDeleted(t *testing.T) {
	useRouteTestNamespace(t)
	shared := routeTestUplink(t, "shared-tap", "shared", false, false)
	other := routeTestUplink(t, "other-tap", "other", false, false)
	setRouteTestUplinks(t, map[string]config.UplinkStatus{
		"shared-tap": shared,
		"other-tap":  other,
	})

	const cidr = "172.19.0.0/16"
	blue := &NetworkDefinition{Name: "blue", Vni: 100, Range: cidr, PhysicalNetworkName: "shared"}
	red := &NetworkDefinition{Name: "red", Vni: 101, Range: cidr, PhysicalNetworkName: "shared"}
	green := &NetworkDefinition{Name: "green", Vni: 102, Range: cidr, PhysicalNetworkName: "other"}
	watcher := &RouteWatcher{}
	sharedLinks := []int{shared.LinkIndex}
	otherLinks := []int{other.LinkIndex}
	bothLinks := []int{shared.LinkIndex, other.LinkIndex}
	for _, step := range []struct {
		event common.CalicoVppEvent
		links []int
	}{
		{common.CalicoVppEvent{Type: common.NetAddedOrUpdated, New: blue}, sharedLinks},
		{common.CalicoVppEvent{Type: common.NetAddedOrUpdated, New: red}, sharedLinks},
		{common.CalicoVppEvent{Type: common.NetAddedOrUpdated, New: blue}, sharedLinks},
		{common.CalicoVppEvent{Type: common.NetAddedOrUpdated, New: green}, bothLinks},
		{common.CalicoVppEvent{Type: common.NetDeleted, Old: blue}, bothLinks},
		{common.CalicoVppEvent{Type: common.NetDeleted, Old: blue}, bothLinks},
		{common.CalicoVppEvent{Type: common.NetDeleted, Old: red}, otherLinks},
		{common.CalicoVppEvent{Type: common.NetDeleted, Old: green}, nil},
	} {
		if err := watcher.handleRouteEvent(step.event); err != nil {
			t.Fatal(err)
		}
		assertRouteTestCount(t, watcher, cidr, len(step.links))
		if err := watcher.RestoreAllRoutes(); err != nil {
			t.Fatal(err)
		}
		for _, route := range assertRouteTestCount(t, watcher, cidr, len(step.links)) {
			if !slices.Contains(step.links, route.LinkIndex) {
				t.Fatalf("unexpected uplink for route: %s", route)
			}
		}
	}
}

func TestRouteReconciliationRetriesFailedAdd(t *testing.T) {
	for _, action := range []string{"restore", "replay", "delete owner", "supersede pending routes", "replace installed route"} {
		t.Run(action, func(t *testing.T) {
			useRouteTestNamespace(t)
			main := routeTestUplink(t, "eth0", "", true, false)
			backup := routeTestUplink(t, "eth1", "", false, false)
			backup.FakeNextHopIP4 = net.IPv4(203, 0, 113, 2)
			setRouteTestUplinks(t, map[string]config.UplinkStatus{"eth0": main, "eth1": backup})

			const cidr = "10.96.0.0/12"
			_, prefix, _ := net.ParseCIDR(cidr)
			watcher := &RouteWatcher{}
			owner := routeOwner{source: serviceRoute, name: cidr}
			routes := routesForPrefix(prefix, nil)
			desired := routes
			if action == "replace installed route" {
				if err := watcher.setRoutes(owner, routes[:1]); err != nil {
					t.Fatal(err)
				}
				desired = routes[1:]
			}
			if err := watcher.setRoutes(owner, desired); err == nil {
				t.Fatal("expected the backup route add to fail while its gateway is unreachable")
			}
			if active := assertRouteTestCount(t, watcher, cidr, 1); active[0].LinkIndex != main.LinkIndex {
				t.Fatalf("expected the main route to remain installed, got %v", active)
			}

			wantLinks := []int{main.LinkIndex, backup.LinkIndex}
			switch action {
			case "delete owner":
				if err := watcher.setRoutes(owner, nil); err != nil {
					t.Fatal(err)
				}
				wantLinks = nil
			case "supersede pending routes":
				if err := watcher.setRoutes(owner, routes[:1]); err != nil {
					t.Fatal(err)
				}
				wantLinks = []int{main.LinkIndex}
			case "replace installed route":
				wantLinks = []int{backup.LinkIndex}
			}

			link, err := netlink.LinkByIndex(backup.LinkIndex)
			if err != nil {
				t.Fatal(err)
			}
			addRouteTestAddress(t, link, net.IPv4(203, 0, 113, 1), net.CIDRMask(30, 32))
			if action == "replay" {
				// A repeated owner update can retry a pending add immediately.
				if err := watcher.setRoutes(owner, desired); err != nil {
					t.Fatal(err)
				}
				assertRouteTestCount(t, watcher, cidr, 2)
			}
			if err := watcher.RestoreAllRoutes(); err != nil {
				t.Fatal(err)
			}
			for _, route := range assertRouteTestCount(t, watcher, cidr, len(wantLinks)) {
				if !slices.Contains(wantLinks, route.LinkIndex) {
					t.Fatalf("unexpected uplink for route %s, want links %v", route, wantLinks)
				}
			}
			if len(watcher.pendingRoutes) != 0 {
				t.Fatalf("stale pending routes after reconciliation: %v", watcher.pendingRoutes)
			}
		})
	}
}

func TestRouteReconciliationRetriesUnownedDeletion(t *testing.T) {
	useRouteTestNamespace(t)
	setRouteTestUplinks(t, map[string]config.UplinkStatus{"main": routeTestUplink(t, "pool-tap", "", true, false)})

	const cidr = "10.30.0.0/24"
	watcher := &RouteWatcher{}
	pool := &proto.IPAMPool{Cidr: cidr}
	if err := watcher.updateIPAMPoolRoutes(nil, pool); err != nil {
		t.Fatal(err)
	}
	assertRouteTestCount(t, watcher, cidr, 1)
	for _, watched := range watcher.routes {
		// This is the cache state after the last owner leaves and RouteDel fails.
		clear(watched.owners)
	}
	if err := watcher.RestoreAllRoutes(); err != nil {
		t.Fatal(err)
	}
	assertRouteTestCount(t, watcher, cidr, 0)
}
