// Copyright (C) 2019 Cisco Systems Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
// implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package watchers

import (
	"maps"
	"net"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/pkg/errors"
	"github.com/projectcalico/calico/felix/proto"

	"github.com/projectcalico/vpp-dataplane/v3/calico-vpp-agent/common"
	"github.com/projectcalico/vpp-dataplane/v3/config"
	"github.com/projectcalico/vpp-dataplane/v3/vpplink"

	log "github.com/sirupsen/logrus"
	"github.com/vishvananda/netlink"
	"gopkg.in/tomb.v2"
)

type routeOwner struct {
	source string
	name   string
}

const (
	serviceRoute = "service prefix"
	poolRoute    = "IPAM pool"
	networkRoute = "Multinet network"

	// Linux uses IP6_RT_PRIO_USER for IPv6 routes submitted with metric zero.
	defaultIPv6RouteMetric = 1024
)

type routeKey struct {
	prefix    string
	linkIndex int
	priority  int
	table     int
}

type watchedRoute struct {
	route        netlink.Route
	owners       map[routeOwner]struct{}
	needsRestore bool
}

type RouteWatcher struct {
	routes            map[routeKey]*watchedRoute
	pendingRoutes     map[routeOwner][]netlink.Route
	close             chan struct{}
	netlinkFailed     chan struct{}
	addrClose         chan struct{}
	addrNetlinkFailed chan struct{}
	addrUpdate        chan struct{}
	closeLock         sync.Mutex
	eventChan         chan common.CalicoVppEvent
	log               *log.Entry
}

func NewRouteWatcher(log *log.Entry) *RouteWatcher {
	routeWatcher := &RouteWatcher{
		eventChan: make(chan common.CalicoVppEvent, common.ChanSize),
		log:       log,
	}
	reg := common.RegisterHandler(routeWatcher.eventChan, "route watcher events")
	reg.ExpectEvents(
		common.IpamConfChanged,
		common.NetAddedOrUpdated,
		common.NetDeleted,
	)
	return routeWatcher
}

func keyForRoute(route netlink.Route) routeKey {
	return routeKey{prefix: route.Dst.String(), linkIndex: route.LinkIndex, priority: route.Priority, table: route.Table}
}

func (r *RouteWatcher) setRoutes(owner routeOwner, routes []netlink.Route) error {
	if r.routes == nil {
		r.routes = make(map[routeKey]*watchedRoute)
	}
	wanted := make(map[routeKey]struct{}, len(routes))
	var addErr error
	for _, route := range routes {
		key := keyForRoute(route)
		wanted[key] = struct{}{}
		watched := r.routes[key]
		if watched == nil || len(watched.owners) == 0 || watched.needsRestore || watched.route.MTU != route.MTU || !watched.route.Equal(route) {
			if err := netlink.RouteReplace(&route); err != nil {
				if addErr == nil {
					addErr = errors.Wrapf(err, "add route %s for %s %s", route, owner.source, owner.name)
				}
				continue
			}
		}
		if watched == nil {
			watched = &watchedRoute{owners: make(map[routeOwner]struct{})}
			r.routes[key] = watched
		}
		watched.route = route
		watched.owners[owner] = struct{}{}
		watched.needsRestore = false
	}
	// Keep previously owned routes until all desired routes are installed.
	if addErr != nil {
		if r.pendingRoutes == nil {
			r.pendingRoutes = make(map[routeOwner][]netlink.Route)
		}
		r.pendingRoutes[owner] = routes
		return addErr
	}
	delete(r.pendingRoutes, owner)

	var deleteErr error
	for key, watched := range r.routes {
		_, owned := watched.owners[owner]
		_, keep := wanted[key]
		if !owned || keep {
			continue
		}
		delete(watched.owners, owner)
		if len(watched.owners) == 0 {
			if err := r.deleteRoute(key, watched); err != nil && deleteErr == nil {
				deleteErr = errors.Wrapf(err, "delete route %s for %s %s", watched.route, owner.source, owner.name)
			}
		}
	}
	return deleteErr
}

func (r *RouteWatcher) deleteRoute(key routeKey, watched *watchedRoute) error {
	// Use the recorded interface and metric. Retain unsuccessful deletions so
	// the watcher can retry them when it reconciles its routes.
	if err := netlink.RouteDel(&watched.route); err != nil && !errors.Is(err, syscall.ESRCH) && !errors.Is(err, syscall.ENOENT) {
		return err
	}
	delete(r.routes, key)
	return nil
}

func (r *RouteWatcher) netlinkError(err error) {
	r.log.Warnf("error from netlink: %v", err)
	r.netlinkFailed <- struct{}{}
}

func (r *RouteWatcher) addrNetlinkError(err error) {
	r.log.Warnf("error from netlink: %v", err)
	r.addrNetlinkFailed <- struct{}{}
}

func (r *RouteWatcher) RestoreAllRoutes() error {
	return r.reconcileRoutes(true)
}

func (r *RouteWatcher) reconcileRoutes(restoreAll bool) error {
	var restoreErr error
	for key, watched := range r.routes {
		if len(watched.owners) == 0 {
			if err := r.deleteRoute(key, watched); err != nil && restoreErr == nil {
				restoreErr = errors.Wrapf(err, "delete unowned route %s", watched.route)
			}
			continue
		}
		if restoreAll || watched.needsRestore {
			if err := watched.restore(); err != nil && restoreErr == nil {
				restoreErr = errors.Wrapf(err, "restore route %s", watched.route)
			}
		}
	}
	for owner, routes := range r.pendingRoutes {
		if err := r.setRoutes(owner, routes); err != nil && restoreErr == nil {
			restoreErr = err
		}
	}
	return restoreErr
}

func (watched *watchedRoute) restore() error {
	err := netlink.RouteReplace(&watched.route)
	watched.needsRestore = err != nil
	return err
}

func (r *RouteWatcher) safeClose() {
	r.closeLock.Lock()
	if r.close != nil {
		close(r.close)
		r.close = nil
	}
	r.closeLock.Unlock()
}

func (r *RouteWatcher) safeAddrClose() {
	r.closeLock.Lock()
	if r.addrClose != nil {
		close(r.addrClose)
		r.addrClose = nil
	}
	r.closeLock.Unlock()
}

func GetUplinkMtu() int {
	hostMtu := vpplink.CalicoVppMaxMTu
	if len(common.VppManagerInfo.UplinkStatuses) != 0 {
		for _, v := range common.VppManagerInfo.UplinkStatuses {
			if v.Mtu < hostMtu {
				hostMtu = v.Mtu
			}
		}
	}
	encapSize := config.DefaultEncapSize
	// Use the linux interface MTU as default value if nothing is configured from env
	return hostMtu - encapSize
}

// routesForPrefix assigns the same metric to an uplink across all route owners.
func routesForPrefix(cidr *net.IPNet, physicalNet *string) []netlink.Route {
	uplinks := common.VppManagerInfo.UplinkStatuses
	mtu := GetUplinkMtu()
	isIPv6 := cidr.IP.To4() == nil
	mainPriority := 0
	if isIPv6 {
		// Record the actual kernel metric and keep backups behind the main tap.
		mainPriority = defaultIPv6RouteMetric
	}
	var routes []netlink.Route
	backupPriority := mainPriority
	for _, name := range slices.Sorted(maps.Keys(uplinks)) {
		uplink := uplinks[name]
		priority := mainPriority
		if !uplink.IsMain {
			backupPriority++
			priority = backupPriority
		}
		if physicalNet != nil && uplink.PhysicalNetworkName != *physicalNet {
			continue
		}
		gw := uplink.FakeNextHopIP4
		scope := netlink.SCOPE_UNIVERSE
		if isIPv6 {
			gw = uplink.FakeNextHopIP6
			if gw.To16() == nil || gw.To4() != nil || gw.IsUnspecified() {
				continue
			}
		} else if gw == nil || gw.Equal(net.IPv4zero) {
			// A numbered IPv4 uplink can use a direct route through the tap
			// when there is no gateway, for example with a lone /32 address.
			if uplink.GetAddress(vpplink.IPFamilyV4) == nil {
				continue
			}
			gw = nil
			scope = netlink.SCOPE_LINK
		} else if gw.To4() == nil {
			continue
		}
		routes = append(routes, netlink.Route{
			Dst:      cidr,
			Gw:       gw,
			Scope:    scope,
			Protocol: syscall.RTPROT_STATIC,
			Table:    syscall.RT_TABLE_MAIN,
			MTU:      mtu,
			Priority: priority,
			// The next hop must be reached through the tap VPP created.
			LinkIndex: uplink.LinkIndex,
		})
	}
	return routes
}

func (r *RouteWatcher) updateIPAMPoolRoutes(old, new *proto.IPAMPool) error {
	if old.GetCidr() == new.GetCidr() {
		return nil
	}

	var routes []netlink.Route
	if new != nil {
		_, cidr, err := net.ParseCIDR(new.GetCidr())
		if err != nil {
			return errors.Wrapf(err, "parse IPAM pool prefix %s", new.GetCidr())
		}
		defaultNetwork := ""
		routes = routesForPrefix(cidr, &defaultNetwork)
	}

	// Felix keys IPAM pool events by the CIDR.
	if old != nil {
		if err := r.setRoutes(routeOwner{source: poolRoute, name: old.GetCidr()}, nil); err != nil {
			return err
		}
	}
	if new != nil {
		return r.setRoutes(routeOwner{source: poolRoute, name: new.GetCidr()}, routes)
	}
	return nil
}

func (r *RouteWatcher) handleRouteEvent(event common.CalicoVppEvent) error {
	switch event.Type {
	case common.NetAddedOrUpdated:
		network, ok := event.New.(*NetworkDefinition)
		if !ok || network == nil {
			return errors.Errorf("invalid network update: %v", event.New)
		}
		_, cidr, err := net.ParseCIDR(network.Range)
		if err != nil {
			return errors.Wrapf(err, "parse network %s prefix %s", network.Name, network.Range)
		}
		owner := routeOwner{source: networkRoute, name: network.Name}
		return r.setRoutes(owner, routesForPrefix(cidr, &network.PhysicalNetworkName))
	case common.NetDeleted:
		network, ok := event.Old.(*NetworkDefinition)
		if !ok || network == nil {
			return errors.Errorf("invalid network deletion: %v", event.Old)
		}
		return r.setRoutes(routeOwner{source: networkRoute, name: network.Name}, nil)
	case common.IpamConfChanged:
		r.log.Debugf("Received IPAM config update in route watcher old:%+v new:%+v", event.Old, event.New)
		old, oldOK := event.Old.(*proto.IPAMPool)
		new, newOK := event.New.(*proto.IPAMPool)
		if (event.Old != nil && !oldOK) || (event.New != nil && !newOK) {
			return errors.Errorf("invalid IPAM pool update old:%+v new:%+v", event.Old, event.New)
		}
		return r.updateIPAMPoolRoutes(old, new)
	}
	return nil
}

func (r *RouteWatcher) WatchRoutes(t *tomb.Tomb) error {
	r.netlinkFailed = make(chan struct{}, 1)
	r.addrUpdate = make(chan struct{}, 10)
	retryTicker := time.NewTicker(2 * time.Second)
	defer retryTicker.Stop()
	restoreRoutes := func(all bool) (retry bool) {
		if err := r.reconcileRoutes(all); err != nil {
			r.log.WithError(err).Error("Error restoring host routes")
			return true
		}
		return false
	}

	go r.watchAddresses(t)
	for _, serviceCIDR := range *config.ServiceCIDRs {
		// Add a route for the service prefix through VPP. This is required even if kube-proxy is
		// running on the host to ensure correct source address selection if the host has multiple interfaces
		r.log.Infof("Adding route to service prefix %s through VPP", serviceCIDR.String())
		owner := routeOwner{source: serviceRoute, name: serviceCIDR.String()}
		if err := r.setRoutes(owner, routesForPrefix(serviceCIDR, nil)); err != nil {
			r.log.WithError(err).Error("Cannot add service route through VPP")
		}
	}
	for {
		r.closeLock.Lock()
		netlinkUpdates := make(chan netlink.RouteUpdate, 10)
		r.close = make(chan struct{})
		r.closeLock.Unlock()
		r.log.Infof("Subscribing to netlink route updates")
		var retryRoutes bool
		err := netlink.RouteSubscribeWithOptions(netlinkUpdates, r.close, netlink.RouteSubscribeOptions{
			ErrorCallback: r.netlinkError,
		})
		if err != nil {
			r.log.Errorf("error watching for routes %v", err)
			goto restart
		}
		// Reconcile after subscribing so a route failure cannot block later updates.
		retryRoutes = restoreRoutes(true)
		for {
			select {
			case <-t.Dying():
				r.closeLock.Lock()
				defer r.closeLock.Unlock()
				if r.close != nil {
					close(r.close)
					r.close = nil
				}
				r.log.Warn("Route watcher stopped")
				return nil
			case event := <-r.eventChan:
				if err := r.handleRouteEvent(event); err != nil {
					r.log.WithError(err).Error("Error updating host routes")
					retryRoutes = true
				}
			case <-r.netlinkFailed:
				goto restart
			case update, ok := <-netlinkUpdates:
				if !ok {
					goto restart
				}
				if update.Type == syscall.RTM_DELROUTE && update.Dst != nil {
					if watched := r.routes[keyForRoute(update.Route)]; watched != nil && len(watched.owners) > 0 {
						r.log.Infof("Re-adding route %+v", watched.route)
						if err := watched.restore(); err != nil {
							r.log.Errorf("error adding route %+v: %v", watched.route, err)
							retryRoutes = true
						}
					}
				}
			case <-r.addrUpdate:
				r.log.Infof("Address update, restoring all routes")
				retryRoutes = restoreRoutes(true)
			case <-retryTicker.C:
				if retryRoutes {
					retryRoutes = restoreRoutes(false)
				}
			}
		}
	restart:
		r.safeClose()
		time.Sleep(2 * time.Second)
		r.log.Info("Restarting route watcher")
	}
}

func (r *RouteWatcher) watchAddresses(t *tomb.Tomb) {
	r.addrNetlinkFailed = make(chan struct{}, 1)

	for {
		r.closeLock.Lock()
		netlinkUpdates := make(chan netlink.AddrUpdate, 10)
		r.addrClose = make(chan struct{})
		r.closeLock.Unlock()
		log.Infof("Subscribing to netlink address updates")
		err := netlink.AddrSubscribeWithOptions(netlinkUpdates, r.addrClose, netlink.AddrSubscribeOptions{
			ErrorCallback: r.addrNetlinkError,
		})
		if err != nil {
			log.Errorf("error watching for addresses, sleeping before retrying")
			goto restart
		}

		for {
			select {
			case <-t.Dying():
				r.closeLock.Lock()
				defer r.closeLock.Unlock()
				if r.addrClose != nil {
					close(r.addrClose)
					r.addrClose = nil
				}
				log.Info("Route watcher stopped")
				return
			case <-r.addrNetlinkFailed:
				log.Info("Address watcher stopped / failed")
				goto restart
			case _, ok := <-netlinkUpdates:
				if !ok {
					goto restart
				}
				r.addrUpdate <- struct{}{}
			}
		}
	restart:
		r.safeAddrClose()
		time.Sleep(2 * time.Second)
	}
}
