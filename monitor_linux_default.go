//go:build linux && !android

package tun

import (
	"github.com/sagernet/netlink"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

func (m *defaultInterfaceMonitor) checkUpdate() error {
	return runInNetworkNamespace(m.netNs, m.checkDefaultRoute)
}

func (m *defaultInterfaceMonitor) checkDefaultRoute() error {
	var linkIndex int
	err := listMainTableRoutes(func(route netlink.Route) bool {
		if route.Dst != nil || route.Type != unix.RTN_UNICAST {
			return true
		}
		if len(route.MultiPath) == 0 {
			linkIndex = route.LinkIndex
		} else if nexthop := common.Find(route.MultiPath, func(it *netlink.NexthopInfo) bool {
			return it.Flags&unix.RTNH_F_DEAD == 0
		}); nexthop != nil {
			linkIndex = nexthop.LinkIndex
		}
		return linkIndex == 0
	})
	if err != nil {
		return E.Cause(err, "list routes")
	}
	if linkIndex == 0 {
		return ErrNoRoute
	}

	link, err := netlink.LinkByIndex(linkIndex)
	if err != nil {
		return E.Cause(err, "find link by index")
	}

	newInterface, err := m.interfaceFinder.ByIndex(link.Attrs().Index)
	if err != nil {
		return E.Cause(err, "find updated interface: ", link.Attrs().Name)
	}
	oldInterface := m.defaultInterface.Swap(newInterface)
	if !InterfaceChanged(oldInterface, newInterface) {
		return nil
	}
	m.emit(newInterface, 0)
	return nil
}

func listMainTableRoutes(callback func(netlink.Route) bool) error {
	handle, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer handle.Close()
	routeFilter := &netlink.Route{Table: unix.RT_TABLE_MAIN}
	err = handle.SetStrictCheck(true)
	if err != nil {
		return dumpMainTableRoutes(routeFilter, callback)
	}
	var done bool
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		if family == unix.AF_INET6 && !inet6Available() {
			return nil
		}
		var dumpAllFamilies bool
		err = handle.RouteListFilteredIter(family, routeFilter, netlink.RT_FILTER_TABLE, func(route netlink.Route) bool {
			if family == unix.AF_INET6 && route.Family != unix.AF_INET6 {
				dumpAllFamilies = true
				return false
			}
			if !callback(route) {
				done = true
				return false
			}
			return true
		})
		if dumpAllFamilies {
			return dumpMainTableRoutes(routeFilter, callback)
		}
		if err != nil || done {
			return err
		}
	}
	return nil
}

func dumpMainTableRoutes(routeFilter *netlink.Route, callback func(netlink.Route) bool) error {
	return netlink.RouteListFilteredIter(netlink.FAMILY_ALL, routeFilter, netlink.RT_FILTER_TABLE, callback)
}

func inet6Available() bool {
	socketFd, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return !E.IsMulti(err, unix.EAFNOSUPPORT, unix.EPROTONOSUPPORT)
	}
	unix.Close(socketFd)
	return true
}
