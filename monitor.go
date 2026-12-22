package tun

import (
	"net/netip"
	"slices"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/x/list"
)

var ErrNoRoute = E.New("no route to internet")

type (
	NetworkUpdateCallback          = func()
	DefaultInterfaceUpdateCallback = func(defaultInterface *control.Interface, flags int)
)

const FlagAndroidVPNUpdate = 1 << iota

type NetworkUpdateMonitor interface {
	Start() error
	Close() error
	RegisterCallback(callback NetworkUpdateCallback) *list.Element[NetworkUpdateCallback]
	UnregisterCallback(element *list.Element[NetworkUpdateCallback])
}

type DefaultInterfaceMonitor interface {
	Start() error
	Close() error
	DefaultInterface() *control.Interface
	OverrideAndroidVPN() bool
	AndroidVPNEnabled() bool
	RegisterCallback(callback DefaultInterfaceUpdateCallback) *list.Element[DefaultInterfaceUpdateCallback]
	UnregisterCallback(element *list.Element[DefaultInterfaceUpdateCallback])
	RegisterMyInterface(interfaceName string)
	MyInterfaces() []string
}

type DefaultInterfaceMonitorOptions struct {
	NetNs                 string
	InterfaceFinder       control.InterfaceFinder
	OverrideAndroidVPN    bool
	UnderNetworkExtension bool
}

func InterfaceChanged(oldInterface *control.Interface, newInterface *control.Interface) bool {
	if oldInterface == nil || newInterface == nil {
		return oldInterface != newInterface
	}
	if oldInterface.Index != newInterface.Index ||
		oldInterface.MTU != newInterface.MTU ||
		oldInterface.Name != newInterface.Name ||
		!slices.Equal(oldInterface.HardwareAddr, newInterface.HardwareAddr) ||
		oldInterface.Flags != newInterface.Flags {
		return true
	}
	oldNetworks := interfaceNetworks(oldInterface.Addresses)
	newNetworks := interfaceNetworks(newInterface.Addresses)
	return len(oldNetworks) != len(newNetworks) || !common.All(oldNetworks, func(it netip.Prefix) bool {
		return slices.Contains(newNetworks, it)
	})
}

func interfaceNetworks(addresses []netip.Prefix) []netip.Prefix {
	return common.Uniq(common.Map(addresses, func(it netip.Prefix) netip.Prefix {
		if it.Addr().Is6() {
			return netip.PrefixFrom(it.Addr(), min(it.Bits(), 64)).Masked()
		}
		return it
	}))
}
