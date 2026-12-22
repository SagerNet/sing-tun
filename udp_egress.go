package tun

import (
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync"

	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/x/list"
)

type UDPEgressOptions struct {
	Logger           logger.Logger
	Network          string
	Control          control.Func
	InterfaceFinder  control.InterfaceFinder
	InterfaceMonitor DefaultInterfaceMonitor
	IsExempt         func() bool
}

type udpEgressSpec struct {
	interfaceIndex int
	interfaceName  string
	prefix         netip.Prefix
}

type udpEgressWatcher struct {
	options              UDPEgressOptions
	anchorInterfaceIndex int
	add                  func(interfaceIndex int, prefix netip.Prefix, control control.Func) (remove func(), err error)
	access               sync.Mutex
	members              map[udpEgressSpec]func()
	finderElement        *list.Element[control.InterfaceUpdateCallback]
}

// WatchUDPEgress calls add for each eligible local prefix. The returned
// function removes that member. Stopping the watch removes all members.
func WatchUDPEgress(options UDPEgressOptions, add func(interfaceIndex int, prefix netip.Prefix, control control.Func) (remove func(), err error)) (stop func()) {
	w := &udpEgressWatcher{
		options:              options,
		anchorInterfaceIndex: -1,
		add:                  add,
		members:              make(map[udpEgressSpec]func()),
	}
	if defaultInterface := options.InterfaceMonitor.DefaultInterface(); defaultInterface != nil {
		w.anchorInterfaceIndex = defaultInterface.Index
	}
	w.finderElement = options.InterfaceFinder.RegisterInterfaceUpdateCallback(w.updateInterfaces)
	w.updateInterfaces(nil)
	return w.close
}

func (w *udpEgressWatcher) close() {
	w.access.Lock()
	defer w.access.Unlock()
	if w.members == nil {
		return
	}
	w.options.InterfaceFinder.UnregisterInterfaceUpdateCallback(w.finderElement)
	for _, remove := range w.members {
		remove()
	}
	w.members = nil
}

func (w *udpEgressWatcher) updateInterfaces(_ []control.Interface) {
	w.access.Lock()
	defer w.access.Unlock()
	if w.members == nil {
		return
	}
	specs := make(map[udpEgressSpec]struct{})
	if !w.options.IsExempt() {
		excluded := w.options.InterfaceMonitor.MyInterfaces()
		for _, networkInterface := range w.options.InterfaceFinder.Interfaces() {
			if networkInterface.Flags&net.FlagUp == 0 ||
				networkInterface.Flags&net.FlagLoopback != 0 ||
				networkInterface.Flags&net.FlagPointToPoint != 0 ||
				networkInterface.Flags&net.FlagBroadcast == 0 ||
				networkInterface.Index == w.anchorInterfaceIndex || slices.Contains(excluded, networkInterface.Name) {
				continue
			}
			for _, prefix := range networkInterface.Addresses {
				if !prefix.Addr().IsGlobalUnicast() {
					continue
				}
				if w.options.Network == "udp4" && !prefix.Addr().Is4() {
					continue
				}
				if w.options.Network == "udp6" && prefix.Addr().Is4() {
					continue
				}
				specs[udpEgressSpec{
					interfaceIndex: networkInterface.Index,
					interfaceName:  networkInterface.Name,
					prefix:         prefix,
				}] = struct{}{}
			}
		}
	}
	for spec, remove := range w.members {
		_, loaded := specs[spec]
		if loaded {
			continue
		}
		delete(w.members, spec)
		remove()
	}
	for spec := range specs {
		_, loaded := w.members[spec]
		if loaded {
			continue
		}
		remove, err := w.add(spec.interfaceIndex, spec.prefix, w.memberControl(spec))
		if err != nil {
			w.options.Logger.Warn(E.Cause(err, "listen egress member on ", spec.interfaceName, " (", spec.prefix.Addr(), ")"))
			continue
		}
		w.members[spec] = remove
	}
}

func (w *udpEgressWatcher) memberControl(spec udpEgressSpec) control.Func {
	var memberControl control.Func
	if runtime.GOOS == "darwin" || runtime.GOOS == "ios" {
		memberControl = control.ReuseAddrOnly()
	}
	memberControl = control.Append(memberControl, control.BindToInterface(w.options.InterfaceFinder, spec.interfaceName, spec.interfaceIndex))
	return control.Append(memberControl, w.options.Control)
}
