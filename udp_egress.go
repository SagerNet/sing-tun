package tun

import (
	"context"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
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

type udpEgressConn struct {
	options              UDPEgressOptions
	anchor               udpEgressMember
	port                 uint16
	anchorInterfaceIndex int
	access               sync.Mutex
	members              map[udpEgressSpec]*udpEgressMember
	state                atomic.Pointer[[]*udpEgressMember]
	finderElement        *list.Element[control.InterfaceUpdateCallback]
	reader               udpEgressMemberReader
	packetReader         atomic.Pointer[udpEgressReader[udpEgressPacket]]
	readers              sync.WaitGroup
	deadlineAccess       sync.Mutex
	readDeadline         time.Time
	interruptPending     bool
	fanIn                bool
	changed              chan struct{}
	done                 chan struct{}
}

type udpEgressSpec struct {
	interfaceIndex int
	interfaceName  string
	prefix         netip.Prefix
}

type udpEgressMember struct {
	prefix netip.Prefix
	conn   *net.UDPConn
	writer N.PacketBatchWriter
}

func NewUDPEgressConn(anchor *net.UDPConn, options UDPEgressOptions) net.PacketConn {
	c := &udpEgressConn{
		options: options,
		anchor: udpEgressMember{
			conn:   anchor,
			writer: bufio.NewPacketBatchWriter(bufio.NewPacketConn(anchor)),
		},
		port:                 anchor.LocalAddr().(*net.UDPAddr).AddrPort().Port(),
		anchorInterfaceIndex: -1,
		members:              make(map[udpEgressSpec]*udpEgressMember),
		changed:              make(chan struct{}, 1),
		done:                 make(chan struct{}),
	}
	if defaultInterface := options.InterfaceMonitor.DefaultInterface(); defaultInterface != nil {
		c.anchorInterfaceIndex = defaultInterface.Index
	}
	c.access.Lock()
	defer c.access.Unlock()
	c.finderElement = options.InterfaceFinder.RegisterInterfaceUpdateCallback(c.updateInterfaces)
	c.rebuildLocked()
	return c
}

func (c *udpEgressConn) updateInterfaces(_ []control.Interface) {
	c.access.Lock()
	defer c.access.Unlock()
	if c.members != nil {
		c.rebuildLocked()
	}
}

func (c *udpEgressConn) lookup(destination netip.Addr) *udpEgressMember {
	if members := c.state.Load(); members != nil {
		address := destination.Unmap()
		for _, member := range *members {
			if member.prefix.Contains(address) {
				return member
			}
		}
	}
	return &c.anchor
}

func (c *udpEgressConn) rebuildLocked() {
	specs := make(map[udpEgressSpec]struct{})
	if !c.options.IsExempt() {
		for _, networkInterface := range c.options.InterfaceFinder.Interfaces() {
			if networkInterface.Flags&net.FlagUp == 0 ||
				networkInterface.Flags&net.FlagLoopback != 0 ||
				networkInterface.Flags&net.FlagPointToPoint != 0 ||
				networkInterface.Flags&net.FlagBroadcast == 0 ||
				networkInterface.Index == c.anchorInterfaceIndex {
				continue
			}
			for _, prefix := range networkInterface.Addresses {
				if !prefix.Addr().IsGlobalUnicast() {
					continue
				}
				if c.options.Network == "udp4" && !prefix.Addr().Is4() {
					continue
				}
				if c.options.Network == "udp6" && prefix.Addr().Is4() {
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
	for spec, member := range c.members {
		_, loaded := specs[spec]
		if loaded {
			continue
		}
		delete(c.members, spec)
		member.conn.Close()
	}
	for spec := range specs {
		_, loaded := c.members[spec]
		if loaded {
			continue
		}
		memberConn, err := c.listenMember(spec)
		if err != nil {
			c.options.Logger.Warn(E.Cause(err, "listen egress member on ", spec.interfaceName, " (", spec.prefix.Addr(), ")"))
			continue
		}
		member := &udpEgressMember{
			prefix: spec.prefix.Masked(),
			conn:   memberConn,
			writer: bufio.NewPacketBatchWriter(bufio.NewPacketConn(memberConn)),
		}
		c.members[spec] = member
		if c.reader != nil {
			c.reader.startMember(memberConn)
		}
	}
	members := make([]*udpEgressMember, 0, len(c.members))
	for _, member := range c.members {
		members = append(members, member)
	}
	slices.SortFunc(members, func(firstMember, secondMember *udpEgressMember) int {
		return secondMember.prefix.Bits() - firstMember.prefix.Bits()
	})
	hadMembers := c.state.Load() != nil
	if len(members) == 0 {
		c.state.Store(nil)
	} else {
		c.state.Store(&members)
	}
	if c.reader != nil && hadMembers != (len(members) > 0) {
		select {
		case c.changed <- struct{}{}:
		default:
		}
		c.interruptRead()
	}
}

func (c *udpEgressConn) listenMember(spec udpEgressSpec) (*net.UDPConn, error) {
	var listenConfig net.ListenConfig
	if runtime.GOOS == "darwin" || runtime.GOOS == "ios" {
		listenConfig.Control = control.ReuseAddrOnly()
	}
	listenConfig.Control = control.Append(listenConfig.Control, control.DisableUDPNetReset())
	listenConfig.Control = control.Append(listenConfig.Control, control.BindToInterface(c.options.InterfaceFinder, spec.interfaceName, spec.interfaceIndex))
	listenConfig.Control = control.Append(listenConfig.Control, c.options.Control)
	var network string
	if spec.prefix.Addr().Is4() {
		network = "udp4"
	} else {
		network = "udp6"
	}
	packetConn, err := listenConfig.ListenPacket(context.Background(), network, netip.AddrPortFrom(spec.prefix.Addr(), c.port).String())
	if err != nil {
		return nil, err
	}
	return packetConn.(*net.UDPConn), nil
}
