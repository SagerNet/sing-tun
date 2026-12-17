package tun

import (
	"context"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/x/list"
)

type UDPEgressPoolOptions struct {
	Logger           logger.Logger
	Network          string
	Control          control.Func
	InterfaceFinder  control.InterfaceFinder
	InterfaceMonitor DefaultInterfaceMonitor
	IsExempt         func() bool
}

type UDPEgressPool struct {
	logger               logger.Logger
	network              string
	control              control.Func
	interfaceFinder      control.InterfaceFinder
	interfaceMonitor     DefaultInterfaceMonitor
	isExempt             func() bool
	access               sync.Mutex
	port                 uint16
	anchorInterfaceIndex int
	members              map[udpEgressSpec]*udpEgressMember
	state                atomic.Pointer[[]*udpEgressMember]
	onMember             func(*udpEgressMember)
	packets              *udpEgressQueue
	finderElement        *list.Element[control.InterfaceUpdateCallback]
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

func NewUDPEgressPool(options UDPEgressPoolOptions) *UDPEgressPool {
	return &UDPEgressPool{
		logger:               options.Logger,
		network:              options.Network,
		control:              options.Control,
		interfaceFinder:      options.InterfaceFinder,
		interfaceMonitor:     options.InterfaceMonitor,
		isExempt:             options.IsExempt,
		anchorInterfaceIndex: -1,
		members:              make(map[udpEgressSpec]*udpEgressMember),
	}
}

func (p *UDPEgressPool) Close() {
	p.SetEgressPort(0)
	p.access.Lock()
	defer p.access.Unlock()
	if p.finderElement != nil {
		p.interfaceFinder.UnregisterInterfaceUpdateCallback(p.finderElement)
		p.finderElement = nil
	}
}

func (p *UDPEgressPool) SetEgressPort(port uint16) bool {
	p.access.Lock()
	defer p.access.Unlock()
	if p.port == port {
		return p.state.Load() != nil
	}
	p.port = 0
	p.state.Store(nil)
	p.onMember = nil
	for spec, member := range p.members {
		delete(p.members, spec)
		member.conn.Close()
	}
	if p.packets != nil {
		p.packets.close()
		p.packets = nil
	}
	p.anchorInterfaceIndex = -1
	if port == 0 {
		return false
	}
	p.port = port
	defaultInterface := p.interfaceMonitor.DefaultInterface()
	if defaultInterface != nil {
		p.anchorInterfaceIndex = defaultInterface.Index
	}
	if p.finderElement == nil {
		p.finderElement = p.interfaceFinder.RegisterInterfaceUpdateCallback(func(interfaces []control.Interface) {
			p.access.Lock()
			defer p.access.Unlock()
			p.rebuildLocked()
		})
	}
	p.rebuildLocked()
	return p.state.Load() != nil
}

func (p *UDPEgressPool) LookupEgress(destination netip.AddrPort) *net.UDPConn {
	if member := p.lookup(destination); member != nil {
		return member.conn
	}
	return nil
}

func (p *UDPEgressPool) lookup(destination netip.AddrPort) *udpEgressMember {
	members := p.state.Load()
	if members == nil {
		return nil
	}
	address := destination.Addr().Unmap()
	for _, member := range *members {
		if member.prefix.Contains(address) {
			return member
		}
	}
	return nil
}

func (p *UDPEgressPool) attachLocked(onMember func(*udpEgressMember)) {
	p.onMember = onMember
	for _, member := range p.members {
		onMember(member)
	}
}

func (p *UDPEgressPool) rebuildLocked() {
	if p.port == 0 {
		return
	}
	specs := make(map[udpEgressSpec]struct{})
	if !p.isExempt() {
		for _, networkInterface := range p.interfaceFinder.Interfaces() {
			if networkInterface.Flags&net.FlagUp == 0 ||
				networkInterface.Flags&net.FlagLoopback != 0 ||
				networkInterface.Flags&net.FlagPointToPoint != 0 ||
				networkInterface.Flags&net.FlagBroadcast == 0 ||
				networkInterface.Index == p.anchorInterfaceIndex {
				continue
			}
			for _, prefix := range networkInterface.Addresses {
				if !prefix.Addr().IsGlobalUnicast() {
					continue
				}
				if p.network == "udp4" && !prefix.Addr().Is4() {
					continue
				}
				if p.network == "udp6" && prefix.Addr().Is4() {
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
	for spec, member := range p.members {
		_, loaded := specs[spec]
		if loaded {
			continue
		}
		delete(p.members, spec)
		member.conn.Close()
	}
	var added []*udpEgressMember
	for spec := range specs {
		_, loaded := p.members[spec]
		if loaded {
			continue
		}
		memberConn, err := p.listenMember(spec)
		if err != nil {
			p.logger.Warn(E.Cause(err, "listen egress member on ", spec.interfaceName, " (", spec.prefix.Addr(), ")"))
			continue
		}
		member := &udpEgressMember{
			prefix: spec.prefix.Masked(),
			conn:   memberConn,
			writer: bufio.NewPacketBatchWriter(bufio.NewPacketConn(memberConn)),
		}
		p.members[spec] = member
		if p.onMember != nil {
			added = append(added, member)
		}
	}
	members := make([]*udpEgressMember, 0, len(p.members))
	for _, member := range p.members {
		members = append(members, member)
	}
	slices.SortFunc(members, func(firstMember, secondMember *udpEgressMember) int {
		return secondMember.prefix.Bits() - firstMember.prefix.Bits()
	})
	if len(members) == 0 {
		p.state.Store(nil)
	} else {
		p.state.Store(&members)
	}
	for _, member := range added {
		p.onMember(member)
	}
}

func (p *UDPEgressPool) listenMember(spec udpEgressSpec) (*net.UDPConn, error) {
	var listenConfig net.ListenConfig
	if runtime.GOOS == "darwin" || runtime.GOOS == "ios" {
		listenConfig.Control = control.ReuseAddrOnly()
	}
	listenConfig.Control = control.Append(listenConfig.Control, control.DisableUDPNetReset())
	listenConfig.Control = control.Append(listenConfig.Control, control.BindToInterface(p.interfaceFinder, spec.interfaceName, spec.interfaceIndex))
	listenConfig.Control = control.Append(listenConfig.Control, p.control)
	var network string
	if spec.prefix.Addr().Is4() {
		network = "udp4"
	} else {
		network = "udp6"
	}
	packetConn, err := listenConfig.ListenPacket(context.Background(), network, netip.AddrPortFrom(spec.prefix.Addr(), p.port).String())
	if err != nil {
		return nil, err
	}
	return packetConn.(*net.UDPConn), nil
}
