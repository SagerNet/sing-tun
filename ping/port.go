package ping

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

const defaultFlowTimeout = time.Minute

type familyEndpoint struct {
	access      sync.Mutex
	destination *Destination
	requests    requestTable
}

type Port struct {
	ctx         context.Context
	logger      logger.ContextLogger
	controlFunc func(destination netip.Addr) control.Func
	timeout     time.Duration

	returnAccess sync.Mutex
	returnPaths  []tun.Return

	inet4 familyEndpoint
	inet6 familyEndpoint
}

func NewPort(ctx context.Context, logger logger.ContextLogger, controlFunc func(destination netip.Addr) control.Func, timeout time.Duration) *Port {
	if timeout <= 0 {
		timeout = defaultFlowTimeout
	}
	port := &Port{
		ctx:         ctx,
		logger:      logger,
		controlFunc: controlFunc,
		timeout:     timeout,
	}
	port.inet4.requests.init(timeout)
	port.inet6.requests.init(timeout)
	return port
}

func (p *Port) PortAddresses() (netip.Addr, netip.Addr) {
	return netip.IPv4Unspecified(), netip.IPv6Unspecified()
}

func (p *Port) PortMTU() uint32 {
	return 0
}

func (p *Port) AttachReturn(returnPath tun.Return) error {
	p.returnAccess.Lock()
	defer p.returnAccess.Unlock()
	if slices.Contains(p.returnPaths, returnPath) {
		return nil
	}
	p.returnPaths = append(slices.Clip(p.returnPaths), returnPath)
	return nil
}

func (p *Port) DetachReturn(returnPath tun.Return) error {
	p.returnAccess.Lock()
	defer p.returnAccess.Unlock()
	returnPaths := make([]tun.Return, 0, len(p.returnPaths))
	for _, existing := range p.returnPaths {
		if existing != returnPath {
			returnPaths = append(returnPaths, existing)
		}
	}
	p.returnPaths = returnPaths
	return nil
}

func (p *Port) WritePackets(packets [][]byte) error {
	var errs []error
	for _, packet := range packets {
		err := p.writePacket(packet)
		if err != nil {
			errs = append(errs, err)
		}
	}
	return E.Errors(errs...)
}

func (p *Port) writePacket(packet []byte) error {
	var (
		destination netip.Addr
		isIPv6      bool
	)
	switch header.IPVersion(packet) {
	case header.IPv4Version:
		ipHdr := header.IPv4(packet)
		if !ipHdr.IsValid(len(packet)) || ipHdr.TransportProtocol() != header.ICMPv4ProtocolNumber || ipHdr.PayloadLength() < header.ICMPv4MinimumSize {
			return nil
		}
		icmpHdr := header.ICMPv4(ipHdr.Payload())
		if icmpHdr.Type() != header.ICMPv4Echo || icmpHdr.Code() != 0 {
			return nil
		}
		destination = ipHdr.DestinationAddr()
	case header.IPv6Version:
		ipHdr := header.IPv6(packet)
		if !ipHdr.IsValid(len(packet)) || ipHdr.TransportProtocol() != header.ICMPv6ProtocolNumber || ipHdr.PayloadLength() < header.ICMPv6MinimumSize {
			return nil
		}
		icmpHdr := header.ICMPv6(ipHdr.Payload())
		if icmpHdr.Type() != header.ICMPv6EchoRequest || icmpHdr.Code() != 0 {
			return nil
		}
		destination = ipHdr.DestinationAddr()
		isIPv6 = true
	default:
		return nil
	}
	endpoint, err := p.endpointFor(isIPv6)
	if err != nil {
		return E.Cause(err, "connect ICMP flow to ", destination)
	}
	err = endpoint.WritePacket(buf.As(packet))
	if err != nil && E.IsClosed(err) && p.ctx.Err() == nil {
		endpoint, err = p.endpointFor(isIPv6)
		if err != nil {
			return E.Cause(err, "connect ICMP flow to ", destination)
		}
		err = endpoint.WritePacket(buf.As(packet))
	}
	return err
}

func (p *Port) endpointFor(isIPv6 bool) (*Destination, error) {
	endpoint := &p.inet4
	unspecAddr := netip.IPv4Unspecified()
	if isIPv6 {
		endpoint = &p.inet6
		unspecAddr = netip.IPv6Unspecified()
	}
	endpoint.access.Lock()
	defer endpoint.access.Unlock()
	if endpoint.destination != nil && !endpoint.destination.IsClosed() {
		return endpoint.destination, nil
	}
	var controlFunc control.Func
	if p.controlFunc != nil {
		controlFunc = p.controlFunc(unspecAddr)
	}
	destination, err := connectDestination(p.ctx, p.logger, controlFunc, unspecAddr, portWriter{p}, p.timeout, &endpoint.requests)
	if err != nil {
		return nil, err
	}
	endpoint.destination = destination
	return destination, nil
}

type portWriter struct {
	port *Port
}

func (w portWriter) WritePacket(packet []byte) error {
	w.port.returnAccess.Lock()
	returnPaths := w.port.returnPaths
	w.port.returnAccess.Unlock()
	for _, returnPath := range returnPaths {
		headroom := returnPath.ReturnHeadroom()
		buffer := make([]byte, headroom+len(packet))
		copy(buffer[headroom:], packet)
		unconsumed := returnPath.ReturnPackets([][]byte{buffer})
		if len(unconsumed) == 0 {
			return nil
		}
	}
	return nil
}

func (p *Port) Close() error {
	var errs []error
	for _, endpoint := range []*familyEndpoint{&p.inet4, &p.inet6} {
		endpoint.access.Lock()
		if endpoint.destination != nil {
			errs = append(errs, endpoint.destination.Close())
			endpoint.destination = nil
		}
		endpoint.access.Unlock()
	}
	return E.Errors(errs...)
}
