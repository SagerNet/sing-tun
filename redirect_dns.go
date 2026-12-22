package tun

import (
	"context"
	"net"
	"net/netip"
	"runtime"
	"slices"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func isIPTablesDNSHijackSource(source netip.Addr, tunOptions *Options, interfaceFinder control.InterfaceFinder) bool {
	source = source.Unmap()
	if !source.IsValid() || tunOptions == nil {
		return false
	}
	if source.IsLinkLocalUnicast() {
		return true
	}
	tunPrefixes := tunOptions.Inet4Address
	if source.Is6() {
		tunPrefixes = tunOptions.Inet6Address
	}
	for _, prefix := range tunPrefixes {
		if prefix.Contains(source) {
			return true
		}
	}
	if interfaceFinder == nil {
		return false
	}
	interfaces := interfaceFinder.Interfaces()
	if len(interfaces) == 0 {
		_ = interfaceFinder.Update()
		interfaces = interfaceFinder.Interfaces()
	}
	for _, iface := range interfaces {
		isBridge := slices.Contains(tunOptions.BridgeInterface, iface.Name)
		for _, prefix := range iface.Addresses {
			addr := prefix.Addr().Unmap()
			if addr.Is4() != source.Is4() {
				continue
			}
			if isBridge {
				if addr == source {
					return true
				}
				continue
			}
			if iface.Name == "lo" || addr.IsGlobalUnicast() {
				if prefix.Masked().Contains(source) {
					return true
				}
			}
		}
	}
	return false
}

func wrapStackHandler(options StackOptions) (Handler, error) {
	if (runtime.GOOS != "linux" && runtime.GOOS != "android") ||
		(!options.TunOptions.autoRedirectIPTablesDNS && !(runtime.GOOS == "android" && options.TunOptions.AutoRedirectMarkMode)) ||
		options.TunOptions.DNSModeOrDefault() != DNSModeHijack {
		return options.Handler, nil
	}
	inet6DNS, err := options.TunOptions.Inet6DNSAddress()
	if err != nil {
		return nil, err
	}
	if len(inet6DNS) == 0 {
		return options.Handler, nil
	}
	return &dnsHijackHandler{
		Handler:         options.Handler,
		tunOptions:      options.TunOptions,
		interfaceFinder: options.InterfaceFinder,
		dnsServer6:      inet6DNS[0],
	}, nil
}

type dnsHijackHandler struct {
	Handler
	tunOptions      Options
	interfaceFinder control.InterfaceFinder
	dnsServer6      netip.Addr
}

func (h *dnsHijackHandler) shouldRewrite(network uint8, source netip.Addr, destination netip.AddrPort) bool {
	if (network != uint8(header.TCPProtocolNumber) && network != uint8(header.UDPProtocolNumber)) || destination.Port() != 53 {
		return false
	}
	if !source.Is6() || source.Is4In6() || !destination.Addr().Is6() || destination.Addr().Is4In6() {
		return false
	}
	if destination.Addr() == h.dnsServer6 {
		return false
	}
	return isIPTablesDNSHijackSource(source, &h.tunOptions, h.interfaceFinder)
}

func (h *dnsHijackHandler) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) FlowVerdict {
	if !h.shouldRewrite(network, source.Addr(), destination) {
		return h.Handler.JudgeFlow(network, source, destination, firstPacket)
	}
	rewritten := netip.AddrPortFrom(h.dnsServer6, 53)
	verdict := h.Handler.JudgeFlow(network, source, rewritten, firstPacket)
	if (verdict.Action == ActionFlow || (verdict.Action == ActionBypass && verdict.Port != nil)) && !verdict.Destination.IsValid() {
		verdict.Destination = rewritten
	}
	return verdict
}

func (h *dnsHijackHandler) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	if destination.IsIP() && h.shouldRewrite(uint8(header.UDPProtocolNumber), source.Addr, destination.AddrPort()) {
		h.Handler.NewDNSPacket(payload, source, M.SocksaddrFrom(h.dnsServer6, 53), &dnsHijackPacketWriter{
			writer:              writer,
			originalDestination: destination,
		})
		return
	}
	h.Handler.NewDNSPacket(payload, source, destination, writer)
}

func (h *dnsHijackHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if destination.IsIP() && h.shouldRewrite(uint8(header.TCPProtocolNumber), source.Addr, destination.AddrPort()) {
		destination = M.SocksaddrFrom(h.dnsServer6, 53)
	}
	h.Handler.NewConnectionEx(ctx, conn, source, destination, onClose)
}

func (h *dnsHijackHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if destination.IsIP() && h.shouldRewrite(uint8(header.UDPProtocolNumber), source.Addr, destination.AddrPort()) {
		rewritten := M.SocksaddrFrom(h.dnsServer6, 53)
		conn = &dnsHijackPacketConn{
			PacketConn:           conn,
			originalDestination:  destination,
			rewrittenDestination: rewritten,
		}
		destination = rewritten
	}
	h.Handler.NewPacketConnectionEx(ctx, conn, source, destination, onClose)
}

type dnsHijackPacketWriter struct {
	writer              N.PacketWriter
	originalDestination M.Socksaddr
}

func (w *dnsHijackPacketWriter) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	return w.writer.WritePacket(buffer, w.originalDestination)
}

func (w *dnsHijackPacketWriter) Upstream() any {
	return w.writer
}

type dnsHijackPacketConn struct {
	N.PacketConn
	originalDestination  M.Socksaddr
	rewrittenDestination M.Socksaddr
}

func (c *dnsHijackPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	destination, err := c.PacketConn.ReadPacket(buffer)
	if destination == c.originalDestination {
		destination = c.rewrittenDestination
	}
	return destination, err
}

func (c *dnsHijackPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	if destination == c.rewrittenDestination {
		destination = c.originalDestination
	}
	return c.PacketConn.WritePacket(buffer, destination)
}

func (c *dnsHijackPacketConn) Upstream() any {
	return c.PacketConn
}
