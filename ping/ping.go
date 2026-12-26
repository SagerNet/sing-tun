package ping

import (
	"context"
	"io"
	"net"
	"net/netip"
	"reflect"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

type Conn struct {
	ctx              context.Context
	privileged       bool
	closer           io.Closer
	packetConn       net.PacketConn
	ipConn           *net.IPConn
	udpConn          *net.UDPConn
	unprivilegedConn *UnprivilegedConn
	destination      netip.Addr
	source           common.TypedValue[netip.Addr]
	closed           atomic.Bool
	readMsg          func(b, oob []byte) (n, oobn int, addr netip.Addr, err error)
	writeAccess      sync.Mutex
	lastTTL          int
}

func Connect(ctx context.Context, privileged bool, controlFunc control.Func, destination netip.Addr, idleTimeout time.Duration) (*Conn, error) {
	c := &Conn{
		ctx:         ctx,
		privileged:  privileged,
		destination: destination,
		lastTTL:     -1,
	}
	err := c.connect(controlFunc, idleTimeout)
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Conn) connect(controlFunc control.Func, idleTimeout time.Duration) error {
	if c.isLinuxUnprivileged() {
		unprivilegedConn, err := newUnprivilegedConn(c.ctx, controlFunc, c.destination, idleTimeout)
		if err != nil {
			return err
		}
		c.unprivilegedConn = unprivilegedConn
		c.closer = unprivilegedConn
		c.readMsg = unprivilegedConn.ReadMsg
		return nil
	}
	packetConn, err := listenPacket(c.privileged, controlFunc, c.destination)
	if err != nil {
		return err
	}
	c.packetConn = packetConn
	c.closer = packetConn
	switch conn := packetConn.(type) {
	case *net.IPConn:
		c.ipConn = conn
		c.readMsg = func(b, oob []byte) (n, oobn int, addr netip.Addr, err error) {
			var ipAddr *net.IPAddr
			n, oobn, _, ipAddr, err = conn.ReadMsgIP(b, oob)
			if err == nil {
				addr = M.AddrFromNet(ipAddr)
			}
			return
		}
	case *net.UDPConn:
		c.udpConn = conn
		c.readMsg = func(b, oob []byte) (n, oobn int, addr netip.Addr, err error) {
			var addrPort netip.AddrPort
			n, oobn, _, addrPort, err = conn.ReadMsgUDPAddrPort(b, oob)
			if err == nil {
				addr = addrPort.Addr()
			}
			return
		}
	default:
		_ = packetConn.Close()
		return E.New("unsupported conn type: ", reflect.TypeOf(packetConn))
	}
	return nil
}

func (c *Conn) isLinuxUnprivileged() bool {
	return (runtime.GOOS == "linux" || runtime.GOOS == "android") && !c.privileged
}

func (c *Conn) writeTo(payload []byte, destination netip.Addr, ttl int) error {
	if c.unprivilegedConn != nil {
		return common.Error(c.unprivilegedConn.WriteTo(payload, destination, ttl))
	}
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	if ttl >= 0 && ttl != c.lastTTL {
		var err error
		if !c.destination.Is6() {
			err = ipv4.NewPacketConn(c.packetConn).SetTTL(ttl)
		} else {
			err = ipv6.NewPacketConn(c.packetConn).SetHopLimit(ttl)
		}
		if err != nil {
			return err
		}
		c.lastTTL = ttl
	}
	if !c.destination.Is6() {
		destination = destination.Unmap()
	}
	if c.ipConn != nil {
		return common.Error(c.ipConn.WriteToIP(payload, &net.IPAddr{IP: destination.AsSlice(), Zone: destination.Zone()}))
	}
	return common.Error(c.udpConn.WriteToUDPAddrPort(payload, netip.AddrPortFrom(destination, 0)))
}

func (c *Conn) ReadIP(buffer *buf.Buffer) error {
	if c.destination.Is6() || c.isLinuxUnprivileged() {
		if !c.destination.Is6() {
			oob := ipv4.NewControlMessage(ipv4.FlagTTL)
			buffer.Advance(header.IPv4MinimumSize)
			var ttl int
			n, oobn, addr, err := c.readMsg(buffer.FreeBytes(), oob)
			if err != nil {
				return err
			}
			buffer.Truncate(n)
			if oobn > 0 {
				var controlMessage ipv4.ControlMessage
				err = controlMessage.Parse(oob[:oobn])
				if err != nil {
					return err
				}
				ttl = controlMessage.TTL
			}
			if !c.isLinuxUnprivileged() {
				icmpHdr := header.ICMPv4(buffer.Bytes())
				icmpHdr.SetIdent(^icmpHdr.Ident())
				icmpHdr.SetChecksum(header.ICMPv4Checksum(icmpHdr, 0))
			}
			ipHdr := header.IPv4(buffer.ExtendHeader(header.IPv4MinimumSize))
			ipHdr.Encode(&header.IPv4Fields{
				SrcAddr:     addr,
				DstAddr:     c.source.Load(),
				Protocol:    uint8(header.ICMPv4ProtocolNumber),
				TTL:         uint8(ttl),
				TotalLength: uint16(buffer.Len()),
			})
			ipHdr.SetChecksum(^ipHdr.CalculateChecksum())
		} else {
			var oob [1024]byte
			buffer.Advance(header.IPv6MinimumSize)
			var (
				hopLimit     int
				trafficClass int
			)
			n, oobn, addr, err := c.readMsg(buffer.FreeBytes(), oob[:])
			if err != nil {
				return err
			}
			buffer.Truncate(n)
			if n < header.ICMPv6MinimumSize {
				return E.New("invalid ICMPv6 header received")
			}
			if oobn > 0 {
				var controlMessage *ipv6.ControlMessage
				controlMessage, err = parseIPv6ControlMessage(oob[:oobn])
				if err != nil {
					return err
				}
				hopLimit = controlMessage.HopLimit
				trafficClass = controlMessage.TrafficClass
			}
			icmpHdr := header.ICMPv6(buffer.Bytes())
			if !c.isLinuxUnprivileged() {
				icmpHdr.SetIdent(^icmpHdr.Ident())
			}
			icmpHdr.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
				Header: icmpHdr,
				Src:    addr.AsSlice(),
				Dst:    c.source.Load().AsSlice(),
			}))
			ipHdr := header.IPv6(buffer.ExtendHeader(header.IPv6MinimumSize))
			ipHdr.Encode(&header.IPv6Fields{
				TrafficClass:      uint8(trafficClass),
				PayloadLength:     uint16(buffer.Len() - header.IPv6MinimumSize),
				TransportProtocol: header.ICMPv6ProtocolNumber,
				HopLimit:          uint8(hopLimit),
				SrcAddr:           addr,
				DstAddr:           c.source.Load(),
			})
		}
	} else {
		n, _, _, err := c.readMsg(buffer.FreeBytes(), nil)
		if err != nil {
			return err
		}
		buffer.Truncate(n)
		if buffer.Len() < header.IPv4MinimumSize {
			return E.New("invalid IPv4 header received")
		}
		ipHdr := header.IPv4(buffer.Bytes())
		if runtime.GOOS == "darwin" || runtime.GOOS == "ios" {
			// MacOS have different TotalLen and FragOff in ipv4 header from socket api:
			// https://stackoverflow.com/questions/13829712/mac-changes-ip-total-length-field/15881825#15881825
			// but in the tun api still same data format as other system
			ipHdr.SetTotalLength(ipHdr.TotalLengthDarwinRaw())
			ipHdr.SetFlagsFragmentOffset(ipHdr.FlagsDarwinRaw(), ipHdr.FragmentOffsetDarwinRaw())
		}
		if !ipHdr.IsValid(buffer.Len()) {
			return E.New("invalid IPv4 header received")
		}
		if ipHdr.PayloadLength() < header.ICMPv4MinimumSize {
			return E.New("invalid ICMPv4 header received")
		}
		ipHdr.SetDestinationAddr(c.source.Load())
		ipHdr.SetChecksum(^ipHdr.CalculateChecksum())
		icmpHdr := header.ICMPv4(ipHdr.Payload())
		if icmpHdr.Type() == header.ICMPv4EchoReply {
			icmpHdr.SetIdent(^icmpHdr.Ident())
			icmpHdr.SetChecksum(header.ICMPv4Checksum(icmpHdr, 0))
		}
	}
	return nil
}

func (c *Conn) ReadICMP(buffer *buf.Buffer) error {
	var (
		n   int
		err error
	)
	if c.destination.Is6() && c.ipConn != nil {
		n, _, err = c.ipConn.ReadFromIP(buffer.FreeBytes())
	} else {
		n, _, _, err = c.readMsg(buffer.FreeBytes(), nil)
	}
	if err != nil {
		return err
	}
	buffer.Truncate(n)
	if !c.isLinuxUnprivileged() && !c.destination.Is6() {
		ipHdr := header.IPv4(buffer.Bytes())
		buffer.Advance(int(ipHdr.HeaderLength()))
		icmpHdr := header.ICMPv4(buffer.Bytes())
		icmpHdr.SetIdent(^icmpHdr.Ident())
		icmpHdr.SetChecksum(header.ICMPv4Checksum(icmpHdr, 0))
		return nil
	}
	if c.destination.Is6() && !c.isLinuxUnprivileged() {
		icmpHdr := header.ICMPv6(buffer.Bytes())
		icmpHdr.SetIdent(^icmpHdr.Ident())
		icmpHdr.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
			Header: icmpHdr,
			Src:    c.destination.AsSlice(),
			Dst:    c.source.Load().AsSlice(),
		}))
	}
	return nil
}

func (c *Conn) WriteIP(buffer *buf.Buffer) error {
	defer buffer.Release()
	if !c.destination.Is6() {
		ipHdr := header.IPv4(buffer.Bytes())
		ttl := -1
		if !c.isLinuxUnprivileged() {
			ttl = int(ipHdr.TTL())
			icmpHdr := header.ICMPv4(ipHdr.Payload())
			icmpHdr.SetIdent(^icmpHdr.Ident())
			icmpHdr.SetChecksum(header.ICMPv4Checksum(icmpHdr, 0))
		}
		c.source.Store(M.AddrFromIP(ipHdr.SourceAddressSlice()))
		return c.writeTo(ipHdr.Payload(), ipHdr.DestinationAddr(), ttl)
	}
	ipHdr := header.IPv6(buffer.Bytes())
	hopLimit := -1
	if !c.isLinuxUnprivileged() {
		hopLimit = int(ipHdr.HopLimit())
		icmpHdr := header.ICMPv6(ipHdr.Payload())
		icmpHdr.SetIdent(^icmpHdr.Ident())
		icmpHdr.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
			Header: icmpHdr,
			Src:    ipHdr.SourceAddressSlice(),
			Dst:    ipHdr.DestinationAddressSlice(),
		}))
	}
	c.source.Store(M.AddrFromIP(ipHdr.SourceAddressSlice()))
	return c.writeTo(ipHdr.Payload(), ipHdr.DestinationAddr(), hopLimit)
}

func (c *Conn) WriteICMP(buffer *buf.Buffer) error {
	defer buffer.Release()
	if !c.isLinuxUnprivileged() {
		if !c.destination.Is6() {
			icmpHdr := header.ICMPv4(buffer.Bytes())
			icmpHdr.SetIdent(^icmpHdr.Ident())
			icmpHdr.SetChecksum(header.ICMPv4Checksum(icmpHdr, 0))
		} else {
			icmpHdr := header.ICMPv6(buffer.Bytes())
			icmpHdr.SetIdent(^icmpHdr.Ident())
			icmpHdr.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
				Header: icmpHdr,
				Src:    c.source.Load().AsSlice(),
				Dst:    c.destination.AsSlice(),
			}))
		}
	}
	return c.writeTo(buffer.Bytes(), c.destination, -1)
}

func (c *Conn) SetLocalAddr(addr netip.Addr) {
	c.source.Store(addr)
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	if c.unprivilegedConn != nil {
		return c.unprivilegedConn.SetReadDeadline(t)
	}
	return c.packetConn.SetReadDeadline(t)
}

func (c *Conn) Close() error {
	defer c.closed.Store(true)
	return c.closer.Close()
}

func (c *Conn) IsClosed() bool {
	return c.closed.Load()
}
