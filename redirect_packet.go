//go:build linux

package tun

import (
	"context"
	"encoding/binary"
	"math"
	"net"
	"net/netip"
	"os"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/net/bpf"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

const redirectPacketBufferSize = redirectPacketSocketHeaderSize + math.MaxUint16

type redirectPacketFlow struct {
	source         netip.AddrPort
	destination    netip.Addr
	interfaceIndex int
}

type redirectPacketConn interface {
	N.FrontHeadroom
	ReadPacket(buffer []byte) (payload []byte, flow redirectPacketFlow, err error)
	WritePacket(buffer *buf.Buffer, flow redirectPacketFlow) error
	Close() error
}

type redirectPacketListener struct {
	packetConn *ipv6.PacketConn
	rawConn    *ipv6.PacketConn
}

func listenRedirectPacket(ctx context.Context, listenConfig net.ListenConfig, transparent bool) (*redirectPacketListener, error) {
	conn, err := listenConfig.ListenPacket(ctx, "udp6", "[::]:0")
	if err != nil {
		return nil, err
	}
	listener := &redirectPacketListener{packetConn: ipv6.NewPacketConn(conn)}
	err = listener.packetConn.SetControlMessage(ipv6.FlagDst|ipv6.FlagInterface, true)
	if err != nil {
		_ = listener.Close()
		return nil, err
	}
	if !transparent {
		return listener, nil
	}
	conn, err = listenConfig.ListenPacket(ctx, "ip6:17", "::")
	if err != nil {
		_ = listener.Close()
		return nil, E.Cause(err, "listen raw socket")
	}
	listener.rawConn = ipv6.NewPacketConn(conn)
	err = listener.rawConn.SetChecksum(true, 6)
	if err != nil {
		_ = listener.Close()
		return nil, E.Cause(err, "set raw socket checksum")
	}
	err = listener.rawConn.SetBPF(common.Must1(bpf.Assemble([]bpf.Instruction{bpf.RetConstant{Val: 0}})))
	if err != nil {
		_ = listener.Close()
		return nil, E.Cause(err, "set raw socket filter")
	}
	return listener, nil
}

func (l *redirectPacketListener) Port() uint16 {
	return M.AddrPortFromNet(l.packetConn.LocalAddr()).Port()
}

func (l *redirectPacketListener) FrontHeadroom() int {
	if l.rawConn == nil {
		return 0
	}
	return header.UDPMinimumSize
}

func (l *redirectPacketListener) ReadPacket(buffer []byte) ([]byte, redirectPacketFlow, error) {
	for {
		n, controlMessage, source, err := l.packetConn.ReadFrom(buffer)
		if err != nil {
			return nil, redirectPacketFlow{}, err
		}
		if controlMessage == nil {
			continue
		}
		return buffer[:n], redirectPacketFlow{
			source:         M.AddrPortFromNet(source),
			destination:    M.AddrFromIP(controlMessage.Dst),
			interfaceIndex: controlMessage.IfIndex,
		}, nil
	}
}

func (l *redirectPacketListener) WritePacket(buffer *buf.Buffer, flow redirectPacketFlow) error {
	defer buffer.Release()
	controlMessage := &ipv6.ControlMessage{
		Src:     flow.destination.AsSlice(),
		IfIndex: flow.interfaceIndex,
	}
	if l.rawConn == nil {
		_, err := l.packetConn.WriteTo(buffer.Bytes(), controlMessage, net.UDPAddrFromAddrPort(flow.source))
		return err
	}
	udpHdr := header.UDP(buffer.ExtendHeader(header.UDPMinimumSize))
	udpHdr.Encode(&header.UDPFields{
		SrcPort: 53,
		DstPort: flow.source.Port(),
		Length:  uint16(buffer.Len()),
	})
	_, err := l.rawConn.WriteTo(buffer.Bytes(), controlMessage, &net.IPAddr{IP: flow.source.Addr().AsSlice()})
	return err
}

func (l *redirectPacketListener) Close() error {
	err := l.packetConn.Close()
	if l.rawConn != nil {
		err = E.Errors(err, l.rawConn.Close())
	}
	return err
}

const redirectPacketSocketHeaderSize = 16 + 2 + 16 + 4

type redirectPacketSocket struct {
	conn net.Conn
}

func newRedirectPacketSocketPair() (*redirectPacketSocket, *os.File, error) {
	socketPair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	peer := os.NewFile(uintptr(socketPair[1]), "redirect-packet-peer")
	socket, err := newRedirectPacketSocket(socketPair[0])
	if err != nil {
		_ = peer.Close()
		return nil, nil, err
	}
	return socket, peer, nil
}

func newRedirectPacketSocket(fd int) (*redirectPacketSocket, error) {
	file := os.NewFile(uintptr(fd), "redirect-packet")
	if file == nil {
		return nil, os.ErrInvalid
	}
	defer file.Close()
	conn, err := net.FileConn(file)
	if err != nil {
		return nil, err
	}
	return &redirectPacketSocket{conn}, nil
}

func (s *redirectPacketSocket) FrontHeadroom() int {
	return redirectPacketSocketHeaderSize
}

func (s *redirectPacketSocket) ReadPacket(buffer []byte) ([]byte, redirectPacketFlow, error) {
	n, err := s.conn.Read(buffer)
	if err != nil {
		return nil, redirectPacketFlow{}, err
	}
	if n < redirectPacketSocketHeaderSize {
		return nil, redirectPacketFlow{}, E.New("invalid redirected packet length: ", n)
	}
	return buffer[redirectPacketSocketHeaderSize:n], redirectPacketFlow{
		source:         netip.AddrPortFrom(netip.AddrFrom16([16]byte(buffer[:16])), binary.BigEndian.Uint16(buffer[16:])),
		destination:    netip.AddrFrom16([16]byte(buffer[18:34])),
		interfaceIndex: int(binary.BigEndian.Uint32(buffer[34:])),
	}, nil
}

func (s *redirectPacketSocket) WritePacket(buffer *buf.Buffer, flow redirectPacketFlow) error {
	defer buffer.Release()
	packetHdr := buffer.ExtendHeader(redirectPacketSocketHeaderSize)
	source := flow.source.Addr().As16()
	copy(packetHdr, source[:])
	binary.BigEndian.PutUint16(packetHdr[16:], flow.source.Port())
	destination := flow.destination.As16()
	copy(packetHdr[18:], destination[:])
	binary.BigEndian.PutUint32(packetHdr[34:], uint32(flow.interfaceIndex))
	_, err := s.conn.Write(buffer.Bytes())
	return err
}

func (s *redirectPacketSocket) Close() error {
	return s.conn.Close()
}

type redirectPacketRelay struct {
	logger   logger.Logger
	listener *redirectPacketListener
	socket   *redirectPacketSocket
}

func (r *redirectPacketRelay) Start() {
	go r.loopRelay(r.listener, r.socket)
	go r.loopRelay(r.socket, r.listener)
}

func (r *redirectPacketRelay) Close() error {
	return common.Close(r.listener, r.socket)
}

func (r *redirectPacketRelay) loopRelay(source redirectPacketConn, destination redirectPacketConn) {
	buffer := make([]byte, redirectPacketBufferSize)
	for {
		payload, flow, err := source.ReadPacket(buffer)
		if err != nil {
			if !E.IsClosed(err) {
				r.logger.Error(E.Cause(err, "read redirected packet"))
			}
			return
		}
		packet := buf.NewSize(destination.FrontHeadroom() + len(payload))
		packet.Resize(destination.FrontHeadroom(), 0)
		common.Must1(packet.Write(payload))
		err = destination.WritePacket(packet, flow)
		if err != nil {
			if E.IsClosed(err) {
				return
			}
			r.logger.Error(E.Cause(err, "write redirected packet"))
		}
	}
}

type redirectPacketWriter struct {
	conn redirectPacketConn
	flow redirectPacketFlow
}

func (w *redirectPacketWriter) FrontHeadroom() int {
	return w.conn.FrontHeadroom()
}

func (w *redirectPacketWriter) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	return w.conn.WritePacket(buffer, w.flow)
}

type redirectPacketHandler struct {
	handler   N.UDPConnectionHandlerEx
	dnsServer M.Socksaddr
}

func (h *redirectPacketHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	h.handler.NewPacketConnectionEx(ctx, &dnsHijackPacketConn{
		PacketConn:           conn,
		originalDestination:  destination,
		rewrittenDestination: h.dnsServer,
	}, source, h.dnsServer, onClose)
}

var (
	_ redirectPacketConn = (*redirectPacketListener)(nil)
	_ redirectPacketConn = (*redirectPacketSocket)(nil)
	_ N.PacketWriter     = (*redirectPacketWriter)(nil)
	_ N.FrontHeadroom    = (*redirectPacketWriter)(nil)
)
