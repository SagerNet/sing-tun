//go:build linux

package tun

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

type RedirectServer struct {
	ctx                 context.Context
	handler             N.TCPConnectionHandlerEx
	packetHandler       AutoRedirectHandler
	tunOptions          *Options
	interfaceFinder     control.InterfaceFinder
	useNFTables         bool
	dnsServer4          netip.Addr
	dnsServer6          netip.Addr
	hijackDNS           bool
	udpNat              *UDPNat
	logger              logger.Logger
	listenAddress       netip.Addr
	transparent         bool
	externalTransparent bool
	listenMark          uint32
	listener            *net.TCPListener
	packetConn          *ipv6.PacketConn
	access              sync.Mutex
	connections         map[*net.TCPConn]struct{}
}

func (s *RedirectServer) SetExternalTransparent() {
	s.transparent = true
	s.externalTransparent = true
}

func (s *RedirectServer) ListenerFileDescriptor() (int, error) {
	return control.Conn0(s.listener, func(fd uintptr) (int, error) {
		return unix.Dup(int(fd))
	})
}

func NewRedirectServer(
	ctx context.Context,
	handler N.TCPConnectionHandlerEx,
	logger logger.Logger,
	listenAddress netip.Addr,
	tunOptions *Options,
	interfaceFinder control.InterfaceFinder,
) *RedirectServer {
	return &RedirectServer{
		ctx:             ctx,
		handler:         handler,
		tunOptions:      tunOptions,
		interfaceFinder: interfaceFinder,
		logger:          logger,
		listenAddress:   listenAddress,
		connections:     make(map[*net.TCPConn]struct{}),
	}
}

func (s *RedirectServer) Start() error {
	if s.tunOptions != nil && s.tunOptions.DNSModeOrDefault() == DNSModeHijack {
		s.hijackDNS = len(s.tunOptions.DNSAddress) == 0
		if !s.useNFTables {
			inet4DNS, err := s.tunOptions.Inet4DNSAddress()
			if err != nil {
				return err
			}
			if len(inet4DNS) > 0 {
				s.dnsServer4 = inet4DNS[0]
			}
		}
		inet6DNS, err := s.tunOptions.Inet6DNSAddress()
		if err != nil {
			return err
		}
		if len(inet6DNS) > 0 {
			s.dnsServer6 = inet6DNS[0]
		}
	}
	var listenConfig net.ListenConfig
	// listenConfig.KeepAlive = C.TCPKeepAliveInitial
	listenConfig.KeepAlive = 10 * time.Minute
	if s.transparent && !s.externalTransparent {
		listenConfig.Control = control.Append(func(network string, address string, conn syscall.RawConn) error {
			return control.Raw(conn, func(fd uintptr) error {
				err := syscall.SetsockoptInt(int(fd), syscall.SOL_IPV6, unix.IPV6_TRANSPARENT, 1)
				if err != nil {
					return E.Cause(err, "set IPV6_TRANSPARENT")
				}
				return nil
			})
		}, control.RoutingMark(s.listenMark))
	}
	listener, err := listenConfig.Listen(s.ctx, M.NetworkFromNetAddr("tcp", s.listenAddress), M.SocksaddrFrom(s.listenAddress, 0).String())
	if err != nil {
		return err
	}
	s.listener = listener.(*net.TCPListener)
	if s.packetHandler != nil && s.dnsServer6.IsValid() {
		var conn net.PacketConn
		conn, err = listenConfig.ListenPacket(s.ctx, "udp6", "[::]:0")
		if err != nil {
			s.listener.Close()
			return err
		}
		packetConn := ipv6.NewPacketConn(conn)
		err = packetConn.SetControlMessage(ipv6.FlagDst|ipv6.FlagInterface, true)
		if err != nil {
			conn.Close()
			s.listener.Close()
			return err
		}
		if !s.hijackDNS {
			s.udpNat = NewUDPNat(UDPNatOptions{
				Handler: s.packetHandler,
				Prepare: func(source M.Socksaddr, destination M.Socksaddr, userData any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
					return true, s.ctx, userData.(N.PacketWriter), nil
				},
				Timeout:   time.Minute,
				Mapping:   NATMappingAddressAndPortDependent,
				Filtering: NATFilteringAddressAndPortDependent,
				Logger:    s.logger,
			})
			err = s.udpNat.Start()
			if err != nil {
				conn.Close()
				s.listener.Close()
				return err
			}
		}
		s.packetConn = packetConn
		go s.loopPacketIn()
	}
	go s.loopIn()
	return nil
}

func (s *RedirectServer) Port() uint16 {
	return M.AddrPortFromNet(s.listener.Addr()).Port()
}

func (s *RedirectServer) PacketPort() uint16 {
	return M.AddrPortFromNet(s.packetConn.LocalAddr()).Port()
}

func (s *RedirectServer) Close() error {
	s.access.Lock()
	connections := s.connections
	s.connections = nil
	s.access.Unlock()
	err := s.listener.Close()
	if s.packetConn != nil {
		err = E.Errors(err, s.packetConn.Close())
	}
	if s.udpNat != nil {
		err = E.Errors(err, s.udpNat.Close())
	}
	for conn := range connections {
		_ = conn.SetLinger(0)
		_ = conn.Close()
	}
	return err
}

func (s *RedirectServer) loopIn() {
	var retryDelay time.Duration
	for {
		conn, err := s.listener.AcceptTCP()
		if err != nil {
			s.access.Lock()
			closed := s.connections == nil
			s.access.Unlock()
			if closed && E.IsClosed(err) {
				return
			}
			var netError net.Error
			//nolint:staticcheck
			if errors.As(err, &netError) && netError.Temporary() {
				if retryDelay == 0 {
					retryDelay = 5 * time.Millisecond
				} else {
					retryDelay *= 2
				}
				if retryDelay > time.Second {
					retryDelay = time.Second
				}
				s.logger.Error("accept: ", err, ": retrying in ", retryDelay)
				time.Sleep(retryDelay)
				continue
			}
			s.listener.Close()
			s.logger.Error("serve error: ", err)
			return
		}
		retryDelay = 0
		source := M.SocksaddrFromNet(conn.RemoteAddr()).Unwrap()
		var destination M.Socksaddr
		if s.transparent && !source.IsIPv4() {
			destination = M.SocksaddrFromNet(conn.LocalAddr()).Unwrap()
		} else {
			var originalDestination netip.AddrPort
			originalDestination, err = control.GetOriginalDestination(conn)
			if err != nil {
				_ = conn.SetLinger(0)
				_ = conn.Close()
				s.logger.Error("process redirect connection from ", source, ": invalid connection: ", err)
				continue
			}
			destination = M.SocksaddrFromNetIP(originalDestination).Unwrap()
		}
		if destination.Port == 53 {
			if s.useNFTables {
				if s.dnsServer6.IsValid() && source.Addr.Is6() && source.Addr.IsLinkLocalUnicast() {
					destination = M.SocksaddrFrom(s.dnsServer6, 53)
				}
			} else if source.Addr.Is4() {
				if s.dnsServer4.IsValid() && isIPTablesDNSHijackSource(source.Addr, s.tunOptions, s.interfaceFinder) {
					destination = M.SocksaddrFrom(s.dnsServer4, 53)
				}
			} else if s.dnsServer6.IsValid() && isIPTablesDNSHijackSource(source.Addr, s.tunOptions, s.interfaceFinder) {
				destination = M.SocksaddrFrom(s.dnsServer6, 53)
			}
		}
		s.access.Lock()
		if s.connections == nil {
			s.access.Unlock()
			_ = conn.SetLinger(0)
			_ = conn.Close()
			return
		}
		s.connections[conn] = struct{}{}
		s.access.Unlock()
		go s.handler.NewConnectionEx(s.ctx, conn, source, destination, func(error) {
			s.access.Lock()
			delete(s.connections, conn)
			s.access.Unlock()
		})
	}
}

func (s *RedirectServer) loopPacketIn() {
	buffer := make([]byte, 65535)
	for {
		n, controlMessage, source, err := s.packetConn.ReadFrom(buffer)
		if err != nil {
			if !E.IsClosed(err) {
				s.logger.Error(E.Cause(err, "read redirected packet"))
			}
			return
		}
		if controlMessage == nil {
			continue
		}
		sourceAddr := M.SocksaddrFromNet(source).Unwrap()
		destinationAddr := M.SocksaddrFrom(s.dnsServer6, 53)
		writer := &redirectPacketWriter{
			packetConn: s.packetConn,
			source:     source,
			controlMessage: ipv6.ControlMessage{
				Src:     controlMessage.Dst,
				IfIndex: controlMessage.IfIndex,
			},
		}
		if s.hijackDNS {
			s.packetHandler.NewDNSPacket(buffer[:n], sourceAddr, destinationAddr, writer)
		} else {
			s.udpNat.NewPacket([][]byte{buffer[:n]}, sourceAddr, destinationAddr, writer)
		}
	}
}

type redirectPacketWriter struct {
	packetConn     *ipv6.PacketConn
	source         net.Addr
	controlMessage ipv6.ControlMessage
}

func (w *redirectPacketWriter) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	_, err := w.packetConn.WriteTo(buffer.Bytes(), &w.controlMessage, w.source)
	return err
}

var _ N.PacketWriter = (*redirectPacketWriter)(nil)
