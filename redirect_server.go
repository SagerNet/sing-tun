//go:build linux

package tun

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/sys/unix"
)

type RedirectServer struct {
	ctx                 context.Context
	handler             AutoRedirectHandler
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
	packetConn          redirectPacketConn
	packetPort          uint16
	externalPacketFile  *os.File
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

func (s *RedirectServer) PacketFileDescriptor() (int, error) {
	if s.externalPacketFile == nil {
		return 0, os.ErrInvalid
	}
	return control.Conn0(s.externalPacketFile, func(fd uintptr) (int, error) {
		return unix.FcntlInt(fd, unix.F_DUPFD_CLOEXEC, 0)
	})
}

func NewRedirectServer(
	ctx context.Context,
	handler AutoRedirectHandler,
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
		listenConfig.Control = redirectTransparentControl(s.listenMark)
	}
	listener, err := listenConfig.Listen(s.ctx, M.NetworkFromNetAddr("tcp", s.listenAddress), M.SocksaddrFrom(s.listenAddress, 0).String())
	if err != nil {
		return err
	}
	s.listener = listener.(*net.TCPListener)
	if s.dnsServer6.IsValid() {
		err = s.listenPacket(listenConfig)
		if err != nil {
			if !s.transparent {
				s.listener.Close()
				return E.Cause(err, "listen packet")
			}
			s.logger.Warn("IPv6 UDP DNS queries to local addresses are not hijacked: ", err)
		}
	}
	if s.packetConn != nil {
		if !s.hijackDNS {
			s.udpNat = NewUDPNat(UDPNatOptions{
				Handler: &redirectPacketHandler{s.handler, M.SocksaddrFrom(s.dnsServer6, 53)},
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
				s.closePacket()
				s.listener.Close()
				return err
			}
		}
		go s.loopPacketIn()
	}
	go s.loopIn()
	return nil
}

func redirectTransparentControl(mark uint32) control.Func {
	return control.Append(func(network string, address string, conn syscall.RawConn) error {
		return control.Raw(conn, func(fd uintptr) error {
			err := syscall.SetsockoptInt(int(fd), syscall.SOL_IPV6, unix.IPV6_TRANSPARENT, 1)
			if err != nil {
				return E.Cause(err, "set IPV6_TRANSPARENT")
			}
			return nil
		})
	}, control.RoutingMark(mark))
}

func (s *RedirectServer) listenPacket(listenConfig net.ListenConfig) error {
	if s.externalTransparent {
		socket, peer, err := newRedirectPacketSocketPair()
		if err != nil {
			return err
		}
		s.packetConn = socket
		s.externalPacketFile = peer
		return nil
	}
	listener, err := listenRedirectPacket(s.ctx, listenConfig, s.transparent)
	if err != nil {
		return err
	}
	s.packetConn = listener
	s.packetPort = listener.Port()
	return nil
}

func (s *RedirectServer) closePacket() error {
	if s.packetConn == nil {
		return nil
	}
	err := s.packetConn.Close()
	if s.externalPacketFile != nil {
		err = E.Errors(err, s.externalPacketFile.Close())
	}
	return err
}

func (s *RedirectServer) Port() uint16 {
	return M.AddrPortFromNet(s.listener.Addr()).Port()
}

func (s *RedirectServer) PacketPort() uint16 {
	return s.packetPort
}

func (s *RedirectServer) Close() error {
	s.access.Lock()
	connections := s.connections
	s.connections = nil
	s.access.Unlock()
	err := E.Errors(s.listener.Close(), s.closePacket())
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
	buffer := make([]byte, redirectPacketBufferSize)
	for {
		payload, flow, err := s.packetConn.ReadPacket(buffer)
		if err != nil {
			if !E.IsClosed(err) {
				s.logger.Error(E.Cause(err, "read redirected packet"))
			}
			return
		}
		source := M.SocksaddrFromNetIP(flow.source).Unwrap()
		writer := &redirectPacketWriter{s.packetConn, flow}
		if s.hijackDNS {
			s.handler.NewDNSPacket(payload, source, M.SocksaddrFrom(s.dnsServer6, 53), writer)
			continue
		}
		destination := M.SocksaddrFrom(flow.destination, 53)
		sessionKey := s.udpNat.sessionKey(source, destination)
		sessionKey.interfaceIndex = uint32(flow.interfaceIndex)
		s.udpNat.newPacket(sessionKey, [][]byte{payload}, source, destination, writer)
	}
}
