package tun

import (
	"net/netip"
	"sync"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
)

type udpEgressSocket struct {
	*UDPEgressConn
	anchorSocket  N.UDPSocket
	maxPacketSize int
}

func (c *UDPEgressConn) CreateUDPSocket(maxPacketSize int) N.UDPSocket {
	return &udpEgressSocket{
		UDPEgressConn: c,
		anchorSocket:  bufio.NewUDPSocket(c.anchor, maxPacketSize),
		maxPacketSize: maxPacketSize,
	}
}

func (m *udpEgressMember) udpSocket(maxPacketSize int) N.UDPSocket {
	m.socketOnce.Do(func() {
		m.socket = bufio.NewUDPSocket(m.conn, maxPacketSize)
	})
	return m.socket
}

func (s *udpEgressSocket) SendBatch(packets []*buf.Buffer, destination netip.AddrPort) error {
	socket := s.anchorSocket
	if member := s.pool.lookup(destination); member != nil {
		socket = member.udpSocket(s.maxPacketSize)
	}
	return socket.SendBatch(packets, destination)
}

func (s *udpEgressSocket) Receive(handle func([]N.PacketBuffer)) error {
	var access sync.Mutex
	deliver := func(packets []N.PacketBuffer) {
		access.Lock()
		handle(packets)
		access.Unlock()
	}
	var readers sync.WaitGroup
	s.pool.access.Lock()
	s.pool.attachLocked(func(member *udpEgressMember) {
		readers.Go(func() {
			member.udpSocket(s.maxPacketSize).Receive(deliver)
		})
	})
	s.pool.access.Unlock()
	err := s.anchorSocket.Receive(deliver)
	s.pool.Close()
	readers.Wait()
	return err
}
