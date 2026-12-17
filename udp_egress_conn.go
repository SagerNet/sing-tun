package tun

import (
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type UDPEgressConn struct {
	anchor    *net.UDPConn
	writer    N.PacketBatchWriter
	pool      *UDPEgressPool
	closeOnce sync.Once
}

type udpEgressQueue struct {
	packets chan udpEgressPacket
	done    chan struct{}
	readers sync.WaitGroup
}

type udpEgressPacket struct {
	buffer *buf.Buffer
	source netip.AddrPort
	err    error
}

func NewUDPEgressConn(anchor *net.UDPConn, pool *UDPEgressPool) *UDPEgressConn {
	return &UDPEgressConn{
		anchor: anchor,
		writer: bufio.NewPacketBatchWriter(bufio.NewPacketConn(anchor)),
		pool:   pool,
	}
}

func (p *UDPEgressPool) ReceiveEgress(buffer []byte) (int, netip.AddrPort, error) {
	return p.readFrom(nil, buffer)
}

func (p *UDPEgressPool) readFrom(anchor *net.UDPConn, buffer []byte) (int, netip.AddrPort, error) {
	p.access.Lock()
	if p.port == 0 {
		p.access.Unlock()
		return 0, netip.AddrPort{}, net.ErrClosed
	}
	queue := p.packets
	if queue == nil {
		queue = &udpEgressQueue{packets: make(chan udpEgressPacket, 128), done: make(chan struct{})}
		p.packets = queue
		if anchor != nil {
			queue.readers.Go(func() { queue.read(anchor, true) })
		}
		p.attachLocked(func(member *udpEgressMember) {
			queue.readers.Go(func() { queue.read(member.conn, false) })
		})
	}
	p.access.Unlock()
	packet, loaded := <-queue.packets
	if !loaded {
		return 0, netip.AddrPort{}, net.ErrClosed
	}
	if packet.err != nil {
		return 0, netip.AddrPort{}, packet.err
	}
	copied := copy(buffer, packet.buffer.Bytes())
	packet.buffer.Release()
	return copied, packet.source, nil
}

func (q *udpEgressQueue) read(conn *net.UDPConn, anchor bool) {
	for {
		buffer := buf.NewSize(65535)
		dataLength, source, err := conn.ReadFromUDPAddrPort(buffer.FreeBytes())
		if err != nil {
			buffer.Release()
			if !anchor || E.IsClosed(err) {
				return
			}
			buffer = nil
		} else {
			buffer.Extend(dataLength)
		}
		select {
		case q.packets <- udpEgressPacket{buffer: buffer, source: source, err: err}:
		case <-q.done:
			buffer.Release()
			return
		}
	}
}

func (q *udpEgressQueue) close() {
	close(q.done)
	q.readers.Wait()
	close(q.packets)
	for packet := range q.packets {
		packet.buffer.Release()
	}
}

func (c *UDPEgressConn) ReadFrom(buffer []byte) (int, net.Addr, error) {
	n, source, err := c.ReadFromUDPAddrPort(buffer)
	if err != nil {
		return 0, nil, err
	}
	return n, net.UDPAddrFromAddrPort(source), nil
}

func (c *UDPEgressConn) ReadFromUDPAddrPort(buffer []byte) (int, netip.AddrPort, error) {
	return c.pool.readFrom(c.anchor, buffer)
}

func (c *UDPEgressConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	n, source, err := c.ReadFromUDPAddrPort(buffer.FreeBytes())
	if err != nil {
		return M.Socksaddr{}, err
	}
	buffer.Truncate(n)
	return M.SocksaddrFromNetIP(source).Unwrap(), nil
}

func (c *UDPEgressConn) ReadPacketBatches(mtu int, handle func([]N.PacketBuffer)) error {
	var access sync.Mutex
	deliver := func(packets []N.PacketBuffer) {
		access.Lock()
		handle(packets)
		access.Unlock()
	}
	var readers sync.WaitGroup
	c.pool.access.Lock()
	c.pool.attachLocked(func(member *udpEgressMember) {
		readers.Go(func() {
			bufio.ReadPacketBatches(bufio.NewPacketConn(member.conn), mtu, deliver)
		})
	})
	c.pool.access.Unlock()
	err := bufio.ReadPacketBatches(bufio.NewPacketConn(c.anchor), mtu, deliver)
	c.pool.Close()
	readers.Wait()
	return err
}

func (c *UDPEgressConn) WriteTo(buffer []byte, addr net.Addr) (int, error) {
	destination := M.SocksaddrFromNet(addr)
	if !destination.IsIP() {
		return 0, E.Cause(os.ErrInvalid, "invalid UDP destination: ", addr)
	}
	return c.WriteToUDPAddrPort(buffer, destination.AddrPort())
}

func (c *UDPEgressConn) WriteToUDPAddrPort(buffer []byte, destination netip.AddrPort) (int, error) {
	memberConn := c.pool.LookupEgress(destination)
	if memberConn != nil {
		return memberConn.WriteToUDPAddrPort(buffer, destination)
	}
	return c.anchor.WriteToUDPAddrPort(buffer, destination)
}

func (c *UDPEgressConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	return common.Error(c.WriteToUDPAddrPort(buffer.Bytes(), destination.AddrPort()))
}

func (c *UDPEgressConn) batchWriter(destination M.Socksaddr) N.PacketBatchWriter {
	if member := c.pool.lookup(destination.AddrPort()); member != nil {
		return member.writer
	}
	return c.writer
}

func (c *UDPEgressConn) SendPacketBatch(packets []*buf.Buffer, destination M.Socksaddr) error {
	return bufio.SendPacketBatch(c.batchWriter(destination), packets, destination)
}

func (c *UDPEgressConn) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	var messageTooLongErr error
	for len(buffers) > 0 {
		writer := c.batchWriter(destinations[0])
		count := 1
		for count < len(buffers) && c.batchWriter(destinations[count]) == writer {
			count++
		}
		err := writer.WritePacketBatch(buffers[:count], destinations[:count])
		buffers, destinations = buffers[count:], destinations[count:]
		if err != nil {
			if N.IsPacketTooBig(err) {
				messageTooLongErr = err
				continue
			}
			buf.ReleaseMulti(buffers)
			return err
		}
	}
	return messageTooLongErr
}

func (c *UDPEgressConn) LocalAddr() net.Addr {
	return c.anchor.LocalAddr()
}

func (c *UDPEgressConn) SetDeadline(t time.Time) error {
	return c.anchor.SetDeadline(t)
}

func (c *UDPEgressConn) SetReadDeadline(t time.Time) error {
	return c.anchor.SetReadDeadline(t)
}

func (c *UDPEgressConn) SetWriteDeadline(t time.Time) error {
	return c.anchor.SetWriteDeadline(t)
}

func (c *UDPEgressConn) Close() error {
	c.closeOnce.Do(func() {
		c.anchor.Close()
		c.pool.Close()
	})
	return nil
}
