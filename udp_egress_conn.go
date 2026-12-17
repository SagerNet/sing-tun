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
	options N.ReadWaitOptions
	batches chan udpEgressBatch
	done    chan struct{}
	readers sync.WaitGroup
}

type udpEgressBatch struct {
	buffers []*buf.Buffer
	sources []M.Socksaddr
	err     error
}

type udpEgressReadWaiter struct {
	*udpEgressQueue
	conn *UDPEgressConn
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
	queue := p.readQueue(anchor, N.ReadWaitOptions{MTU: 65535, BatchSize: 1})
	buffers, sources, err := queue.WaitReadPackets()
	if err != nil {
		return 0, netip.AddrPort{}, err
	}
	copied := copy(buffer, buffers[0].Bytes())
	buffers[0].Release()
	return copied, sources[0].AddrPort(), nil
}

func (p *UDPEgressPool) readQueue(anchor *net.UDPConn, options N.ReadWaitOptions) *udpEgressQueue {
	p.access.Lock()
	defer p.access.Unlock()
	if p.port == 0 {
		return nil
	}
	if p.queue == nil {
		p.queue = &udpEgressQueue{
			options: options,
			batches: make(chan udpEgressBatch),
			done:    make(chan struct{}),
		}
		if anchor != nil {
			p.queue.start(anchor, true)
		}
		for _, member := range p.members {
			p.queue.start(member.conn, false)
		}
	}
	return p.queue
}

func (q *udpEgressQueue) start(conn *net.UDPConn, anchor bool) {
	q.readers.Go(func() {
		reader := bufio.NewPacketBatchReadWaiter(bufio.NewPacketConn(conn))
		reader.InitializeReadWaiter(q.options)
		for {
			buffers, sources, err := reader.WaitReadPackets()
			if err != nil && (!anchor || E.IsClosed(err)) {
				return
			}
			select {
			case q.batches <- udpEgressBatch{buffers, sources, err}:
			case <-q.done:
				buf.ReleaseMulti(buffers)
				return
			}
		}
	})
}

func (q *udpEgressQueue) WaitReadPackets() ([]*buf.Buffer, []M.Socksaddr, error) {
	if q == nil {
		return nil, nil, net.ErrClosed
	}
	batch, loaded := <-q.batches
	if !loaded {
		return nil, nil, net.ErrClosed
	}
	return batch.buffers, batch.sources, batch.err
}

func (q *udpEgressQueue) close() {
	close(q.done)
	q.readers.Wait()
	close(q.batches)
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

func (c *UDPEgressConn) CreatePacketBatchReadWaiter() (N.PacketBatchReadWaiter, bool) {
	return &udpEgressReadWaiter{conn: c}, true
}

func (w *udpEgressReadWaiter) InitializeReadWaiter(options N.ReadWaitOptions) bool {
	w.udpEgressQueue = w.conn.pool.readQueue(w.conn.anchor, options)
	return false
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

func (c *UDPEgressConn) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	var messageTooLongErr error
	for len(buffers) > 0 {
		destination := destinations[0]
		member := c.pool.lookup(destination.AddrPort())
		writer := c.writer
		if member != nil {
			writer = member.writer
		}
		count := 1
		for count < len(buffers) {
			if destinations[count] != destination && c.pool.lookup(destinations[count].AddrPort()) != member {
				break
			}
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
