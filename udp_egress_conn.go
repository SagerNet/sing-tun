package tun

import (
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type udpEgressBatch struct {
	buffers []*buf.Buffer
	sources []M.Socksaddr
	options *N.ReadWaitOptions
	err     error
}

func (c *udpEgressConn) InitializeReadWaiter(options N.ReadWaitOptions) bool {
	c.startReaders(&options)
	return false
}

func (c *udpEgressConn) startReaders(options *N.ReadWaitOptions) {
	c.access.Lock()
	defer c.access.Unlock()
	if c.members == nil {
		return
	}
	if options == nil {
		if c.readOptions.Load() != nil {
			return
		}
		options = &N.ReadWaitOptions{MTU: 65535, BatchSize: 1}
	}
	if c.readOptions.Swap(options) != nil {
		return
	}
	c.startReader(c.anchor.conn)
	for _, member := range c.members {
		c.startReader(member.conn)
	}
}

func (c *udpEgressConn) startReader(conn *net.UDPConn) {
	c.readers.Go(func() {
		reader := bufio.NewPacketBatchReadWaiter(bufio.NewPacketConn(conn))
		var options *N.ReadWaitOptions
		for {
			if current := c.readOptions.Load(); current != options {
				options = current
				reader.InitializeReadWaiter(*options)
			}
			buffers, sources, err := reader.WaitReadPackets()
			if err != nil && (conn != c.anchor.conn || E.IsClosed(err)) {
				return
			}
			select {
			case c.batches <- udpEgressBatch{buffers, sources, options, err}:
			case <-c.done:
				buf.ReleaseMulti(buffers)
				return
			}
		}
	})
}

func (c *udpEgressConn) readBatch(single bool) ([]*buf.Buffer, []M.Socksaddr, error) {
	if c.readOptions.Load() == nil {
		c.startReaders(nil)
	}
	c.readAccess.Lock()
	defer c.readAccess.Unlock()
	batch := c.pending
	if len(batch.buffers) == 0 {
		var loaded bool
		batch, loaded = <-c.batches
		if !loaded {
			return nil, nil, net.ErrClosed
		}
	}
	options := c.readOptions.Load()
	limit := options.BatchSize
	if single {
		limit = 1
	}
	if limit > 0 && len(batch.buffers) > limit {
		c.pending = udpEgressBatch{buffers: batch.buffers[limit:], sources: batch.sources[limit:], options: batch.options}
		batch.buffers = batch.buffers[:limit:limit]
		batch.sources = batch.sources[:limit:limit]
	} else {
		c.pending = udpEgressBatch{}
	}
	if !single && options != batch.options && options.NeedHeadroom() {
		for i, buffer := range batch.buffers {
			batch.buffers[i] = options.Copy(buffer)
		}
	}
	return batch.buffers, batch.sources, batch.err
}

func (c *udpEgressConn) WaitReadPackets() ([]*buf.Buffer, []M.Socksaddr, error) {
	return c.readBatch(false)
}

func (c *udpEgressConn) ReadFrom(buffer []byte) (int, net.Addr, error) {
	n, source, err := c.ReadFromUDPAddrPort(buffer)
	if err != nil {
		return 0, nil, err
	}
	return n, net.UDPAddrFromAddrPort(source), nil
}

func (c *udpEgressConn) ReadFromUDPAddrPort(buffer []byte) (int, netip.AddrPort, error) {
	buffers, sources, err := c.readBatch(true)
	if err != nil {
		return 0, netip.AddrPort{}, err
	}
	copied := copy(buffer, buffers[0].Bytes())
	buffers[0].Release()
	return copied, sources[0].AddrPort(), nil
}

func (c *udpEgressConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	n, source, err := c.ReadFromUDPAddrPort(buffer.FreeBytes())
	if err != nil {
		return M.Socksaddr{}, err
	}
	buffer.Truncate(n)
	return M.SocksaddrFromNetIP(source).Unwrap(), nil
}

func (c *udpEgressConn) WriteTo(buffer []byte, addr net.Addr) (int, error) {
	destination := M.SocksaddrFromNet(addr)
	if !destination.IsIP() {
		return 0, E.Cause(os.ErrInvalid, "invalid UDP destination: ", addr)
	}
	return c.WriteToUDPAddrPort(buffer, destination.AddrPort())
}

func (c *udpEgressConn) WriteToUDPAddrPort(buffer []byte, destination netip.AddrPort) (int, error) {
	return c.lookup(destination.Addr()).conn.WriteToUDPAddrPort(buffer, destination)
}

func (c *udpEgressConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	return common.Error(c.WriteToUDPAddrPort(buffer.Bytes(), destination.AddrPort()))
}

func (c *udpEgressConn) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	var messageTooLongErr error
	for len(buffers) > 0 {
		destination := destinations[0]
		member := c.lookup(destination.Addr)
		count := 1
		for count < len(buffers) {
			if destinations[count] != destination && c.lookup(destinations[count].Addr) != member {
				break
			}
			count++
		}
		err := member.writer.WritePacketBatch(buffers[:count], destinations[:count])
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

func (c *udpEgressConn) LocalAddr() net.Addr {
	return c.anchor.conn.LocalAddr()
}

func (c *udpEgressConn) SetDeadline(t time.Time) error {
	return c.anchor.conn.SetDeadline(t)
}

func (c *udpEgressConn) SetReadDeadline(t time.Time) error {
	return c.anchor.conn.SetReadDeadline(t)
}

func (c *udpEgressConn) SetWriteDeadline(t time.Time) error {
	return c.anchor.conn.SetWriteDeadline(t)
}

func (c *udpEgressConn) Close() error {
	c.access.Lock()
	defer c.access.Unlock()
	if c.members == nil {
		return nil
	}
	c.options.InterfaceFinder.UnregisterInterfaceUpdateCallback(c.finderElement)
	c.state.Store(nil)
	close(c.done)
	c.anchor.conn.Close()
	for _, member := range c.members {
		member.conn.Close()
	}
	c.members = nil
	c.readers.Wait()
	close(c.batches)
	c.readAccess.Lock()
	buf.ReleaseMulti(c.pending.buffers)
	c.pending = udpEgressBatch{}
	c.readAccess.Unlock()
	return nil
}
