package tun

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type udpEgressConn struct {
	stop             func()
	anchor           udpEgressMember
	port             uint16
	access           sync.Mutex
	state            atomic.Pointer[[]*udpEgressMember]
	reader           udpEgressMemberReader
	packetReader     atomic.Pointer[udpEgressReader[udpEgressPacket]]
	readers          sync.WaitGroup
	deadlineAccess   sync.Mutex
	readDeadline     time.Time
	interruptPending bool
	fanIn            bool
	changed          chan struct{}
	done             chan struct{}
}

type udpEgressMember struct {
	prefix netip.Prefix
	conn   *net.UDPConn
	writer N.PacketBatchWriter
}

func NewUDPEgressConn(anchor *net.UDPConn, options UDPEgressOptions) net.PacketConn {
	c := &udpEgressConn{
		anchor: udpEgressMember{
			conn:   anchor,
			writer: bufio.NewPacketBatchWriter(bufio.NewPacketConn(anchor)),
		},
		port:    anchor.LocalAddr().(*net.UDPAddr).AddrPort().Port(),
		changed: make(chan struct{}, 1),
		done:    make(chan struct{}),
	}
	c.stop = WatchUDPEgress(options, c.addMember)
	return c
}

func (c *udpEgressConn) lookup(destination netip.Addr) *udpEgressMember {
	if members := c.state.Load(); members != nil {
		address := destination.Unmap()
		for _, member := range *members {
			if member.prefix.Contains(address) {
				return member
			}
		}
	}
	return &c.anchor
}

func (c *udpEgressConn) addMember(_ int, prefix netip.Prefix, memberControl control.Func) (remove func(), err error) {
	network := "udp4"
	if prefix.Addr().Is6() {
		network = "udp6"
	}
	listenConfig := net.ListenConfig{Control: control.Append(control.DisableUDPNetReset(), memberControl)}
	packetConn, err := listenConfig.ListenPacket(context.Background(), network, netip.AddrPortFrom(prefix.Addr(), c.port).String())
	if err != nil {
		return nil, err
	}
	member := &udpEgressMember{
		prefix: prefix.Masked(),
		conn:   packetConn.(*net.UDPConn),
		writer: bufio.NewPacketBatchWriter(bufio.NewPacketConn(packetConn)),
	}
	c.access.Lock()
	defer c.access.Unlock()
	var members []*udpEgressMember
	if current := c.state.Load(); current != nil {
		members = slices.Clone(*current)
	}
	members = append(members, member)
	slices.SortFunc(members, func(firstMember, secondMember *udpEgressMember) int {
		return secondMember.prefix.Bits() - firstMember.prefix.Bits()
	})
	c.setMembers(members)
	if c.reader != nil {
		c.reader.startMember(member.conn)
	}
	return func() {
		c.access.Lock()
		defer c.access.Unlock()
		members := slices.Clone(*c.state.Load())
		index := slices.Index(members, member)
		c.setMembers(slices.Delete(members, index, index+1))
		member.conn.Close()
	}, nil
}

func (c *udpEgressConn) setMembers(members []*udpEgressMember) {
	hadMembers := c.state.Load() != nil
	if len(members) == 0 {
		c.state.Store(nil)
	} else {
		c.state.Store(&members)
	}
	if c.reader != nil && hadMembers != (len(members) > 0) {
		select {
		case c.changed <- struct{}{}:
		default:
		}
		c.interruptRead()
	}
}

const udpEgressBufferSize = 65535

var udpEgressInterrupt = time.Unix(1, 0)

type udpEgressMemberReader interface {
	startMember(conn *net.UDPConn)
}

type udpEgressValue interface {
	release()
}

type udpEgressPacket struct {
	buffer *buf.Buffer
	n      int
	source netip.AddrPort
}

func (p udpEgressPacket) release() {
	if p.buffer != nil {
		p.buffer.Release()
	}
}

type udpEgressBatch struct {
	buffers []*buf.Buffer
	sources []M.Socksaddr
}

func (b udpEgressBatch) release() {
	buf.ReleaseMulti(b.buffers)
}

type udpEgressResult[T udpEgressValue] struct {
	value T
	err   error
}

type udpEgressReader[T udpEgressValue] struct {
	conn       *udpEgressConn
	readAnchor func() (T, error)
	newReader  func(conn *net.UDPConn) func() (T, error)
	received   chan udpEgressResult[T]
	access     sync.Mutex
	stop       chan struct{}
	stopped    chan struct{}
	held       *udpEgressResult[T]
}

func (r *udpEgressReader[T]) startMember(conn *net.UDPConn) {
	read := r.newReader(conn)
	r.conn.readers.Go(func() {
		for {
			value, err := read()
			if err != nil {
				return
			}
			select {
			case r.received <- udpEgressResult[T]{value: value}:
			case <-r.conn.done:
				value.release()
				return
			}
		}
	})
}

func (r *udpEgressReader[T]) wait(readDirect func() (T, error)) (value T, err error) {
	r.access.Lock()
	defer r.access.Unlock()
	c := r.conn
	for {
		hasMembers := c.state.Load() != nil
		if r.stop == nil && hasMembers {
			r.startFanIn()
		} else if r.stop != nil && !hasMembers {
			r.stopFanIn()
		}
		if r.stop == nil {
			if held := r.held; held != nil {
				r.held = nil
				return held.value, held.err
			}
			select {
			case result := <-r.received:
				return result.value, result.err
			default:
			}
			value, err = readDirect()
			if !c.interrupted(err) {
				return
			}
			continue
		}
		var timeout <-chan time.Time
		if deadline := c.loadReadDeadline(); !deadline.IsZero() {
			timeout = time.After(time.Until(deadline))
		}
		select {
		case result := <-r.received:
			return result.value, result.err
		case <-c.changed:
		case <-timeout:
			return value, os.ErrDeadlineExceeded
		case <-c.done:
			return value, net.ErrClosed
		}
	}
}

func (r *udpEgressReader[T]) startFanIn() {
	stop := make(chan struct{})
	stopped := make(chan struct{})
	r.stop, r.stopped = stop, stopped
	c := r.conn
	c.setFanIn(true)
	go func() {
		defer close(stopped)
		for {
			value, err := r.readAnchor()
			if err != nil {
				if E.IsClosed(err) {
					return
				}
				if c.interrupted(err) {
					select {
					case <-stop:
						return
					default:
						continue
					}
				}
			}
			select {
			case r.received <- udpEgressResult[T]{value, err}:
			case <-stop:
				r.held = &udpEgressResult[T]{value, err}
				return
			case <-c.done:
				value.release()
				return
			}
		}
	}()
}

func (r *udpEgressReader[T]) stopFanIn() {
	close(r.stop)
	r.conn.interruptRead()
	<-r.stopped
	r.stop, r.stopped = nil, nil
	r.conn.setFanIn(false)
}

func (c *udpEgressConn) attachReaderLocked(reader udpEgressMemberReader) {
	if c.reader != nil {
		return
	}
	c.reader = reader
	if members := c.state.Load(); members != nil {
		for _, member := range *members {
			reader.startMember(member.conn)
		}
	}
}

func (c *udpEgressConn) interruptRead() {
	c.deadlineAccess.Lock()
	defer c.deadlineAccess.Unlock()
	c.interruptPending = true
	c.anchor.conn.SetReadDeadline(udpEgressInterrupt)
}

func (c *udpEgressConn) interrupted(err error) bool {
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		return false
	}
	c.deadlineAccess.Lock()
	defer c.deadlineAccess.Unlock()
	if !c.interruptPending && !c.fanIn {
		return false
	}
	c.interruptPending = false
	c.applyReadDeadlineLocked()
	return true
}

func (c *udpEgressConn) setFanIn(fanIn bool) {
	c.deadlineAccess.Lock()
	defer c.deadlineAccess.Unlock()
	c.fanIn = fanIn
	c.interruptPending = false
	c.applyReadDeadlineLocked()
}

func (c *udpEgressConn) applyReadDeadlineLocked() {
	if c.fanIn {
		c.anchor.conn.SetReadDeadline(time.Time{})
	} else {
		c.anchor.conn.SetReadDeadline(c.readDeadline)
	}
}

func (c *udpEgressConn) loadReadDeadline() time.Time {
	c.deadlineAccess.Lock()
	defer c.deadlineAccess.Unlock()
	return c.readDeadline
}

type udpEgressBatchReader struct {
	conn   *udpEgressConn
	anchor N.PacketBatchReadWaiter
	reader *udpEgressReader[udpEgressBatch]
}

func (c *udpEgressConn) CreatePacketBatchReadWaiter() (N.PacketBatchReadWaiter, bool) {
	anchor, created := bufio.CreatePacketBatchReadWaiter(bufio.NewPacketConn(c.anchor.conn))
	if !created {
		return nil, false
	}
	return &udpEgressBatchReader{conn: c, anchor: anchor}, true
}

func (r *udpEgressBatchReader) InitializeReadWaiter(options N.ReadWaitOptions) bool {
	needCopy := r.anchor.InitializeReadWaiter(options)
	r.reader = &udpEgressReader[udpEgressBatch]{
		conn: r.conn,
		readAnchor: func() (udpEgressBatch, error) {
			buffers, sources, err := r.anchor.WaitReadPackets()
			return udpEgressBatch{buffers, sources}, err
		},
		newReader: func(conn *net.UDPConn) func() (udpEgressBatch, error) {
			waiter, _ := bufio.CreatePacketBatchReadWaiter(bufio.NewPacketConn(conn))
			waiter.InitializeReadWaiter(options)
			return func() (udpEgressBatch, error) {
				buffers, sources, err := waiter.WaitReadPackets()
				return udpEgressBatch{buffers, sources}, err
			}
		},
		received: make(chan udpEgressResult[udpEgressBatch]),
	}
	r.conn.access.Lock()
	r.conn.attachReaderLocked(r.reader)
	r.conn.access.Unlock()
	return needCopy
}

func (r *udpEgressBatchReader) WaitReadPackets() ([]*buf.Buffer, []M.Socksaddr, error) {
	batch, err := r.reader.wait(r.reader.readAnchor)
	return batch.buffers, batch.sources, err
}

func (c *udpEgressConn) loadPacketReader() *udpEgressReader[udpEgressPacket] {
	if reader := c.packetReader.Load(); reader != nil {
		return reader
	}
	c.access.Lock()
	defer c.access.Unlock()
	if reader := c.packetReader.Load(); reader != nil {
		return reader
	}
	reader := &udpEgressReader[udpEgressPacket]{
		conn: c,
		readAnchor: func() (udpEgressPacket, error) {
			return readUDPEgressPacket(c.anchor.conn)
		},
		newReader: func(conn *net.UDPConn) func() (udpEgressPacket, error) {
			return func() (udpEgressPacket, error) {
				return readUDPEgressPacket(conn)
			}
		},
		received: make(chan udpEgressResult[udpEgressPacket]),
	}
	c.attachReaderLocked(reader)
	c.packetReader.Store(reader)
	return reader
}

func readUDPEgressPacket(conn *net.UDPConn) (udpEgressPacket, error) {
	buffer := buf.NewSize(udpEgressBufferSize)
	n, source, err := conn.ReadFromUDPAddrPort(buffer.FreeBytes())
	if err != nil {
		buffer.Release()
		return udpEgressPacket{}, err
	}
	buffer.Truncate(n)
	return udpEgressPacket{buffer: buffer, source: source}, nil
}

func (c *udpEgressConn) ReadFromUDPAddrPort(buffer []byte) (int, netip.AddrPort, error) {
	packet, err := c.loadPacketReader().wait(func() (udpEgressPacket, error) {
		n, source, err := c.anchor.conn.ReadFromUDPAddrPort(buffer)
		return udpEgressPacket{n: n, source: source}, err
	})
	if err != nil {
		return 0, netip.AddrPort{}, err
	}
	if packet.buffer != nil {
		packet.n = copy(buffer, packet.buffer.Bytes())
		packet.buffer.Release()
	}
	return packet.n, packet.source, nil
}

func (c *udpEgressConn) ReadFrom(buffer []byte) (int, net.Addr, error) {
	n, source, err := c.ReadFromUDPAddrPort(buffer)
	if err != nil {
		return 0, nil, err
	}
	return n, net.UDPAddrFromAddrPort(source), nil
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
	if c.state.Load() == nil {
		return c.anchor.writer.WritePacketBatch(buffers, destinations)
	}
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
	err := c.anchor.conn.SetWriteDeadline(t)
	if err != nil {
		return err
	}
	return c.SetReadDeadline(t)
}

func (c *udpEgressConn) SetReadDeadline(t time.Time) error {
	c.deadlineAccess.Lock()
	defer c.deadlineAccess.Unlock()
	c.readDeadline = t
	if c.fanIn {
		select {
		case c.changed <- struct{}{}:
		default:
		}
		return nil
	}
	if c.interruptPending {
		return nil
	}
	return c.anchor.conn.SetReadDeadline(t)
}

func (c *udpEgressConn) SetWriteDeadline(t time.Time) error {
	return c.anchor.conn.SetWriteDeadline(t)
}

func (c *udpEgressConn) Close() error {
	c.stop()
	c.access.Lock()
	defer c.access.Unlock()
	select {
	case <-c.done:
		return nil
	default:
	}
	close(c.done)
	err := c.anchor.conn.Close()
	c.readers.Wait()
	return err
}
