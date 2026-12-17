package tun

import (
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
)

type OutboundQueue struct {
	tun              *MemoryTun
	handler          func(packets []*buf.Buffer)
	pathMTU          atomic.Uint32
	access           sync.Mutex
	control          goPacketRing
	datagram         goPacketRing
	data             goPacketRing
	dataTurn         bool
	dataQueued       atomic.Int32
	transmitInterest bool
	writableQueued   bool
	closed           atomic.Bool
	readerWake       goSignal
	closeSignal      chan struct{}
}

func (t *MemoryTun) NewOutboundQueue(handler func(packets []*buf.Buffer)) *OutboundQueue {
	queue := &OutboundQueue{
		tun:         t,
		handler:     handler,
		control:     newGoPacketRing(2 * t.batchSize),
		datagram:    newGoPacketRing(2 * t.batchSize),
		data:        newGoPacketRing(2 * t.batchSize),
		readerWake:  make(goSignal, 1),
		closeSignal: make(chan struct{}),
	}
	go queue.loopHandle()
	return queue
}

func (q *OutboundQueue) SetMTU(mtu uint32) {
	q.pathMTU.Store(mtu)
}

func (q *OutboundQueue) mtu() int {
	deviceMTU := q.tun.MTU()
	if pathMTU := q.pathMTU.Load(); pathMTU != 0 {
		return min(deviceMTU, int(pathMTU))
	}
	return deviceMTU
}

func (t *MemoryTun) segmentForMTU(packet []byte, mtu int, local bool) ([][]byte, bool) {
	parsed, ok := parseForwardPacket(packet)
	if !ok {
		return nil, true
	}
	if parsed.ipVersion == 6 && !local && t.isLocalAddress != nil {
		local = t.isLocalAddress(parsed.source.Addr())
	}
	split := parsed.splitForMTU(uint32(mtu), local)
	switch split.kind {
	case splitTCP:
		return goSegmentPacket(packet, ForwardFrameMeta{
			gsoType:        goGSOType(parsed.ipVersion),
			gsoSize:        uint16(split.segmentSize),
			checksumStart:  uint16(len(packet) - len(parsed.transport)),
			checksumOffset: header.TCPChecksumOffset,
		})
	case splitIPv4:
		ip := header.IPv4(packet)
		if local && !parsed.fragment {
			ip.SetID(uint16(t.fragmentID.Add(1)))
		}
		return fragmentIPv4Packet(ip, uint32(mtu), 0)
	case splitIPv6:
		return fragmentIPv6Packet(header.IPv6(packet), uint32(mtu), t.fragmentID.Add(1), 0)
	default:
		return nil, true
	}
}

func (q *OutboundQueue) WriteBuffers(buffers []*buf.Buffer) {
	mtu := q.mtu()
	var unresolved *buf.Buffer
	pending := buffers[:0]
	for _, buffer := range buffers {
		if buffer.IsEmpty() || q.tun.ethernet && !goIPHeaderComplete(buffer.Bytes()) {
			buffer.Release()
			continue
		}
		if q.tun.ethernet {
			_, resolved := q.tun.linkDestination(buffer.Bytes())
			if !resolved {
				if unresolved != nil {
					unresolved.Release()
				}
				unresolved = buffer
				continue
			}
		}
		if buffer.Len() > mtu {
			fragments, ok := q.tun.segmentForMTU(buffer.Bytes(), mtu, false)
			if !ok {
				buffer.Release()
				continue
			}
			if fragments != nil {
				q.enqueueDatagrams(pending)
				pending = pending[:0]
				q.enqueue(buffer, fragments, goOutboundDatagram, nil, 0)
				continue
			}
		}
		if q.tun.linkHeaderLength > 0 {
			buffer = q.tun.prependLinkHeader(buffer)
		}
		pending = append(pending, buffer)
	}
	q.enqueueDatagrams(pending)
	if unresolved != nil {
		platformIO := q.tun.platformIO.Load()
		if platformIO != nil {
			platformIO.solicitPeer(unresolved.Bytes())
		}
		unresolved.Release()
	}
}

func (q *OutboundQueue) enqueueDatagrams(packets []*buf.Buffer) {
	if len(packets) == 0 {
		return
	}
	q.access.Lock()
	wasEmpty := q.emptyLocked()
	if !q.closed.Load() {
		for len(packets) != 0 && !q.datagram.full() {
			q.datagram.push(packets[0], nil, 0)
			packets = packets[1:]
		}
	}
	notify := wasEmpty && !q.emptyLocked()
	q.access.Unlock()
	buf.ReleaseMulti(packets)
	if notify {
		q.readerWake.notify()
	}
}

func (q *OutboundQueue) Close() error {
	q.access.Lock()
	if q.closed.Swap(true) {
		q.access.Unlock()
		return nil
	}
	q.control.releaseAll()
	q.datagram.releaseAll()
	q.data.releaseAll()
	q.dataQueued.Store(0)
	q.transmitInterest = false
	q.access.Unlock()
	close(q.closeSignal)
	q.tun.queueWritable(q)
	return nil
}

func (q *OutboundQueue) loopHandle() {
	packets := make([]*buf.Buffer, q.tun.batchSize)
	for {
		count := q.drain(packets)
		if count > 0 {
			q.handler(packets[:count])
			clear(packets[:count])
			continue
		}
		select {
		case <-q.readerWake:
		case <-q.closeSignal:
			return
		}
	}
}

func (q *OutboundQueue) drain(buffers []*buf.Buffer) int {
	q.access.Lock()
	count := 0
	for count < len(buffers) {
		buffer, owner, segmentEnd := q.popLocked()
		if buffer == nil {
			break
		}
		if owner != nil {
			owner.frameDequeued(buffer.Len(), segmentEnd)
		}
		buffers[count] = buffer
		count++
	}
	writable := q.transmitInterest && !q.data.full()
	if writable {
		q.transmitInterest = false
	}
	q.access.Unlock()
	if writable {
		q.tun.queueWritable(q)
	}
	return count
}

func (q *OutboundQueue) emptyLocked() bool {
	return q.control.empty() && q.datagram.empty() && q.data.empty()
}

func (q *OutboundQueue) popLocked() (*buf.Buffer, *GoConn, uint64) {
	if !q.control.empty() {
		return q.control.pop()
	}
	if !q.datagram.empty() && (q.data.empty() || !q.dataTurn) {
		q.dataTurn = true
		return q.datagram.pop()
	}
	if !q.data.empty() {
		q.dataTurn = false
		q.dataQueued.Add(-1)
		return q.data.pop()
	}
	return nil, nil, 0
}

func (q *OutboundQueue) enqueue(packet *buf.Buffer, fragments [][]byte, class goOutboundClass, owner *GoConn, segmentEnd uint64) error {
	single := [1]*buf.Buffer{packet}
	frames := single[:]
	if fragments != nil {
		frames = make([]*buf.Buffer, len(fragments))
		for i, fragment := range fragments {
			frame := q.tun.newOutboundFrame(len(fragment))
			common.Must1(frame.Write(fragment))
			q.tun.encodeLinkHeader(frame.Bytes(), ForwardFrameMeta{})
			frames[i] = frame
		}
		packet.Release()
	}
	q.access.Lock()
	ring := &q.control
	switch class {
	case goOutboundDatagram:
		ring = &q.datagram
	case goOutboundData:
		ring = &q.data
	}
	var err error
	switch {
	case q.closed.Load():
		err = errGoFrameDropped
	case ring.full() && class == goOutboundData:
		err = errGoTransmitBlocked
	case ring.full():
		err = errGoFrameDropped
	}
	if err != nil {
		q.access.Unlock()
		buf.ReleaseMulti(frames)
		return err
	}
	wasEmpty := q.emptyLocked()
	for index, frame := range frames {
		if owner != nil {
			owner.frameEnqueued(frame.Len())
		}
		end := uint64(0)
		if index == len(frames)-1 {
			end = segmentEnd
		}
		ring.push(frame, owner, end)
	}
	if class == goOutboundData {
		q.dataQueued.Add(int32(len(frames)))
	}
	q.access.Unlock()
	if wasEmpty {
		q.readerWake.notify()
	}
	return nil
}

const goPacketRingInitialSize = 16

type goPacketRing struct {
	entries  []goPacketEntry
	capacity int
	head     int
	count    int
}

type goPacketEntry struct {
	packet     *buf.Buffer
	owner      *GoConn
	segmentEnd uint64
}

func newGoPacketRing(capacity int) goPacketRing {
	return goPacketRing{capacity: capacity}
}

func (r *goPacketRing) empty() bool {
	return r.count == 0
}

func (r *goPacketRing) full() bool {
	return r.count >= r.capacity
}

func (r *goPacketRing) push(packet *buf.Buffer, owner *GoConn, segmentEnd uint64) {
	if r.count == len(r.entries) {
		size := max(2*len(r.entries), goPacketRingInitialSize)
		if r.count < r.capacity {
			size = min(size, r.capacity)
		}
		entries := make([]goPacketEntry, size)
		copied := copy(entries, r.entries[r.head:])
		copy(entries[copied:], r.entries[:r.head])
		r.entries = entries
		r.head = 0
	}
	r.entries[(r.head+r.count)%len(r.entries)] = goPacketEntry{packet: packet, owner: owner, segmentEnd: segmentEnd}
	r.count++
}

func (r *goPacketRing) pop() (*buf.Buffer, *GoConn, uint64) {
	entry := r.entries[r.head]
	r.entries[r.head] = goPacketEntry{}
	r.head = (r.head + 1) % len(r.entries)
	r.count--
	return entry.packet, entry.owner, entry.segmentEnd
}

func (r *goPacketRing) releaseAll() {
	for !r.empty() {
		packet, owner, segmentEnd := r.pop()
		if owner != nil {
			owner.frameDequeued(packet.Len(), segmentEnd)
		}
		packet.Release()
	}
}
