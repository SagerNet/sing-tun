package tun

import (
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	N "github.com/sagernet/sing/common/network"
)

type goMemoryIO struct {
	goLinkIO
	tun *MemoryTun
	goMemoryPoller
	handed        []*buf.Buffer
	blocked       map[*OutboundQueue]*goBlockedWriters
	writableSpare []*OutboundQueue
	closeSignal   chan struct{}
	advertiser    sync.WaitGroup
}

func (o *goMemoryIO) start() error {
	err := o.goMemoryPoller.open(-1)
	if err != nil {
		return err
	}
	o.epoch = time.Now()
	o.link = &o.tun.goLink
	o.writer = o
	o.tun.platformIO.Store(o)
	o.tun.attached.Store(true)
	o.closeSignal = make(chan struct{})
	if o.tun.ethernet && len(o.tun.inet6Prefix) > 0 {
		o.advertiser.Go(o.loopRouterAdvertisement)
	}
	return nil
}

func (o *goMemoryIO) inboundReady() (bool, error) {
	if o.tun.closed.Load() {
		return false, os.ErrClosed
	}
	o.tun.inboundAccess.Lock()
	defer o.tun.inboundAccess.Unlock()
	return !o.tun.inbound.empty(), nil
}

func (o *goMemoryIO) wait(timeout time.Duration, events []goSocketEvent) (bool, int, error) {
	ready, err := o.inboundReady()
	if err != nil {
		return false, 0, err
	}
	if ready {
		timeout = 0
	}
	_, socketCount, err := o.goMemoryPoller.wait(timeout, events)
	if err != nil || ready {
		return ready, socketCount, err
	}
	ready, err = o.inboundReady()
	return ready, socketCount, err
}

func (o *goMemoryIO) readBurst(frames []goFrame, options N.ReadWaitOptions) (int, bool, error) {
	o.releaseReadBuffers()
	if o.tun.closed.Load() {
		return 0, false, os.ErrClosed
	}
	o.tun.inboundHeadroom.Store(int32(options.FrontHeadroom))
	o.tun.inboundRearSpace.Store(int32(options.RearHeadroom))
	o.tun.inboundAccess.Lock()
	popped := 0
	for popped < len(frames) && !o.tun.inbound.empty() {
		buffer, _, _ := o.tun.inbound.pop()
		frames[popped] = goFrame{buffer: buffer}
		popped++
	}
	drained := o.tun.inbound.empty()
	for range popped {
		o.tun.inboundWritable.Signal()
	}
	o.tun.inboundAccess.Unlock()
	count := 0
	for index := range popped {
		buffer := frames[index].buffer
		meta, accepted := o.receiveLink(buffer)
		if !accepted {
			buffer.Release()
			continue
		}
		if options.NeedHeadroom() {
			buffer = options.Copy(buffer)
			options.PostReturn(buffer)
		}
		o.handed = append(o.handed, buffer)
		frames[count] = goFrame{buffer: buffer, meta: meta}
		count++
	}
	clear(frames[count:popped])
	return count, drained, nil
}

func (o *goMemoryIO) releaseReadBuffers() {
	buf.ReleaseMulti(o.handed)
	o.handed = o.handed[:0]
}

func (o *goMemoryIO) enqueue(segments [][]byte, meta ForwardFrameMeta, class goOutboundClass, owner *GoConn, segmentEnd uint64) error {
	if o.tun.closed.Load() || !o.tun.attached.Load() {
		return os.ErrClosed
	}
	length := 0
	for _, segment := range segments {
		length += len(segment)
	}
	frame := o.tun.newOutboundFrame(length)
	for _, segment := range segments {
		common.Must1(frame.Write(segment))
	}
	packet := frame.From(o.tun.linkHeaderLength)
	if o.tun.ethernet {
		_, resolved := o.tun.linkDestination(packet)
		if !resolved {
			o.solicitPeer(packet)
			frame.Release()
			return errGoFrameDropped
		}
	}
	queue := o.tun.outboundQueue(packet, netip.Addr{})
	if owner != nil {
		owner.outboundQueue.Store(queue)
	}
	offload := o.tun.offload.Load()
	fragments, ok := o.tun.segment(queue.mtu(), packet, &meta, offload)
	if !ok {
		frame.Release()
		return errGoFrameDropped
	}
	if fragments == nil {
		if offload&goLinkOffloadChecksum == 0 {
			meta.completeChecksum(packet)
		}
		o.tun.encodeLinkHeader(frame.Bytes(), meta)
	}
	return queue.enqueue(frame, fragments, class, owner, segmentEnd)
}

func (o *goMemoryIO) loopRouterAdvertisement() {
	o.advertiseRouter(netip.IPv6LinkLocalAllNodes())
	ticker := time.NewTicker(goNDPRouterAdvertisementInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			o.advertiseRouter(netip.IPv6LinkLocalAllNodes())
		case <-o.closeSignal:
			return
		case <-o.tun.outbound.closeSignal:
			return
		}
	}
}

func (o *goMemoryIO) writeARPFrame(frame *buf.Buffer, target netip.Addr) error {
	packet := frame.From(o.tun.linkHeaderLength)
	return o.tun.outboundQueue(packet, target).enqueue(frame, nil, goOutboundControl, nil, 0)
}

func (o *goMemoryIO) writeFrame(frame [][]byte, meta ForwardFrameMeta) error {
	return o.enqueue(frame, meta, goOutboundControl, nil, 0)
}

func (o *goMemoryIO) writePacket(packet []byte, meta ForwardFrameMeta) error {
	segments := [1][]byte{packet}
	return o.enqueue(segments[:], meta, goOutboundControl, nil, 0)
}

func (o *goMemoryIO) writeDatagram(packet []byte, meta ForwardFrameMeta) error {
	segments := [1][]byte{packet}
	return o.enqueue(segments[:], meta, goOutboundDatagram, nil, 0)
}

func (o *goMemoryIO) writeData(frame [][]byte, meta ForwardFrameMeta, owner *GoConn, segmentEnd uint64) error {
	return o.enqueue(frame, meta, goOutboundData, owner, segmentEnd)
}

func (o *goMemoryIO) writePacketBatch(frames []goUDPFrame) error {
	udpSegmentation := o.tun.offload.Load()&goLinkOffloadUDPSegmentation != 0
	return goWriteUDPBatch(frames, udpSegmentation, func(segments [][]byte, meta ForwardFrameMeta) error {
		return o.enqueue(segments, meta, goOutboundDatagram, nil, 0)
	})
}

func (o *goMemoryIO) transmitBacklogBelowBatch(conn *GoConn) bool {
	queue := conn.outboundQueue.Load()
	if queue == nil {
		queue = o.tun.outbound
	}
	return int(queue.dataQueued.Load()) < o.tun.batchSize
}

func (o *goMemoryIO) flush() {
}

func (o *goMemoryIO) pathMTU(destination netip.Addr) int {
	return int(o.tun.PathMTU(destination))
}

func (o *goMemoryIO) armTransmitWritable(conn *GoConn) (*goBlockedWriters, error) {
	queue := o.tun.outbound
	if conn != nil {
		routed := conn.outboundQueue.Load()
		if routed != nil {
			queue = routed
		}
	}
	queue.access.Lock()
	armed := !queue.closed.Load() && queue.data.full()
	if armed {
		queue.transmitInterest = true
	}
	queue.access.Unlock()
	if !armed {
		return nil, nil
	}
	waiters := o.blocked[queue]
	if waiters == nil {
		waiters = new(goBlockedWriters)
		o.blocked[queue] = waiters
	}
	return waiters, nil
}

func (o *goMemoryIO) takeTransmitWritable(writable []*goBlockedWriters) []*goBlockedWriters {
	queues := o.tun.takeWritable(o.writableSpare)
	for _, queue := range queues {
		waiters := o.blocked[queue]
		if waiters == nil {
			continue
		}
		if queue.closed.Load() {
			delete(o.blocked, queue)
		}
		writable = append(writable, waiters)
	}
	clear(queues)
	o.writableSpare = queues[:0]
	return writable
}

func (o *goMemoryIO) close() error {
	close(o.closeSignal)
	o.advertiser.Wait()
	o.releaseReadBuffers()
	o.tun.attached.Store(false)
	o.tun.platformIO.CompareAndSwap(o, nil)
	o.tun.inboundAccess.Lock()
	o.tun.inbound.releaseAll()
	o.tun.inboundWritable.Broadcast()
	o.tun.inboundAccess.Unlock()
	clear(o.blocked)
	return o.goMemoryPoller.close()
}
