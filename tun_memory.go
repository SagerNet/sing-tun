package tun

import (
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
)

const (
	memoryTunDefaultBatchSize = 128
	memoryTunMaxPacketSize    = 65535
)

type MemoryTunOptions struct {
	MTU                    int
	Headroom               int
	RearSpace              int
	BatchSize              int
	Outbound               func(packets []*buf.Buffer)
	Route                  func(packet []byte) *OutboundQueue
	RouteByDestination     func(destination netip.Addr) *OutboundQueue
	IsLocalAddress         func(address netip.Addr) bool
	Ethernet               bool
	VirtioNetHeader        bool
	ChecksumOffload        bool
	TCPSegmentationOffload bool
	UDPSegmentationOffload bool
	GatewayMAC             net.HardwareAddr
	PeerMAC                net.HardwareAddr
	Inet6Prefix            []netip.Prefix
}

type MemoryTun struct {
	goLink
	batchSize        int
	route            func(packet []byte) *OutboundQueue
	routeDestination func(destination netip.Addr) *OutboundQueue
	platformIO       atomic.Pointer[goMemoryIO]
	attached         atomic.Bool
	closed           atomic.Bool
	inboundAccess    sync.Mutex
	inbound          goPacketRing
	inboundWritable  *sync.Cond
	outbound         *OutboundQueue
	writableAccess   sync.Mutex
	writable         []*OutboundQueue
	writablePending  atomic.Bool
}

func NewMemoryTun(options MemoryTunOptions) *MemoryTun {
	batchSize := options.BatchSize
	if batchSize <= 0 {
		batchSize = memoryTunDefaultBatchSize
	}
	memoryTun := &MemoryTun{
		batchSize:        batchSize,
		route:            options.Route,
		routeDestination: options.RouteByDestination,
		inbound:          newGoPacketRing(4 * batchSize),
	}
	memoryTun.headroom = options.Headroom
	memoryTun.rearSpace = options.RearSpace
	memoryTun.isLocalAddress = options.IsLocalAddress
	memoryTun.initLink(options.MTU, options.Ethernet, options.VirtioNetHeader, options.GatewayMAC, options.PeerMAC, options.Inet6Prefix)
	outboundHandler := options.Outbound
	if outboundHandler == nil {
		outboundHandler = buf.ReleaseMulti
	}
	memoryTun.SetOffload(options.ChecksumOffload, options.TCPSegmentationOffload, options.UDPSegmentationOffload)
	memoryTun.inboundWritable = sync.NewCond(&memoryTun.inboundAccess)
	memoryTun.outbound = memoryTun.NewOutboundQueue(outboundHandler)
	return memoryTun
}

func (t *MemoryTun) Name() (string, error) {
	return "memory", nil
}

func (t *MemoryTun) Start() error {
	return nil
}

func (t *MemoryTun) UpdateOptions(tunOptions Options) error {
	return nil
}

func (t *MemoryTun) PathMTU(destination netip.Addr) uint32 {
	return uint32(t.outboundQueue(nil, destination).mtu())
}

func (t *MemoryTun) Read(p []byte) (int, error) {
	return 0, os.ErrInvalid
}

func (t *MemoryTun) Write(p []byte) (int, error) {
	return 0, os.ErrInvalid
}

func (t *MemoryTun) WriteBuffers(buffers []*buf.Buffer) error {
	return t.writeBuffers(buffers, false)
}

func (t *MemoryTun) WaitWriteBuffers(buffers []*buf.Buffer) error {
	return t.writeBuffers(buffers, true)
}

func (t *MemoryTun) writeBuffers(buffers []*buf.Buffer, wait bool) error {
	consumed, err := t.enqueueInbound(buffers, wait)
	buf.ReleaseMulti(buffers[consumed:])
	return err
}

func (t *MemoryTun) enqueueInbound(buffers []*buf.Buffer, wait bool) (int, error) {
	t.inboundAccess.Lock()
	if t.closed.Load() {
		t.inboundAccess.Unlock()
		return 0, os.ErrClosed
	}
	if !t.attached.Load() {
		t.inboundAccess.Unlock()
		return 0, nil
	}
	consumed := 0
	notify := false
	for _, buffer := range buffers {
		size := buffer.Len()
		if size == 0 || size > t.linkHeaderLength+memoryTunMaxPacketSize {
			buffer.Release()
			consumed++
			continue
		}
		for wait && t.inbound.full() {
			if notify {
				notify = false
				t.inboundAccess.Unlock()
				t.wakeEngine()
				t.inboundAccess.Lock()
			} else {
				t.inboundWritable.Wait()
			}
			if t.closed.Load() {
				t.inboundAccess.Unlock()
				return consumed, os.ErrClosed
			}
			if !t.attached.Load() {
				t.inboundAccess.Unlock()
				return consumed, nil
			}
		}
		if t.inbound.full() {
			break
		}
		if t.inbound.empty() {
			notify = true
		}
		t.inbound.push(buffer, nil, 0)
		consumed++
	}
	t.inboundAccess.Unlock()
	if notify {
		t.wakeEngine()
	}
	return consumed, nil
}

func (t *MemoryTun) Close() error {
	if t.closed.Swap(true) {
		return nil
	}
	t.inboundAccess.Lock()
	t.inbound.releaseAll()
	t.inboundWritable.Broadcast()
	t.inboundAccess.Unlock()
	t.outbound.Close()
	t.wakeEngine()
	return nil
}

func (t *MemoryTun) wakeEngine() {
	platformIO := t.platformIO.Load()
	if platformIO != nil {
		platformIO.wake()
	}
}

func (t *MemoryTun) queueWritable(queue *OutboundQueue) {
	t.writableAccess.Lock()
	if queue.writableQueued {
		t.writableAccess.Unlock()
		return
	}
	queue.writableQueued = true
	t.writable = append(t.writable, queue)
	t.writablePending.Store(true)
	t.writableAccess.Unlock()
	t.wakeEngine()
}

func (t *MemoryTun) takeWritable(spare []*OutboundQueue) []*OutboundQueue {
	if !t.writablePending.Swap(false) {
		return spare
	}
	t.writableAccess.Lock()
	queues := t.writable
	t.writable = spare
	for _, queue := range queues {
		queue.writableQueued = false
	}
	t.writableAccess.Unlock()
	return queues
}

func (t *MemoryTun) outboundQueue(packet []byte, destination netip.Addr) *OutboundQueue {
	var queue *OutboundQueue
	if t.route != nil && packet != nil {
		queue = t.route(packet)
	} else if t.routeDestination != nil {
		if !destination.IsValid() {
			if header.IPVersion(packet) == header.IPv4Version {
				destination = header.IPv4(packet).DestinationAddr()
			} else {
				destination = header.IPv6(packet).DestinationAddr()
			}
		}
		queue = t.routeDestination(destination)
	}
	if queue == nil {
		return t.outbound
	}
	return queue
}
