package tun

import (
	"crypto/rand"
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

const (
	memoryTunOffloadChecksum uint32 = 1 << iota
	memoryTunOffloadTCPSegmentation
	memoryTunOffloadUDPSegmentation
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
	mtu              atomic.Int32
	headroom         int
	rearSpace        int
	batchSize        int
	route            func(packet []byte) *OutboundQueue
	routeDestination func(destination netip.Addr) *OutboundQueue
	isLocalAddress   func(address netip.Addr) bool
	fragmentID       atomic.Uint32
	ethernet         bool
	virtioHeader     bool
	linkHeaderLength int
	offload          atomic.Uint32
	gatewayMAC       [header.EthernetAddressSize]byte
	peerMAC          atomic.Uint64
	peerMACFixed     bool
	inet6Prefix      []netip.Prefix
	platformIO       atomic.Pointer[goMemoryIO]
	attached         atomic.Bool
	closed           atomic.Bool
	inboundAccess    sync.Mutex
	inbound          goPacketRing
	inboundWritable  *sync.Cond
	inboundHeadroom  atomic.Int32
	inboundRearSpace atomic.Int32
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
		headroom:         options.Headroom,
		rearSpace:        options.RearSpace,
		batchSize:        batchSize,
		route:            options.Route,
		routeDestination: options.RouteByDestination,
		isLocalAddress:   options.IsLocalAddress,
		ethernet:         options.Ethernet,
		virtioHeader:     options.VirtioNetHeader,
		inet6Prefix:      options.Inet6Prefix,
		inbound:          newGoPacketRing(4 * batchSize),
	}
	if options.VirtioNetHeader {
		memoryTun.linkHeaderLength += goVirtioHeaderLength
	}
	if options.Ethernet {
		memoryTun.linkHeaderLength += header.EthernetMinimumSize
		if len(options.GatewayMAC) == header.EthernetAddressSize {
			memoryTun.gatewayMAC = [header.EthernetAddressSize]byte(options.GatewayMAC)
		} else {
			rand.Read(memoryTun.gatewayMAC[:])
			memoryTun.gatewayMAC[0] = memoryTun.gatewayMAC[0]&^1 | 2
		}
		if len(options.PeerMAC) == header.EthernetAddressSize {
			memoryTun.peerMACFixed = true
			memoryTun.peerMAC.Store(goPackMAC(options.PeerMAC))
		}
	}
	outboundHandler := options.Outbound
	if outboundHandler == nil {
		outboundHandler = buf.ReleaseMulti
	}
	memoryTun.SetOffload(options.ChecksumOffload, options.TCPSegmentationOffload, options.UDPSegmentationOffload)
	memoryTun.inboundWritable = sync.NewCond(&memoryTun.inboundAccess)
	memoryTun.outbound = memoryTun.NewOutboundQueue(outboundHandler)
	memoryTun.mtu.Store(int32(options.MTU))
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

func (t *MemoryTun) MTU() int {
	return int(t.mtu.Load())
}

func (t *MemoryTun) PathMTU(destination netip.Addr) uint32 {
	return uint32(t.outboundQueue(nil, destination).mtu())
}

func (t *MemoryTun) UpdateMTU(mtu int) {
	t.mtu.Store(int32(mtu))
}

func (t *MemoryTun) SetOffload(checksum bool, tcpSegmentation bool, udpSegmentation bool) {
	var offload uint32
	if t.virtioHeader && checksum {
		offload = memoryTunOffloadChecksum
		if tcpSegmentation {
			offload |= memoryTunOffloadTCPSegmentation
		}
		if udpSegmentation {
			offload |= memoryTunOffloadUDPSegmentation
		}
	}
	t.offload.Store(offload)
}

func (t *MemoryTun) Read(p []byte) (int, error) {
	return 0, os.ErrInvalid
}

func (t *MemoryTun) Write(p []byte) (int, error) {
	packets := [1][]byte{p}
	_, err := t.WritePackets(packets[:])
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (t *MemoryTun) WritePackets(packets [][]byte) (int, error) {
	return t.enqueueInbound(packets, nil, false)
}

func (t *MemoryTun) WaitWritePackets(packets [][]byte) error {
	_, err := t.enqueueInbound(packets, nil, true)
	return err
}

func (t *MemoryTun) WriteBuffers(buffers []*buf.Buffer) error {
	return t.writeBuffers(buffers, false)
}

func (t *MemoryTun) WaitWriteBuffers(buffers []*buf.Buffer) error {
	return t.writeBuffers(buffers, true)
}

func (t *MemoryTun) writeBuffers(buffers []*buf.Buffer, wait bool) error {
	accepted, err := t.enqueueInbound(nil, buffers, wait)
	buf.ReleaseMulti(buffers[accepted:])
	return err
}

func (t *MemoryTun) enqueueInbound(packets [][]byte, buffers []*buf.Buffer, wait bool) (int, error) {
	t.inboundAccess.Lock()
	if t.closed.Load() {
		t.inboundAccess.Unlock()
		return 0, os.ErrClosed
	}
	if !t.attached.Load() {
		t.inboundAccess.Unlock()
		return 0, nil
	}
	count := len(buffers)
	var headroom, rearSpace int
	if packets != nil {
		count = len(packets)
		headroom = int(t.inboundHeadroom.Load())
		rearSpace = int(t.inboundRearSpace.Load())
	}
	accepted := 0
	notify := false
	for index := range count {
		if packets != nil && (len(packets[index]) == 0 || len(packets[index]) > t.linkHeaderLength+memoryTunMaxPacketSize) {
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
				return accepted, os.ErrClosed
			}
			if !t.attached.Load() {
				t.inboundAccess.Unlock()
				return accepted, nil
			}
			if packets != nil {
				headroom = int(t.inboundHeadroom.Load())
				rearSpace = int(t.inboundRearSpace.Load())
			}
		}
		if t.inbound.full() {
			break
		}
		var buffer *buf.Buffer
		if packets != nil {
			packet := packets[index]
			buffer = buf.NewSize(headroom + len(packet) + rearSpace)
			buffer.Resize(headroom, 0)
			buffer.Write(packet)
		} else {
			buffer = buffers[index]
			if buffer == nil {
				continue
			}
		}
		if t.inbound.empty() {
			notify = true
		}
		t.inbound.push(buffer, nil, 0)
		accepted++
	}
	t.inboundAccess.Unlock()
	if notify {
		t.wakeEngine()
	}
	return accepted, nil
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
