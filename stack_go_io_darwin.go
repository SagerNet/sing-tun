package tun

import (
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/sagernet/sing-tun/gtcpip/header"
	rawfile "github.com/sagernet/sing-tun/internal/rawfile_darwin"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/sys/unix"
)

const (
	goEngineTransmits = true

	goDarwinTransmitBatch = 64
	goDarwinBatchHeader   = 128
	goDarwinBatchIovecs   = 8
	// sendit_x builds every packet of the batch before sending any of it, and mbuf_allocpacket
	// takes a 16 KB cluster for a packet above MBIGCLBYTES (4096 bytes, prefix included) from a
	// pool of a few hundred; a batch of large frames exhausts it and fails with ENOBUFS, so only
	// frames that fit a 4 KB cluster are batched and larger ones keep the per-frame writev.
	goDarwinBatchFrameLimit = 4096 - PacketOffset

	// utun_pkt_input in netif mode returns ENOSPC once utun_input_chain_count exceeds
	// net.utun.max_pending_input (512) and does not free the mbuf, and neither does ctl_send:
	// every ENOSPC leaks one mbuf cluster until reboot. The chain only drains when the host side
	// syncs the rx ring, which kern_channel_notify triggers per successful input, so the gate keeps
	// the estimated chain depth well under the limit and, when nothing moves, submits a small probe
	// to trigger a sync rather than wait forever.
	goDarwinGateLimit      = 512
	goDarwinGateHighWater  = 384
	goDarwinGateProbe      = 8
	goDarwinGatePoll       = 100 * time.Microsecond
	goDarwinGateSample     = time.Millisecond
	goDarwinGateProbeAfter = 16
	goDarwinGateRIBSize    = 4096
	goDarwinGateRIBSizeMax = 1 << 20

	sysprotoControl       = 2
	utunOptionEnableNetif = 20
)

type goDarwinIO struct {
	stack *Go
	tunFd int
	goPoller
	transmitAccess      *sync.Mutex
	receiveSlots        goReadSlots
	receiveIovecs       []unix.Iovec
	messageHeaders      []rawfile.MsgHdrX
	transmitWritable    atomic.Bool
	blocked             goBlockedWriters
	receiveBatch        int
	transmitIovecs      []unix.Iovec
	droppedEngineFrames dropCounter
	droppedBatchFrames  dropCounter
	leakedClusters      dropCounter
	closing             atomic.Bool

	batchHeaders   []byte
	batchIovecs    []unix.Iovec
	batchMessages  []rawfile.MsgHdrX
	batchSpill     []byte
	batchSpilled   []bool
	batchStart     int
	batchCount     int
	packetIovecs   [goPacketBatchSize * 3]unix.Iovec
	packetMessages [goPacketBatchSize]rawfile.MsgHdrX

	netif              bool
	interfaceIndex     int
	epoch              time.Time
	gateRIB            []byte
	gateSubmitted      int64
	gateSampledAt      int64
	gateSampledTime    atomic.Int64
	gateInflightSample int64
	gateConsumedBase   int64
	gateBlocked        atomic.Bool
	gateIdlePolls      int
	gateLastConsumed   int64
	gateProbeEnd       int64
}

func newGoPlatformQueues(stack *Go) ([]goPlatformIO, error) {
	return []goPlatformIO{&goDarwinIO{stack: stack, epoch: time.Now()}}, nil
}

func (o *goDarwinIO) start() error {
	nativeTun, isNative := o.stack.tun.(*NativeTun)
	if !isNative {
		return E.New("go: unsupported TUN implementation")
	}
	err := nativeTun.detachRuntimePoller()
	if err != nil {
		return E.Cause(err, "go: detach tun from runtime poller")
	}
	o.tunFd = nativeTun.rawFileDescriptor()
	o.transmitAccess = nativeTun.transmitAccess()
	err = nativeTun.enableMaxPendingPackets()
	if err != nil {
		return E.Cause(err, "go: set UTUN_OPT_MAX_PENDING_PACKETS")
	}
	o.receiveIovecs = make([]unix.Iovec, o.stack.profile.readBatch)
	o.messageHeaders = make([]rawfile.MsgHdrX, o.stack.profile.readBatch)
	o.transmitIovecs = make([]unix.Iovec, 0, 8)
	o.receiveBatch = o.stack.profile.receiveBatchMin
	o.batchHeaders = make([]byte, goDarwinTransmitBatch*goDarwinBatchHeader)
	o.batchIovecs = make([]unix.Iovec, goDarwinTransmitBatch*goDarwinBatchIovecs)
	o.batchMessages = make([]rawfile.MsgHdrX, goDarwinTransmitBatch)
	o.batchSpilled = make([]bool, goDarwinTransmitBatch)
	netif, err := unix.GetsockoptInt(o.tunFd, sysprotoControl, utunOptionEnableNetif)
	if err == nil && netif != 0 {
		name, nameErr := nativeTun.Name()
		if nameErr != nil {
			return E.Cause(nameErr, "go: utun name")
		}
		netInterface, lookupErr := net.InterfaceByName(name)
		if lookupErr != nil {
			return E.Cause(lookupErr, "go: utun interface")
		}
		o.netif = true
		o.interfaceIndex = netInterface.Index
		consumed, sampleErr := o.readInterfacePackets()
		if sampleErr != nil {
			return E.Cause(sampleErr, "go: utun statistics")
		}
		o.gateConsumedBase = consumed
	}
	return o.goPoller.open(o.tunFd)
}

// The NET_RT_IFLIST2 route sysctl takes the interface index as its last name component and
// sysctl_iflist2 skips every other interface, so one interface costs a single small transfer.
func (o *goDarwinIO) readInterfacePackets() (int64, error) {
	mib := [6]int32{unix.CTL_NET, unix.AF_ROUTE, 0, unix.AF_UNSPEC, unix.NET_RT_IFLIST2, int32(o.interfaceIndex)}
	if o.gateRIB == nil {
		o.gateRIB = make([]byte, goDarwinGateRIBSize)
	}
	var rib []byte
	for {
		length := uintptr(len(o.gateRIB))
		_, _, errno := unix.Syscall6(unix.SYS___SYSCTL, uintptr(unsafe.Pointer(&mib[0])), uintptr(len(mib)), uintptr(unsafe.Pointer(&o.gateRIB[0])), uintptr(unsafe.Pointer(&length)), 0, 0)
		if errno == unix.ENOMEM && len(o.gateRIB) < goDarwinGateRIBSizeMax {
			o.gateRIB = make([]byte, 2*len(o.gateRIB))
			continue
		}
		if errno != 0 {
			return 0, errno
		}
		rib = o.gateRIB[:length]
		break
	}
	for len(rib) >= int(unsafe.Sizeof(unix.IfMsghdr2{})) {
		message := (*unix.IfMsghdr2)(unsafe.Pointer(&rib[0]))
		if message.Type == unix.RTM_IFINFO2 && int(message.Index) == o.interfaceIndex {
			return int64(message.Data.Ipackets), nil
		}
		if message.Msglen == 0 {
			break
		}
		rib = rib[message.Msglen:]
	}
	return 0, unix.ENOENT
}

func (o *goDarwinIO) wait(timeout time.Duration, events []goSocketEvent) (bool, int, error) {
	if o.gateBlocked.Load() {
		poll := goDarwinGatePoll
		if o.netif {
			poll = max(goDarwinGateSample-(time.Since(o.epoch)-time.Duration(o.gateSampledTime.Load())), 0)
		}
		if timeout < 0 || timeout > poll {
			timeout = poll
		}
	}
	deviceReady, socketCount, err := o.goPoller.wait(timeout, events)
	if o.gateBlocked.Load() {
		o.gatePoll()
	}
	if err != nil {
		return false, 0, err
	}
	if deviceReady&goInterestWrite != 0 {
		o.transmitWritable.Store(true)
	}
	return deviceReady&goInterestRead != 0, socketCount, nil
}

func (o *goDarwinIO) readBurst(frames []goFrame, options N.ReadWaitOptions) (int, bool, error) {
	o.flush()
	o.receiveSlots.configure(o.stack.profile.readBatch, o.stack.mtu+PacketOffset+options.FrontHeadroom+options.RearHeadroom)
	// recvmsg_x walks every submitted msghdr slot, whether or not a packet is pending for it.
	count := min(o.receiveBatch, len(frames))
	o.receiveSlots.wake(count)
	for index := range count {
		buffer := o.receiveSlots.slot(index)
		buffer.Reset()
		buffer.Resize(options.FrontHeadroom, 0)
		buffer.Reserve(options.RearHeadroom)
		o.receiveIovecs[index] = rawfile.IovecFromBytes(buffer.FreeBytes())
		// Cannot clear only the length field. Older versions of the darwin kernel will check whether other data is empty.
		// https://github.com/Darm64/XNU/blob/xnu-2782.40.9/bsd/kern/uipc_syscalls.c#L2026-L2048
		o.messageHeaders[index] = rawfile.MsgHdrX{}
		o.messageHeaders[index].Msg.Iov = &o.receiveIovecs[index]
		o.messageHeaders[index].Msg.Iovlen = 1
	}
	defer func() {
		clear(o.receiveIovecs[:count])
		clear(o.messageHeaders[:count])
	}()
	received, errno := receiveMessageBatch(o.tunFd, o.messageHeaders[:count])
	if errno != 0 {
		if errno == unix.EWOULDBLOCK || errno == unix.EINTR {
			return 0, true, nil
		}
		return 0, false, E.Cause(errno, "go: recvmsg_x")
	}
	if received >= count {
		o.receiveBatch = min(count*2, len(o.messageHeaders))
	} else if received*2 < count {
		o.receiveBatch = max(count/2, o.stack.profile.receiveBatchMin)
	}
	frameCount := 0
	for index := range received {
		dataLen := int(o.messageHeaders[index].DataLen)
		buffer := o.receiveSlots.slot(index)
		if dataLen <= PacketOffset || dataLen > buffer.FreeLen() || o.messageHeaders[index].Msg.Flags&unix.MSG_TRUNC != 0 {
			continue
		}
		buffer.Reset()
		buffer.Resize(options.FrontHeadroom+PacketOffset, dataLen-PacketOffset)
		frames[frameCount] = goFrame{buffer: buffer}
		frameCount++
	}
	return frameCount, received == 0, nil
}

func (o *goDarwinIO) releaseReadBuffers() {
	o.transmitAccess.Lock()
	o.flushLocked()
	clear(o.transmitIovecs)
	if o.batchCount == 0 {
		clear(o.batchIovecs)
		clear(o.batchMessages)
		o.batchSpill = nil
	}
	o.transmitAccess.Unlock()
	clear(o.receiveIovecs)
	clear(o.messageHeaders)
	o.receiveSlots.sleep()
}

func receiveMessageBatch(fd int, headers []rawfile.MsgHdrX) (int, unix.Errno) {
	//nolint:staticcheck
	n, _, errno := unix.RawSyscall6(unix.SYS_RECVMSG_X, uintptr(fd), uintptr(unsafe.Pointer(&headers[0])), uintptr(len(headers)), unix.MSG_DONTWAIT, 0, 0)
	return int(n), errno
}

func (o *goDarwinIO) writeFrame(frame [][]byte, meta ForwardFrameMeta) error {
	o.transmitAccess.Lock()
	err := o.writePacketLocked(frame)
	o.transmitAccess.Unlock()
	if err == errGoTransmitBlocked {
		o.droppedEngineFrames.record(o.stack.logger, "go: ", "engine frames")
		return errGoFrameDropped
	}
	return err
}

func (o *goDarwinIO) writePacket(packet []byte, meta ForwardFrameMeta) error {
	frame := [1][]byte{packet}
	return o.writeFrame(frame[:], meta)
}

func (o *goDarwinIO) writeData(frame [][]byte, meta ForwardFrameMeta, owner *GoConn, segmentEnd uint64) error {
	o.transmitAccess.Lock()
	defer o.transmitAccess.Unlock()
	if o.closing.Load() {
		return os.ErrClosed
	}
	frameLength := 0
	for _, segment := range frame {
		frameLength += len(segment)
	}
	if frameLength > goDarwinBatchFrameLimit {
		return o.writeUnbatchedLocked(frame)
	}
	if o.batchCount == goDarwinTransmitBatch {
		o.flushLocked()
		if o.batchCount == goDarwinTransmitBatch {
			if o.batchStart == 0 {
				return errGoTransmitBlocked
			}
			o.compactBatch()
		}
	}
	slot := o.batchCount
	iovecs := o.batchIovecs[slot*goDarwinBatchIovecs : slot*goDarwinBatchIovecs : (slot+1)*goDarwinBatchIovecs]
	if header.IPVersion(frame[0]) == header.IPv4Version {
		iovecs = append(iovecs, packetHeaderVec4)
	} else {
		iovecs = append(iovecs, packetHeaderVec6)
	}
	for index, segment := range frame {
		if len(segment) == 0 {
			continue
		}
		if index == 0 && len(frame) > 1 {
			if len(segment) > goDarwinBatchHeader {
				return o.writeUnbatchedLocked(frame)
			}
			headerCopy := o.batchHeaders[slot*goDarwinBatchHeader : slot*goDarwinBatchHeader+len(segment)]
			copy(headerCopy, segment)
			segment = headerCopy
		}
		if len(iovecs) == cap(iovecs) {
			clear(iovecs)
			return o.writeUnbatchedLocked(frame)
		}
		iovecs = append(iovecs, rawfile.IovecFromBytes(segment))
	}
	o.batchMessages[slot] = rawfile.MsgHdrX{}
	o.batchMessages[slot].Msg.Iov = &iovecs[0]
	o.batchMessages[slot].Msg.Iovlen = int32(len(iovecs))
	o.batchSpilled[slot] = false
	o.batchCount++
	return nil
}

func (o *goDarwinIO) writeUnbatchedLocked(frame [][]byte) error {
	o.flushLocked()
	if o.batchCount > o.batchStart {
		return errGoTransmitBlocked
	}
	return o.writePacketLocked(frame)
}

// XNU frag6_input allocates every fragment with Z_NOWAIT and silently drops it on failure, so
// datagrams to this host are written whole. netif input drops packets larger than its buffers and
// a forwarding host rejects packets over the MTU, so both still fragment.
func (o *goDarwinIO) writeDatagram(packet []byte, meta ForwardFrameMeta) error {
	if len(packet) > o.stack.mtu && !o.netif {
		var destination netip.Addr
		if header.IPVersion(packet) == header.IPv4Version {
			destination = header.IPv4(packet).DestinationAddr()
		} else {
			destination = header.IPv6(packet).DestinationAddr()
		}
		if destination == o.stack.inet4Address || destination == o.stack.inet6Address {
			return o.writePacket(packet, meta)
		}
	}
	return o.stack.writeDeviceDatagram(o, packet, meta)
}

func (o *goDarwinIO) transmitBacklogBelowBatch(conn *GoConn) bool {
	return true
}

func (o *goDarwinIO) flush() {
	o.transmitAccess.Lock()
	o.flushLocked()
	o.transmitAccess.Unlock()
}

func (o *goDarwinIO) gateEstimate() int64 {
	return o.gateInflightSample + (o.gateSubmitted - o.gateSampledAt)
}

func (o *goDarwinIO) gateSample() (int64, bool, bool) {
	if !o.netif {
		return o.gateEstimate(), false, false
	}
	now := int64(time.Since(o.epoch))
	if now-o.gateSampledTime.Load() < int64(goDarwinGateSample) {
		return o.gateEstimate(), false, false
	}
	o.gateSampledTime.Store(now)
	consumed, err := o.readInterfacePackets()
	if err != nil {
		return o.gateEstimate(), false, true
	}
	progressed := consumed != o.gateLastConsumed
	if progressed {
		o.gateProbeEnd = 0
	}
	o.gateLastConsumed = consumed
	o.gateInflightSample = max(o.gateSubmitted-(consumed-o.gateConsumedBase), 0)
	o.gateSampledAt = o.gateSubmitted
	return o.gateInflightSample, progressed, true
}

func (o *goDarwinIO) gateRoom(pending int) int {
	if !o.netif {
		return pending
	}
	estimate := o.gateEstimate()
	if estimate+int64(pending) > goDarwinGateHighWater {
		estimate, _, _ = o.gateSample()
	}
	room := goDarwinGateHighWater - estimate
	room = max(room, min(o.gateProbeEnd-o.gateSubmitted, goDarwinGateLimit-1-estimate))
	return int(max(min(room, int64(pending)), 0))
}

// flushLocked submits the queued frames. sendmsg_x reports no count on failure. ENOBUFS comes from
// sendit_x failing to build the packets before anything is sent, so the batch is kept and retried.
// For the other errors ctl_send_list frees whatever follows the failing packet, so the call
// consumed every frame handed to it: the ones before the failure were delivered, the failing one
// is charged to the kernel (an ENOSPC leaks it), the rest are dropped and left to retransmission.
func (o *goDarwinIO) flushLocked() {
	if o.closing.Load() {
		return
	}
	pending := o.batchCount - o.batchStart
	if pending == 0 {
		o.gateReleaseLocked()
		return
	}
	room := o.gateRoom(pending)
	sentFrom := o.batchStart
	for room > 0 {
		messages := o.batchMessages[o.batchStart : o.batchStart+room]
		n, errno := rawfile.NonBlockingSendMMsg(o.tunFd, messages)
		if errno == unix.EINTR {
			if o.closing.Load() {
				return
			}
			continue
		}
		if errno == unix.ENOBUFS || errno == unix.EAGAIN {
			break
		}
		if errno != 0 {
			o.batchStart += room
			o.gateSubmitted += int64(room)
			o.recordWriteError(errno)
			break
		}
		o.batchStart += n
		o.gateSubmitted += int64(n)
		room -= n
	}
	clear(o.batchIovecs[sentFrom*goDarwinBatchIovecs : o.batchStart*goDarwinBatchIovecs])
	if o.batchStart == o.batchCount {
		o.batchStart = 0
		o.batchCount = 0
		o.gateReleaseLocked()
		return
	}
	o.gateBlockLocked()
	o.spillHeld()
}

func (o *goDarwinIO) gateBlockLocked() {
	if !o.gateBlocked.Swap(true) {
		o.wake()
	}
}

func (o *goDarwinIO) gateReleaseLocked() {
	if !o.gateBlocked.Load() {
		return
	}
	if o.gateRoom(1) == 0 {
		return
	}
	o.gateBlocked.Store(false)
	o.gateIdlePolls = 0
	o.transmitWritable.Store(true)
	o.wake()
}

// recordWriteError realigns the estimate after ENOSPC: the chain held more than the limit when
// the kernel refused, and the frames the kernel freed behind the refused one never reach the
// interface counter, so the counter baseline is moved to make the estimate read the limit now.
func (o *goDarwinIO) recordWriteError(errno unix.Errno) {
	if errno == unix.ENOSPC {
		o.leakedClusters.record(o.stack.logger, "go: ", "frames into a full utun input queue, each leaking one kernel mbuf")
		if !o.netif {
			return
		}
		consumed, err := o.readInterfacePackets()
		if err == nil {
			o.gateLastConsumed = consumed
			o.gateConsumedBase = consumed - (o.gateSubmitted - (goDarwinGateLimit + 1))
		}
		o.gateSampledTime.Store(int64(time.Since(o.epoch)))
		o.gateInflightSample = goDarwinGateLimit + 1
		o.gateSampledAt = o.gateSubmitted
		o.gateProbeEnd = 0
		return
	}
	o.droppedBatchFrames.record(o.stack.logger, "go: ", "batched frames")
}

func (o *goDarwinIO) gatePoll() {
	o.transmitAccess.Lock()
	defer o.transmitAccess.Unlock()
	if !o.gateBlocked.Load() {
		return
	}
	_, progressed, sampled := o.gateSample()
	if !sampled {
		o.flushLocked()
		return
	}
	if progressed {
		o.gateIdlePolls = 0
	} else {
		o.gateIdlePolls++
	}
	if o.gateIdlePolls >= goDarwinGateProbeAfter {
		o.gateProbeEnd = o.gateSubmitted + goDarwinGateProbe
		o.gateIdlePolls = 0
	}
	o.flushLocked()
}

func (o *goDarwinIO) spillHeld() {
	slotSize := o.stack.mtu + PacketOffset
	if o.batchSpill == nil {
		o.batchSpill = make([]byte, goDarwinTransmitBatch*slotSize)
	}
	for slot := o.batchStart; slot < o.batchCount; slot++ {
		if o.batchSpilled[slot] {
			continue
		}
		message := &o.batchMessages[slot]
		iovecs := unsafe.Slice(message.Msg.Iov, int(message.Msg.Iovlen))
		spill := o.batchSpill[slot*slotSize : (slot+1)*slotSize]
		length := 0
		for _, iovec := range iovecs[1:] {
			length += copy(spill[length:], bytesFromIovec(iovec))
		}
		iovecs[1] = rawfile.IovecFromBytes(spill[:length])
		clear(iovecs[2:])
		message.Msg.Iovlen = 2
		o.batchSpilled[slot] = true
	}
}

func bytesFromIovec(iovec unix.Iovec) []byte {
	return unsafe.Slice(iovec.Base, int(iovec.Len))
}

func (o *goDarwinIO) compactBatch() {
	slotSize := o.stack.mtu + PacketOffset
	for slot := o.batchStart; slot < o.batchCount; slot++ {
		target := slot - o.batchStart
		source := &o.batchMessages[slot]
		sourceIovecs := unsafe.Slice(source.Msg.Iov, int(source.Msg.Iovlen))
		targetIovecs := o.batchIovecs[target*goDarwinBatchIovecs : target*goDarwinBatchIovecs+len(sourceIovecs)]
		copy(targetIovecs, sourceIovecs)
		for index := range targetIovecs {
			base := uintptr(unsafe.Pointer(targetIovecs[index].Base))
			headerStart := uintptr(unsafe.Pointer(&o.batchHeaders[slot*goDarwinBatchHeader]))
			if base >= headerStart && base < headerStart+goDarwinBatchHeader {
				copy(o.batchHeaders[target*goDarwinBatchHeader:(target+1)*goDarwinBatchHeader], o.batchHeaders[slot*goDarwinBatchHeader:(slot+1)*goDarwinBatchHeader])
				targetIovecs[index].Base = &o.batchHeaders[target*goDarwinBatchHeader+int(base-headerStart)]
				continue
			}
			if o.batchSpilled[slot] {
				spillStart := uintptr(unsafe.Pointer(&o.batchSpill[slot*slotSize]))
				if base >= spillStart && base < spillStart+uintptr(slotSize) {
					copy(o.batchSpill[target*slotSize:(target+1)*slotSize], o.batchSpill[slot*slotSize:(slot+1)*slotSize])
					targetIovecs[index].Base = &o.batchSpill[target*slotSize+int(base-spillStart)]
				}
			}
		}
		o.batchMessages[target] = rawfile.MsgHdrX{}
		o.batchMessages[target].Msg.Iov = &targetIovecs[0]
		o.batchMessages[target].Msg.Iovlen = int32(len(targetIovecs))
		o.batchSpilled[target] = o.batchSpilled[slot]
	}
	clear(o.batchIovecs[(o.batchCount-o.batchStart)*goDarwinBatchIovecs : o.batchCount*goDarwinBatchIovecs])
	o.batchCount -= o.batchStart
	o.batchStart = 0
}

func (o *goDarwinIO) writePacketLocked(frame [][]byte) error {
	if o.closing.Load() {
		return os.ErrClosed
	}
	defer func() { clear(o.transmitIovecs) }()
	if o.gateRoom(1) == 0 {
		o.gateBlockLocked()
		return errGoTransmitBlocked
	}
	headerVec := packetHeaderVec6
	if header.IPVersion(frame[0]) == header.IPv4Version {
		headerVec = packetHeaderVec4
	}
	iovecs := append(o.transmitIovecs[:0], headerVec)
	for _, segment := range frame {
		if len(segment) == 0 {
			continue
		}
		iovecs = append(iovecs, rawfile.IovecFromBytes(segment))
	}
	o.transmitIovecs = iovecs
	for {
		errno := rawfile.NonBlockingWriteIovec(o.tunFd, iovecs)
		if errno == 0 {
			o.gateSubmitted++
			return nil
		}
		if errno == unix.EINTR {
			if o.closing.Load() {
				return os.ErrClosed
			}
			continue
		}
		if errno == unix.ENOSPC {
			o.gateSubmitted++
			o.recordWriteError(errno)
			o.gateBlockLocked()
			return errGoTransmitBlocked
		}
		if errno == unix.ENOBUFS || errno == unix.EAGAIN {
			if o.closing.Load() {
				return os.ErrClosed
			}
			o.gateBlockLocked()
			return errGoTransmitBlocked
		}
		return errno
	}
}

func (o *goDarwinIO) transmitPrefix() int {
	return PacketOffset
}

func (o *goDarwinIO) transmitChecksumOffload() bool {
	return false
}

func (o *goDarwinIO) mtu() int {
	return o.stack.mtu
}

func (o *goDarwinIO) pathMTU(destination netip.Addr) int {
	return o.mtu()
}

func (o *goDarwinIO) supportsSockets() bool {
	return true
}

func (o *goDarwinIO) transmitSegmentOffload() bool {
	return false
}

func (o *goDarwinIO) armTransmitWritable(conn *GoConn) (*goBlockedWriters, error) {
	if o.closing.Load() {
		return nil, os.ErrClosed
	}
	if o.gateBlocked.Load() {
		return &o.blocked, nil
	}
	err := o.goPoller.armDeviceWritable()
	if err != nil {
		return nil, err
	}
	return &o.blocked, nil
}

func (o *goDarwinIO) takeTransmitWritable(writable []*goBlockedWriters) []*goBlockedWriters {
	if !o.transmitWritable.Swap(false) {
		return writable
	}
	return append(writable, &o.blocked)
}

func (o *goDarwinIO) close() error {
	o.closing.Store(true)
	o.transmitAccess.Lock()
	defer o.transmitAccess.Unlock()
	clear(o.batchIovecs)
	clear(o.batchMessages)
	o.batchSpill = nil
	o.batchCount = 0
	o.batchStart = 0
	o.receiveSlots.release()
	return o.goPoller.close()
}

func (o *goDarwinIO) writePacketBatch(frames []goUDPFrame) error {
	o.transmitAccess.Lock()
	defer o.transmitAccess.Unlock()
	if o.closing.Load() {
		return os.ErrClosed
	}
	defer func() {
		clear(o.packetMessages[:])
		clear(o.packetIovecs[:])
	}()
	o.flushLocked()
	limit := len(frames)
	for index := 0; index < len(frames); {
		room := o.gateRoom(min(len(frames)-index, limit))
		if room == 0 || o.batchCount > o.batchStart {
			o.gateBlockLocked()
			o.droppedEngineFrames.record(o.stack.logger, "go: ", "UDP frames")
			return errGoFrameDropped
		}
		frame := &frames[index]
		if frame.length+len(frame.payload) > goDarwinBatchFrameLimit {
			segments := [2][]byte{frame.header[:frame.length], frame.payload}
			err := o.writePacketLocked(segments[:])
			if err == errGoTransmitBlocked {
				o.droppedEngineFrames.record(o.stack.logger, "go: ", "UDP frames")
				return errGoFrameDropped
			} else if err != nil {
				return err
			}
			index++
			continue
		}
		count := 0
		for count < room {
			next := &frames[index+count]
			if next.length+len(next.payload) > goDarwinBatchFrameLimit {
				break
			}
			iovecs := o.packetIovecs[count*3 : (count+1)*3]
			iovecs[0] = packetHeaderVec6
			if next.length == header.IPv4MinimumSize+header.UDPMinimumSize {
				iovecs[0] = packetHeaderVec4
			}
			iovecs[1] = rawfile.IovecFromBytes(next.header[:next.length])
			iovecCount := 2
			if len(next.payload) > 0 {
				iovecs[2] = rawfile.IovecFromBytes(next.payload)
				iovecCount++
			}
			o.packetMessages[count] = rawfile.MsgHdrX{}
			o.packetMessages[count].Msg.Iov = &iovecs[0]
			o.packetMessages[count].Msg.Iovlen = int32(iovecCount)
			count++
		}
		written, errno := rawfile.NonBlockingSendMMsg(o.tunFd, o.packetMessages[:count])
		if errno == unix.EINTR {
			if o.closing.Load() {
				return os.ErrClosed
			}
			continue
		}
		if (errno == unix.EMSGSIZE || errno == unix.ENOBUFS) && count > 1 {
			limit = (count + 1) / 2
			continue
		}
		if errno == unix.ENOBUFS || errno == unix.EAGAIN {
			o.gateBlockLocked()
			o.droppedEngineFrames.record(o.stack.logger, "go: ", "UDP frames")
			return errGoFrameDropped
		}
		if errno != 0 {
			o.gateSubmitted += int64(count)
			o.recordWriteError(errno)
			return errGoFrameDropped
		}
		if written == 0 {
			return unix.EIO
		}
		o.gateSubmitted += int64(written)
		index += written
	}
	return nil
}
