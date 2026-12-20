package tun

import (
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

const (
	goFrameReceiveArenaBytes = 8 * (65535 + header.EthernetMinimumSize + goVirtioHeaderLength)
	goFrameTransmitBatch     = 64
	goFrameBatchBytes        = 512 << 10
	goFrameBatchHeaderSize   = 160
	goFrameControlSpillBytes = 64 << 10
	goFrameControlSpillCount = 128
	goFrameDataSpillBytes    = 1 << 20
	goFrameDataSpillCount    = 256
)

type goFrameSpill struct {
	data      []byte
	lengths   []uint32
	offset    int
	index     int
	maxBytes  int
	maxFrames int
}

func (s *goFrameSpill) empty() bool {
	return s.index == len(s.lengths)
}

func (s *goFrameSpill) compact() {
	if s.index == 0 {
		return
	}
	remainingData := copy(s.data, s.data[s.offset:])
	s.data = s.data[:remainingData]
	remainingLengths := copy(s.lengths, s.lengths[s.index:])
	s.lengths = s.lengths[:remainingLengths]
	s.offset = 0
	s.index = 0
}

func (s *goFrameSpill) ensureSpace(size int) bool {
	if size > s.maxBytes || len(s.lengths)-s.index >= s.maxFrames || len(s.data)-s.offset+size > s.maxBytes {
		return false
	}
	if len(s.lengths) >= cap(s.lengths) || len(s.data)+size > cap(s.data) {
		s.compact()
	}
	if s.data == nil {
		s.data = make([]byte, 0, min(max(size, 64<<10), s.maxBytes))
	}
	if s.lengths == nil {
		s.lengths = make([]uint32, 0, s.maxFrames)
	}
	if len(s.data)+size > cap(s.data) {
		capacity := min(max(cap(s.data)*2, len(s.data)+size), s.maxBytes)
		grown := make([]byte, len(s.data), capacity)
		copy(grown, s.data)
		s.data = grown
	}
	return true
}

func (s *goFrameSpill) appendRaw(frame []byte) bool {
	if !s.ensureSpace(len(frame)) {
		return false
	}
	s.data = append(s.data, frame...)
	s.lengths = append(s.lengths, uint32(len(frame)))
	return true
}

func (s *goFrameSpill) appendSegments(prefix []byte, segments [][]byte) bool {
	size := len(prefix)
	for _, segment := range segments {
		size += len(segment)
	}
	if !s.ensureSpace(size) {
		return false
	}
	s.data = append(s.data, prefix...)
	for _, segment := range segments {
		s.data = append(s.data, segment...)
	}
	s.lengths = append(s.lengths, uint32(size))
	return true
}

func (s *goFrameSpill) prepareFrames(frames []net.Buffers, segments [][]byte) int {
	pending := min(len(s.lengths)-s.index, len(frames))
	offset := s.offset
	for index := range pending {
		length := int(s.lengths[s.index+index])
		segments[index] = s.data[offset : offset+length]
		frames[index] = segments[index : index+1 : index+1]
		offset += length
	}
	return pending
}

func (s *goFrameSpill) advance(written int) {
	if written <= 0 {
		return
	}
	if s.index+written >= len(s.lengths) {
		s.reset()
		return
	}
	for _, length := range s.lengths[s.index : s.index+written] {
		s.offset += int(length)
	}
	s.index += written
	if s.offset >= cap(s.data)/2 {
		s.compact()
	}
}

func (s *goFrameSpill) reset() {
	s.data = s.data[:0]
	s.lengths = s.lengths[:0]
	s.offset = 0
	s.index = 0
}

func (s *goFrameSpill) release() {
	s.data = nil
	s.lengths = nil
	s.offset = 0
	s.index = 0
}

type goFrameIO struct {
	goMemoryPoller
	goLinkIO
	device               *FrameTun
	readNotified         atomic.Bool
	writeNotified        atomic.Bool
	advertisementEnabled bool
	advertisementPending bool
	nextAdvertisement    int64
	pollCount            uint32
	readPending          bool
	receiveArena         goReadSlots
	readLengths          []uint32
	readBuffers          []*buf.Buffer
	copied               []*buf.Buffer

	transmitAccess sync.Mutex
	closing        bool
	blocked        bool
	writable       bool
	waiters        goBlockedWriters

	batchHeaders  []byte
	batchSegments [][]byte
	batchFrames   [goFrameTransmitBatch]net.Buffers
	batchCount    int
	batchSegCount int
	batchBytes    int

	spillSegments [goFrameTransmitBatch][]byte
	spillFrames   [goFrameTransmitBatch]net.Buffers
	controlSpill  goFrameSpill
	dataSpill     goFrameSpill
	linearScratch []byte
}

func newGoFrameIO(stack *Go, device *FrameTun) *goFrameIO {
	io := &goFrameIO{
		device: device,
		controlSpill: goFrameSpill{
			maxBytes:  goFrameControlSpillBytes,
			maxFrames: goFrameControlSpillCount,
		},
		dataSpill: goFrameSpill{
			maxBytes:  goFrameDataSpillBytes,
			maxFrames: goFrameDataSpillCount,
		},
	}
	io.goLinkIO = goLinkIO{stack: stack, link: &device.goLink, writer: io, epoch: time.Now()}
	return io
}

func (o *goFrameIO) start() error {
	if o.device.io == nil {
		return E.New("go: missing frame IO")
	}
	err := o.openEvents()
	if err != nil {
		return err
	}
	o.receiveArena.configure(1, goFrameReceiveArenaBytes)
	o.readLengths = make([]uint32, o.stack.profile.readBatch)
	o.readBuffers = make([]*buf.Buffer, len(o.readLengths))
	o.batchHeaders = make([]byte, goFrameTransmitBatch*goFrameBatchHeaderSize)
	o.batchSegments = make([][]byte, goFrameTransmitBatch*8)
	if o.link.ethernet && len(o.link.inet6Prefix) > 0 {
		o.advertisementEnabled = true
		o.advertisementPending = true
	}
	o.device.platformIO.Store(o)
	return nil
}

func (o *goFrameIO) notifyReadable() {
	o.readNotified.Store(true)
	o.wake()
}

func (o *goFrameIO) notifyWritable() {
	o.writeNotified.Store(true)
	o.wake()
}

func (o *goFrameIO) wait(timeout time.Duration, events []goSocketEvent) (bool, int, error) {
	if o.device.closed.Load() {
		return false, 0, os.ErrClosed
	}
	o.pollCount++
	if o.advertisementEnabled && (timeout != 0 || o.advertisementPending || o.pollCount&0x3fff == 0) {
		now := int64(time.Since(o.epoch))
		until := o.nextAdvertisement - now
		if o.advertisementPending || until <= 0 {
			o.advertisementPending = false
			o.advertiseRouter(netip.IPv6LinkLocalAllNodes())
			o.flush()
			o.nextAdvertisement = now + int64(goNDPRouterAdvertisementInterval)
			until = int64(goNDPRouterAdvertisementInterval)
		}
		if timeout < 0 || time.Duration(until) < timeout {
			timeout = time.Duration(until)
		}
	}
	if o.readPending || o.readNotified.Load() || o.writeNotified.Load() {
		timeout = 0
	}
	ready, count, err := o.goMemoryPoller.wait(timeout, events)
	if err != nil {
		return false, 0, err
	}
	if o.device.closed.Load() {
		return false, 0, os.ErrClosed
	}
	writeReady := o.writeNotified.Swap(false)
	if ready&goInterestWrite != 0 {
		err = o.drainWritableEvent()
		if err != nil {
			return false, 0, err
		}
		writeReady = true
	}
	if writeReady {
		o.transmitAccess.Lock()
		if o.blocked {
			o.blocked = false
			err = o.flushLocked()
			if err == nil && !o.blocked {
				o.writable = true
			}
		}
		o.transmitAccess.Unlock()
		if err != nil {
			return false, 0, err
		}
	}
	readReady := o.readNotified.Swap(false)
	if ready&goInterestRead != 0 {
		err = o.drainReadableEvent()
		if err != nil {
			return false, 0, err
		}
		readReady = true
	}
	return o.readPending || readReady, count, nil
}

func (o *goFrameIO) readBurst(frames []goFrame, options N.ReadWaitOptions) (int, bool, error) {
	o.flush()
	if o.device.closed.Load() {
		return 0, true, os.ErrClosed
	}
	buf.ReleaseMulti(o.copied)
	o.copied = o.copied[:0]
	data := o.receiveArena.slot(0).FreeBytes()
	if o.readBuffers[0] == nil {
		for index := range o.readBuffers {
			o.readBuffers[index] = buf.With(data)
		}
	}
	n, drained, err := o.device.io.ReadFrames(data, o.readLengths[:len(frames)])
	if err != nil {
		return 0, true, err
	}
	count, offset := 0, 0
	for index, length := range o.readLengths[:n] {
		end := offset + int(length)
		buffer := o.readBuffers[index]
		buffer.Reset()
		buffer.Resize(offset, int(length))
		buffer.Reserve(len(data) - end)
		offset = end
		if o.device.handleFrame != nil {
			reply, handled := o.device.handleFrame(data[buffer.Start():end:end])
			if handled {
				if reply != nil {
					_ = o.writeRaw(reply)
				}
				continue
			}
		}
		meta, accepted := o.receiveLink(buffer)
		if !accepted {
			continue
		}
		if options.FrontHeadroom > o.link.linkHeaderLength || options.RearHeadroom > 0 {
			buffer = options.Copy(buf.As(buffer.Bytes()))
			o.copied = append(o.copied, buffer)
		}
		frames[count] = goFrame{buffer: buffer, meta: meta}
		count++
	}
	o.readPending = !drained && count == 0
	return count, drained, nil
}

func (o *goFrameIO) releaseReadBuffers() {
	o.flush()
	buf.ReleaseMulti(o.copied)
	o.copied = o.copied[:0]
	o.receiveArena.sleep()
	if !goArenaEnabled() {
		clear(o.readBuffers)
	}
	o.transmitAccess.Lock()
	if o.controlSpill.empty() {
		o.controlSpill.release()
	}
	if o.dataSpill.empty() {
		o.dataSpill.release()
	}
	o.linearScratch = nil
	o.transmitAccess.Unlock()
}

func (o *goFrameIO) clearBatchLocked() {
	clear(o.batchSegments[:o.batchSegCount])
	clear(o.batchFrames[:o.batchCount])
	o.batchCount = 0
	o.batchSegCount = 0
	o.batchBytes = 0
}

func (o *goFrameIO) spillBatchLocked(from int) {
	for index := from; index < o.batchCount; index++ {
		o.dataSpill.appendSegments(nil, o.batchFrames[index])
	}
	o.clearBatchLocked()
}

func (o *goFrameIO) flushSpillLocked(spill *goFrameSpill) error {
	for !spill.empty() {
		count := spill.prepareFrames(o.spillFrames[:], o.spillSegments[:])
		written, err := o.device.io.WriteFrames(o.spillFrames[:count])
		clear(o.spillSegments[:count])
		clear(o.spillFrames[:count])
		if err != nil {
			spill.reset()
			return err
		}
		spill.advance(written)
		if written < count {
			o.blocked = true
			return nil
		}
	}
	return nil
}

func (o *goFrameIO) flushLocked() error {
	if o.blocked {
		return nil
	}
	if !o.controlSpill.empty() {
		err := o.flushSpillLocked(&o.controlSpill)
		if err != nil || o.blocked {
			if o.batchCount > 0 {
				o.spillBatchLocked(0)
			}
			return err
		}
	}
	if !o.dataSpill.empty() {
		err := o.flushSpillLocked(&o.dataSpill)
		if err != nil || o.blocked {
			if o.batchCount > 0 {
				o.spillBatchLocked(0)
			}
			return err
		}
	}
	if o.batchCount == 0 {
		return nil
	}
	written, err := o.device.io.WriteFrames(o.batchFrames[:o.batchCount])
	if err != nil {
		o.clearBatchLocked()
		return err
	}
	if written < o.batchCount {
		o.blocked = true
		o.spillBatchLocked(written)
		return nil
	}
	o.clearBatchLocked()
	return nil
}

func (o *goFrameIO) flush() {
	o.transmitAccess.Lock()
	_ = o.flushLocked()
	o.transmitAccess.Unlock()
}

func (o *goFrameIO) writeRaw(frame []byte) error {
	o.transmitAccess.Lock()
	defer o.transmitAccess.Unlock()
	if o.closing || o.device.closed.Load() {
		return os.ErrClosed
	}
	if o.blocked {
		if !o.controlSpill.appendRaw(frame) {
			return errGoFrameDropped
		}
		return nil
	}
	if o.batchCount == goFrameTransmitBatch ||
		(o.batchCount > 0 && o.batchBytes+len(frame) > goFrameBatchBytes) ||
		o.batchSegCount+1 > len(o.batchSegments) {
		err := o.flushLocked()
		if err != nil {
			return err
		}
		if o.blocked {
			if !o.controlSpill.appendRaw(frame) {
				return errGoFrameDropped
			}
			return nil
		}
	}
	segStart := o.batchSegCount
	flushNow := false
	if len(frame) <= goFrameBatchHeaderSize {
		slotStart := o.batchCount * goFrameBatchHeaderSize
		slotHeader := o.batchHeaders[slotStart : slotStart+len(frame)]
		copy(slotHeader, frame)
		o.batchSegments[segStart] = slotHeader
	} else {
		o.batchSegments[segStart] = frame
		flushNow = true
	}
	o.batchSegCount = segStart + 1
	o.batchFrames[o.batchCount] = o.batchSegments[segStart:o.batchSegCount:o.batchSegCount]
	o.batchCount++
	o.batchBytes += len(frame)
	if flushNow {
		return o.flushLocked()
	}
	return nil
}

func (o *goFrameIO) writeARPFrame(frame *buf.Buffer, target netip.Addr) error {
	defer frame.Release()
	return o.writeRaw(frame.Bytes())
}

func (o *goFrameIO) appendSpillLocked(segments [][]byte, meta ForwardFrameMeta, class goOutboundClass) error {
	if class == goOutboundData {
		return errGoTransmitBlocked
	}
	var linkHeader [goVirtioHeaderLength + header.EthernetMinimumSize]byte
	link := linkHeader[:o.link.linkHeaderLength]
	o.link.encodeLinkHeaderFor(link, segments[0], meta)
	if class == goOutboundControl {
		if !o.controlSpill.appendSegments(link, segments) {
			return errGoFrameDropped
		}
		return nil
	}
	if !o.dataSpill.appendSegments(link, segments) {
		return errGoFrameDropped
	}
	return nil
}

func (o *goFrameIO) appendBatchLocked(segments [][]byte, packetLen int, meta ForwardFrameMeta, class goOutboundClass, copyPayloads bool, flushNow bool) error {
	if o.blocked {
		return o.appendSpillLocked(segments, meta, class)
	}
	linkLen := o.link.linkHeaderLength
	totalLen := linkLen + packetLen
	neededSegs := len(segments) + 1
	if o.batchCount == goFrameTransmitBatch ||
		(o.batchCount > 0 && o.batchBytes+totalLen > goFrameBatchBytes) ||
		o.batchSegCount+neededSegs > len(o.batchSegments) {
		err := o.flushLocked()
		if err != nil {
			return err
		}
		if o.blocked {
			return o.appendSpillLocked(segments, meta, class)
		}
	}
	if o.batchSegCount+neededSegs > len(o.batchSegments) {
		o.batchSegments = make([][]byte, max(len(o.batchSegments)*2, o.batchSegCount+neededSegs))
	}
	slotStart := o.batchCount * goFrameBatchHeaderSize
	slotHeader := o.batchHeaders[slotStart : slotStart+goFrameBatchHeaderSize]
	o.link.encodeLinkHeaderFor(slotHeader[:linkLen], segments[0], meta)
	segStart := o.batchSegCount
	if totalLen <= goFrameBatchHeaderSize {
		offset := linkLen
		for _, segment := range segments {
			offset += copy(slotHeader[offset:], segment)
		}
		o.batchSegments[segStart] = slotHeader[:totalLen]
		o.batchSegCount = segStart + 1
	} else if len(segments) > 1 && linkLen+len(segments[0]) <= goFrameBatchHeaderSize {
		headerLen := linkLen + copy(slotHeader[linkLen:], segments[0])
		o.batchSegments[segStart] = slotHeader[:headerLen]
		segEnd := segStart + 1
		for _, segment := range segments[1:] {
			if len(segment) > 0 {
				o.batchSegments[segEnd] = segment
				segEnd++
			}
		}
		o.batchSegCount = segEnd
		if copyPayloads {
			flushNow = true
		}
	} else {
		segEnd := segStart
		if linkLen > 0 {
			o.batchSegments[segEnd] = slotHeader[:linkLen]
			segEnd++
		}
		for _, segment := range segments {
			if len(segment) > 0 {
				o.batchSegments[segEnd] = segment
				segEnd++
			}
		}
		o.batchSegCount = segEnd
		if copyPayloads {
			flushNow = true
		}
	}
	o.batchFrames[o.batchCount] = o.batchSegments[segStart:o.batchSegCount:o.batchSegCount]
	o.batchCount++
	o.batchBytes += totalLen
	if flushNow {
		return o.flushLocked()
	}
	return nil
}

func (o *goFrameIO) enqueue(segments [][]byte, meta ForwardFrameMeta, class goOutboundClass, copyPayloads bool, flushNow bool) error {
	if o.link.ethernet && o.link.peerMAC.Load() == 0 && len(segments) > 0 && goIPHeaderComplete(segments[0]) {
		if _, resolved := o.link.linkDestination(segments[0]); !resolved {
			o.solicitPeer(segments[0])
			return errGoFrameDropped
		}
	}
	packetLen := 0
	for _, segment := range segments {
		packetLen += len(segment)
	}
	o.transmitAccess.Lock()
	defer o.transmitAccess.Unlock()
	if o.closing || o.device.closed.Load() {
		return os.ErrClosed
	}
	if o.blocked && class == goOutboundData {
		return errGoTransmitBlocked
	}
	offload := o.link.offload.Load()
	mtu := o.mtu()
	needsSoftware := len(segments) == 0 || !goIPHeaderComplete(segments[0])
	if !needsSoftware {
		if meta.gsoType == goGSONone {
			if packetLen > mtu || (meta.needsChecksum && offload&goLinkOffloadChecksum == 0) {
				needsSoftware = true
			}
		} else {
			maxSegment := mtu - int(meta.segmentHeaderLength(segments[0]))
			if int(meta.gsoSize) > maxSegment {
				if meta.gsoType == goUDPGSOType || maxSegment <= 0 {
					needsSoftware = true
				} else {
					meta.gsoSize = uint16(maxSegment)
				}
			}
			if !needsSoftware {
				segmentation := goLinkOffloadTCPSegmentation
				if meta.gsoType == goUDPGSOType {
					segmentation = goLinkOffloadUDPSegmentation
				}
				if offload&segmentation == 0 {
					needsSoftware = true
				}
			}
		}
	}
	if !needsSoftware {
		return o.appendBatchLocked(segments, packetLen, meta, class, copyPayloads, flushNow)
	}
	if cap(o.linearScratch) < packetLen {
		o.linearScratch = make([]byte, packetLen)
	}
	packet := o.linearScratch[:packetLen]
	offset := 0
	for _, segment := range segments {
		offset += copy(packet[offset:], segment)
	}
	if o.link.ethernet && o.link.peerMAC.Load() == 0 && goIPHeaderComplete(packet) {
		if _, resolved := o.link.linkDestination(packet); !resolved {
			var headerCopy [header.IPv6MinimumSize]byte
			headerLength := copy(headerCopy[:], packet)
			o.transmitAccess.Unlock()
			o.solicitPeer(headerCopy[:headerLength])
			o.transmitAccess.Lock()
			return errGoFrameDropped
		}
	}
	fragments, ok := o.link.segment(mtu, packet, &meta, offload)
	if !ok {
		return errGoFrameDropped
	}
	if fragments == nil {
		if offload&goLinkOffloadChecksum == 0 {
			meta.completeChecksum(packet)
		}
		single := [1][]byte{packet}
		return o.appendBatchLocked(single[:], packetLen, meta, class, true, flushNow)
	}
	for index, fragment := range fragments {
		single := [1][]byte{fragment}
		fragmentClass := class
		if index > 0 && o.blocked && class == goOutboundData {
			fragmentClass = goOutboundDatagram
		}
		err := o.appendBatchLocked(single[:], len(fragment), ForwardFrameMeta{}, fragmentClass, false, flushNow && index == len(fragments)-1)
		if err != nil {
			return err
		}
	}
	return nil
}

func (o *goFrameIO) writeFrame(frame [][]byte, meta ForwardFrameMeta) error {
	return o.enqueue(frame, meta, goOutboundControl, true, false)
}

func (o *goFrameIO) writePacket(packet []byte, meta ForwardFrameMeta) error {
	segments := [1][]byte{packet}
	return o.enqueue(segments[:], meta, goOutboundControl, true, false)
}

func (o *goFrameIO) writeDatagram(packet []byte, meta ForwardFrameMeta) error {
	segments := [1][]byte{packet}
	return o.enqueue(segments[:], meta, goOutboundDatagram, true, true)
}

func (o *goFrameIO) writeData(frame [][]byte, meta ForwardFrameMeta, owner *GoConn, segmentEnd uint64) error {
	return o.enqueue(frame, meta, goOutboundData, false, false)
}

func (o *goFrameIO) writePacketBatch(frames []goUDPFrame) error {
	err := goWriteUDPBatch(frames, o.link.offload.Load()&goLinkOffloadUDPSegmentation != 0, func(segments [][]byte, meta ForwardFrameMeta) error {
		return o.enqueue(segments, meta, goOutboundDatagram, false, false)
	})
	o.flush()
	return err
}

func (o *goFrameIO) armTransmitWritable(conn *GoConn) (*goBlockedWriters, error) {
	o.transmitAccess.Lock()
	defer o.transmitAccess.Unlock()
	if o.blocked {
		return &o.waiters, nil
	}
	return nil, nil
}

func (o *goFrameIO) takeTransmitWritable(writable []*goBlockedWriters) []*goBlockedWriters {
	if o.writable {
		o.writable = false
		return append(writable, &o.waiters)
	}
	return writable
}

func (o *goFrameIO) transmitBacklogBelowBatch(conn *GoConn) bool {
	return true
}

func (o *goFrameIO) pathMTU(destination netip.Addr) int {
	return o.mtu()
}

func (o *goFrameIO) close() error {
	o.transmitAccess.Lock()
	o.closing = true
	_ = o.flushLocked()
	o.clearBatchLocked()
	o.controlSpill.release()
	o.dataSpill.release()
	o.linearScratch = nil
	o.transmitAccess.Unlock()
	o.device.platformIO.CompareAndSwap(o, nil)
	buf.ReleaseMulti(o.copied)
	o.copied = o.copied[:0]
	o.receiveArena.release()
	return o.goMemoryPoller.close()
}
