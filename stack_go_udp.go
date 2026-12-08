package tun

import (
	"context"
	"encoding/binary"
	"io"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	goPacketBatchSize   = 32
	goUDPGSOType        = 5
	goUDPChecksumOffset = 6
	// UDP_MAX_SEGMENTS in include/linux/udp.h bounds the segments of one USO packet.
	goGSOMaxSegments = 128
)

type goUDPFrame struct {
	header  [header.IPv6MinimumSize + header.UDPMinimumSize]byte
	length  int
	payload []byte
	meta    ForwardFrameMeta
}

func goUDPSegmentRun(frames []goUDPFrame, index int) (int, int) {
	frame := &frames[index]
	end := index + 1
	payloadLength := len(frame.payload)
	if payloadLength == 0 {
		return end, payloadLength
	}
	for end < len(frames) {
		next := &frames[end]
		if next.length != frame.length || len(next.payload) == 0 || len(next.payload) > len(frame.payload) || frame.length+payloadLength+len(next.payload) > 65535 {
			break
		}
		udpOffset := frame.length - header.UDPMinimumSize
		if binary.BigEndian.Uint32(next.header[udpOffset:]) != binary.BigEndian.Uint32(frame.header[udpOffset:]) {
			break
		}
		if frame.length == header.IPv4MinimumSize+header.UDPMinimumSize {
			if [8]byte(next.header[12:20]) != [8]byte(frame.header[12:20]) {
				break
			}
		} else if [32]byte(next.header[8:40]) != [32]byte(frame.header[8:40]) {
			break
		}
		payloadLength += len(next.payload)
		end++
		if len(next.payload) < len(frame.payload) {
			break
		}
	}
	return end, payloadLength
}

func (f *goUDPFrame) coalesce(payloadLength int) ForwardFrameMeta {
	udpLength := uint16(header.UDPMinimumSize + payloadLength)
	var sourceAddress, destinationAddress []byte
	if f.length == header.IPv4MinimumSize+header.UDPMinimumSize {
		ipHeader := header.IPv4(f.header[:header.IPv4MinimumSize])
		ipHeader.SetTotalLength(uint16(f.length + payloadLength))
		ipHeader.SetChecksum(0)
		ipHeader.SetChecksum(^ipHeader.CalculateChecksum())
		sourceAddress = ipHeader.SourceAddressSlice()
		destinationAddress = ipHeader.DestinationAddressSlice()
	} else {
		ipHeader := header.IPv6(f.header[:header.IPv6MinimumSize])
		ipHeader.SetPayloadLength(udpLength)
		sourceAddress = ipHeader.SourceAddressSlice()
		destinationAddress = ipHeader.DestinationAddressSlice()
	}
	udpHeader := header.UDP(f.header[f.length-header.UDPMinimumSize : f.length])
	udpHeader.SetLength(udpLength)
	udpHeader.SetChecksum(header.PseudoHeaderChecksum(header.UDPProtocolNumber, sourceAddress, destinationAddress, udpLength))
	meta := f.meta
	meta.gsoType = goUDPGSOType
	meta.gsoSize = uint16(len(f.payload))
	return meta
}

var goUDPFramePool = sync.Pool{
	New: func() any {
		return new([goPacketBatchSize]goUDPFrame)
	},
}

type goUDPUserData struct {
	engine    *goEngine
	owner     *goEngine
	key       udpNatSessionKey
	packet    []byte
	meta      ForwardFrameMeta
	ipVersion uint8
	created   *GoPacketConn
}

func (e *goEngine) processUDPSegments(frame *goFrame) {
	meta := frame.meta
	packet := frame.buffer.Bytes()
	parsed, parsedOK := parseForwardPacket(packet)
	headerLength := int(meta.checksumStart) + header.UDPMinimumSize
	if !parsedOK || parsed.protocol != uint8(header.UDPProtocolNumber) || parsed.fragment || meta.gsoSize == 0 || headerLength > len(packet) {
		return
	}
	count := (len(packet) - headerLength + int(meta.gsoSize) - 1) / int(meta.gsoSize)
	mtu := e.platformIO.mtu()
	if count == 0 || count > goGSOMaxSegments || headerLength+int(meta.gsoSize) > mtu {
		return
	}
	options := *e.packetReadOptions.Load()
	e.gsoSlots.configure(goGSOMaxSegments, mtu+options.FrontHeadroom+options.RearHeadroom)
	e.gsoSlots.wake(count)
	for index := range count {
		buffer := e.gsoSlots.slot(index)
		buffer.Reset()
		buffer.Resize(options.FrontHeadroom, 0)
		buffer.Reserve(options.RearHeadroom)
		e.gsoSegments[index] = buffer.FreeBytes()
	}
	segments := e.gsoSegments[:count]
	count, err := GSOSplit(packet, GSOOptions{
		GSOType: GSOUDPL4, HdrLen: uint16(headerLength), GSOSize: meta.gsoSize,
		CsumStart: meta.checksumStart, CsumOffset: meta.checksumOffset, NeedsCsum: meta.needsChecksum,
	}, 0, segments, e.gsoSizes[:count], 0)
	clear(segments)
	if err != nil {
		e.stack.logger.Trace(E.Cause(err, "go: split UDP segments"))
		return
	}
	for index := range count {
		buffer := e.gsoSlots.slot(index)
		buffer.Truncate(e.gsoSizes[index])
		options.PostReturn(buffer)
		e.gsoFrame = goFrame{buffer: buffer, meta: ForwardFrameMeta{dataValid: meta.needsChecksum || meta.dataValid}}
		e.processFrame(&e.gsoFrame)
	}
	e.gsoFrame = goFrame{}
	e.flushPacketUploads()
}

func (e *goEngine) demuxUDP(packetBuffer *buf.Buffer, meta ForwardFrameMeta, parsed *forwardPacket) {
	packet := packetBuffer.Bytes()
	if len(parsed.transport) < header.UDPMinimumSize {
		return
	}
	if e.udpNat == nil {
		meta.completeChecksum(packet)
		reply, ok := buildReject(parsed, 0)
		if ok {
			err := e.platformIO.writePacket(reply, ForwardFrameMeta{})
			if err != nil {
				e.stack.logger.Trace(E.Cause(err, "go: write port unreachable"))
			}
		}
		return
	}
	switch parsed.verdict.Action {
	case ActionReject:
		meta.completeChecksum(packet)
		reply, ok := BuildICMPError(packet, ICMPErrorNoRoute, netip.Addr{}, 0, 0)
		if ok {
			err := e.platformIO.writePacket(reply, ForwardFrameMeta{})
			if err != nil {
				e.stack.logger.Trace(E.Cause(err, "go: write unreachable"))
			}
		}
		return
	case ActionDrop:
		return
	case ActionHijackDNS:
		e.dispatcher.hijackDNSPacket(parsed)
		return
	}
	payload := header.UDP(parsed.transport).Payload()
	source := M.SocksaddrFromNetIP(parsed.source)
	destination := M.SocksaddrFromNetIP(parsed.destination)
	key := e.udpNat.sessionKey(source, destination)
	userData := &e.udpUserData
	*userData = goUDPUserData{
		engine:    e,
		key:       key,
		packet:    packet,
		meta:      meta,
		ipVersion: parsed.ipVersion,
	}
	conn, ok := e.udpNat.getOrCreate(key, source, destination, userData, func(conn *UDPNatConn) {
		e.attachUDPSession(conn, userData.created, &parsed.verdict)
		userData.created = nil
	})
	owner := userData.owner
	*userData = goUDPUserData{}
	if !ok {
		if owner != nil {
			owner.inject(packet, meta)
		}
		return
	}
	if writer, isGoPacketConn := conn.writer.(*GoPacketConn); isGoPacketConn {
		if writer.engine != e {
			writer.engine.inject(packet, meta)
			return
		}
		if writer.splice != nil {
			if len(e.packetFlows) < e.stack.profile.readBatch {
				e.packetFlows[parsed.flowKey()] = writer
			}
			e.packetSpliceInput(writer, packetBuffer, parsed)
			return
		}
		if !writer.inspect(payload, false) {
			return
		}
		trackerPointer := writer.tracker.Load()
		if trackerPointer != nil {
			(*trackerPointer).CountForward(len(packet))
		}
	}
	readWaitOptions := conn.loadReadWaitOptions()
	buffer := readWaitOptions.NewBufferSize(len(payload))
	buffer.Write(payload)
	readWaitOptions.PostReturn(buffer)
	conn.enqueue(buffer, destination)
	e.wokeHandlerThisBurst = true
}

func (e *goEngine) packetSpliceInput(writer *GoPacketConn, packetBuffer *buf.Buffer, parsed *forwardPacket) {
	payload := header.UDP(parsed.transport).Payload()
	if !writer.inspect(payload, false) {
		return
	}
	trackerPointer := writer.tracker.Load()
	if trackerPointer != nil {
		(*trackerPointer).CountForward(packetBuffer.Len())
	}
	headerLength := header.IPv6MinimumSize
	if parsed.ipVersion == 4 {
		headerLength = int(header.IPv4(parsed.network).HeaderLength())
	}
	packetBuffer.Advance(headerLength + header.UDPMinimumSize)
	packetBuffer.Truncate(len(payload))
	e.packetSpliceUpload(writer, packetBuffer, M.SocksaddrFromNetIP(parsed.destination))
}

func (e *goEngine) attachUDPSession(conn *UDPNatConn, writer *GoPacketConn, verdict *FlowVerdict) {
	writer.conn.Store(conn)
	if verdict.UDPTimeout > 0 {
		conn.SetTimeout(verdict.UDPTimeout)
	}
	if verdict.NewTracker != nil {
		tracker := verdict.NewTracker()
		if tracker != nil {
			tracker.AttachFlow(writer)
			writer.tracker.Store(&tracker)
		}
	}
	writer.inspection.attach(verdict)
}

func (s *Go) prepareUDPConnection(source M.Socksaddr, destination M.Socksaddr, userData any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
	data := userData.(*goUDPUserData)
	directory := &s.directory
	if directory.udpFlows != nil {
		directory.access.Lock()
		defer directory.access.Unlock()
		if owner := directory.udpFlows[data.key]; owner != nil {
			conn := owner.conn.Load()
			if conn == nil || !conn.isClosed() {
				data.owner = owner.engine
				return false, nil, nil, nil
			}
		}
	}
	writer := &GoPacketConn{
		engine:       data.engine,
		key:          data.key,
		platformIO:   data.engine.platformIO,
		snapshot:     slices.Clone(data.packet),
		snapshotMeta: data.meta,
	}
	writer.spliceMessage = goMessage{kind: goMessagePacketSplice, packet: writer}
	writer.closeMessage = goMessage{kind: goMessagePacketClose, packet: writer}
	writer.buildTemplate(data.ipVersion, source)
	data.created = writer
	if directory.udpFlows != nil {
		directory.udpFlows[data.key] = writer
	}
	return true, s.ctx, writer, writer.handleSessionClose
}

func (s *Go) OpenUDPSession(source netip.AddrPort) error {
	source = netip.AddrPortFrom(source.Addr().Unmap(), source.Port())
	if !source.IsValid() {
		return errGoInvalidAddress
	}
	engine, err := s.selectEngine(source)
	if err != nil {
		return err
	}
	if engine.udpNat == nil {
		return os.ErrInvalid
	}
	sourceAddr := M.SocksaddrFromNetIP(source)
	key := engine.udpNat.sessionKey(sourceAddr, M.Socksaddr{})
	userData := &goUDPUserData{engine: engine, key: key, ipVersion: goIPVersion(source.Addr())}
	engine.udpNat.getOrCreate(key, sourceAddr, M.Socksaddr{}, userData, func(conn *UDPNatConn) {
		engine.attachUDPSession(conn, userData.created, &FlowVerdict{})
	})
	return nil
}

type goPacketCloseError struct {
	err error
}

type GoPacketConn struct {
	engine           *goEngine
	key              udpNatSessionKey
	platformIO       goPlatformIO
	splice           *goSplicePacket
	splicePending    atomic.Pointer[goSplicePacket]
	spliceActive     atomic.Bool
	spliceCloseError atomic.Pointer[goPacketCloseError]
	spliceMessage    goMessage
	closeMessage     goMessage
	ipVersion        uint8
	templateLength   int
	template         [header.IPv6MinimumSize + header.UDPMinimumSize]byte
	conn             atomic.Pointer[UDPNatConn]
	tracker          atomic.Pointer[FlowTracker]
	trackerClosed    atomic.Bool
	inspection       goInspection
	snapshotAccess   sync.Mutex
	snapshot         []byte
	snapshotMeta     ForwardFrameMeta
}

func (w *GoPacketConn) buildTemplate(ipVersion uint8, client M.Socksaddr) {
	w.ipVersion = ipVersion
	clientAddr := client.Addr
	if ipVersion == 4 {
		w.templateLength = header.IPv4MinimumSize + header.UDPMinimumSize
		ipHdr := header.IPv4(w.template[:w.templateLength])
		ipHdr.Encode(&header.IPv4Fields{
			TotalLength: uint16(w.templateLength),
			TTL:         synthesizedTTL,
			Protocol:    uint8(header.UDPProtocolNumber),
			SrcAddr:     clientAddr,
			DstAddr:     clientAddr,
		})
		header.UDP(ipHdr[header.IPv4MinimumSize:]).Encode(&header.UDPFields{
			DstPort: client.Port,
		})
	} else {
		w.templateLength = header.IPv6MinimumSize + header.UDPMinimumSize
		ipHdr := header.IPv6(w.template[:w.templateLength])
		ipHdr.Encode(&header.IPv6Fields{
			PayloadLength:     header.UDPMinimumSize,
			TransportProtocol: header.UDPProtocolNumber,
			HopLimit:          synthesizedTTL,
			SrcAddr:           clientAddr,
			DstAddr:           clientAddr,
		})
		header.UDP(ipHdr[header.IPv6MinimumSize:]).Encode(&header.UDPFields{
			DstPort: client.Port,
		})
	}
}

func (w *GoPacketConn) preparePacketHeader(packet []byte, payload []byte, destination M.Socksaddr, checksumOffload bool) (ForwardFrameMeta, error) {
	maximumPayload := 65535 - header.UDPMinimumSize
	if w.ipVersion == 4 {
		maximumPayload -= header.IPv4MinimumSize
	}
	if len(payload) > maximumPayload {
		return ForwardFrameMeta{}, errGoFrameDropped
	}
	if !destination.IsIP() || w.ipVersion == 4 && !destination.IsIPv4() {
		return ForwardFrameMeta{}, E.New("go: invalid packet destination")
	}
	if w.ipVersion == 6 && destination.IsIPv4() {
		destination = M.SocksaddrFrom(netip.AddrFrom16(destination.Addr.As16()), destination.Port)
	}
	if !w.inspect(payload, true) {
		return ForwardFrameMeta{}, errGoFrameDropped
	}
	var meta ForwardFrameMeta
	copy(packet, w.template[:w.templateLength])
	udpLength := uint16(header.UDPMinimumSize + len(payload))
	var sourceAddress, destinationAddress []byte
	if w.ipVersion == 4 {
		ipHdr := header.IPv4(packet[:header.IPv4MinimumSize])
		ipHdr.SetTotalLength(uint16(w.templateLength + len(payload)))
		ipHdr.SetID(uint16(w.engine.stack.fragmentIdentification.Add(1)))
		ipHdr.SetSourceAddr(destination.Addr)
		ipHdr.SetChecksum(^ipHdr.CalculateChecksum())
		sourceAddress = ipHdr.SourceAddressSlice()
		destinationAddress = ipHdr.DestinationAddressSlice()
	} else {
		ipHdr := header.IPv6(packet[:header.IPv6MinimumSize])
		ipHdr.SetPayloadLength(udpLength)
		ipHdr.SetSourceAddr(destination.Addr)
		sourceAddress = ipHdr.SourceAddressSlice()
		destinationAddress = ipHdr.DestinationAddressSlice()
	}
	udpHdr := header.UDP(packet[w.templateLength-header.UDPMinimumSize : w.templateLength])
	udpHdr.SetSourcePort(destination.Port)
	udpHdr.SetLength(udpLength)
	pseudoSum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, sourceAddress, destinationAddress, udpLength)
	if checksumOffload {
		udpHdr.SetChecksum(pseudoSum)
		meta.needsChecksum = true
		meta.checksumStart = uint16(w.templateLength - header.UDPMinimumSize)
		meta.checksumOffset = goUDPChecksumOffset
	} else {
		sum := ^checksum.Checksum(payload, udpHdr.CalculateChecksum(pseudoSum))
		if sum == 0 {
			sum = 0xffff
		}
		udpHdr.SetChecksum(sum)
	}
	trackerPointer := w.tracker.Load()
	if trackerPointer != nil {
		(*trackerPointer).CountReverse(w.templateLength + len(payload))
	}
	return meta, nil
}

func (w *GoPacketConn) FrontHeadroom() int {
	return w.platformIO.transmitPrefix() + w.templateLength
}

func (w *GoPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	return w.transmit(buffer, destination)
}

func (w *GoPacketConn) CreatePacketBatchWriter() (N.PacketBatchWriter, bool) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		return nil, false
	}
	return w, true
}

func (w *GoPacketConn) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	defer buf.ReleaseMulti(buffers)
	if len(buffers) == 0 || len(buffers) != len(destinations) {
		return os.ErrInvalid
	}
	frames := goUDPFramePool.Get().(*[goPacketBatchSize]goUDPFrame)
	count := 0
	defer func() {
		clear(frames[:count])
		goUDPFramePool.Put(frames)
	}()
	mtu := w.platformIO.mtu()
	for index, buffer := range buffers {
		if buffer.Len()+w.templateLength > mtu {
			if count > 0 {
				err := goIgnoreDropped(w.platformIO.writePacketBatch(frames[:count]))
				if err != nil {
					return err
				}
				clear(frames[:count])
				count = 0
			}
			err := w.transmit(buffer, destinations[index])
			if err != nil {
				return err
			}
			continue
		}
		frame := &frames[count]
		meta, err := w.preparePacketHeader(frame.header[:], buffer.Bytes(), destinations[index], w.platformIO.transmitChecksumOffload())
		if err == errGoFrameDropped {
			continue
		} else if err != nil {
			return err
		}
		frame.length = w.templateLength
		frame.payload = buffer.Bytes()
		frame.meta = meta
		count++
		if count == len(frames) {
			err = goIgnoreDropped(w.platformIO.writePacketBatch(frames[:count]))
			if err != nil {
				return err
			}
			clear(frames[:count])
			count = 0
		}
	}
	if count == 0 {
		return nil
	}
	return goIgnoreDropped(w.platformIO.writePacketBatch(frames[:count]))
}

func (w *GoPacketConn) transmit(buffer *buf.Buffer, destination M.Socksaddr) error {
	payload := buffer.Bytes()
	mtu := w.platformIO.mtu()
	fragmented := w.templateLength+len(payload) > mtu
	meta, err := w.preparePacketHeader(buffer.ExtendHeader(w.templateLength), payload, destination, !fragmented && w.platformIO.transmitChecksumOffload())
	if err != nil {
		if w.ipVersion == 4 && destination.IsIPv6() {
			return E.New("send IPv6 packet to IPv4 connection")
		}
		return goIgnoreDropped(err)
	}
	packet := buffer.Bytes()
	if !fragmented {
		return goIgnoreDropped(w.platformIO.writeDatagram(packet, meta))
	}
	return goWriteFragmented(w.platformIO, &w.engine.stack.fragmentIdentification, packet, mtu)
}

func goWriteFragmented(platformIO goPlatformIO, identification *atomic.Uint32, packet []byte, mtu int) error {
	fragments, fragmentsBuilt := goFragmentPacket(identification, packet, mtu)
	if !fragmentsBuilt {
		return nil
	}
	var writeErr error
	for _, fragment := range fragments {
		writeErr = E.Errors(writeErr, goIgnoreDropped(platformIO.writeDatagram(fragment, ForwardFrameMeta{})))
	}
	return writeErr
}

func goFragmentPacket(identification *atomic.Uint32, packet []byte, mtu int) ([][]byte, bool) {
	if header.IPVersion(packet) == header.IPv4Version {
		ipHdr := header.IPv4(packet)
		ipHdr.SetID(uint16(identification.Add(1)))
		return fragmentIPv4Packet(ipHdr, uint32(mtu), 0)
	}
	return fragmentIPv6Packet(header.IPv6(packet), uint32(mtu), identification.Add(1), 0)
}

func (w *GoPacketConn) HandshakeSuccess() error {
	w.snapshotAccess.Lock()
	w.snapshot = nil
	w.snapshotAccess.Unlock()
	return nil
}

func (w *GoPacketConn) HandshakeFailure(err error) error {
	w.snapshotAccess.Lock()
	snapshot := w.snapshot
	snapshotMeta := w.snapshotMeta
	w.snapshot = nil
	w.snapshotAccess.Unlock()
	if snapshot == nil {
		return os.ErrInvalid
	}
	snapshotMeta.completeChecksum(snapshot)
	reply, ok := BuildICMPError(snapshot, ICMPErrorNoRoute, netip.Addr{}, 0, 0)
	if !ok {
		return nil
	}
	return goIgnoreDropped(w.platformIO.writePacket(reply, ForwardFrameMeta{}))
}

func (w *GoPacketConn) closeSplice(err error) {
	w.spliceCloseError.CompareAndSwap(nil, &goPacketCloseError{err: err})
	w.engine.postMessage(&w.closeMessage)
}

func (w *GoPacketConn) Close() error {
	directory := &w.engine.stack.directory
	if directory.udpFlows != nil {
		directory.access.Lock()
		if directory.udpFlows[w.key] == w {
			delete(directory.udpFlows, w.key)
		}
		directory.access.Unlock()
	}
	if w.splicePending.Load() != nil || w.spliceActive.Load() {
		w.closeSplice(io.ErrClosedPipe)
	}
	return nil
}

func (w *GoPacketConn) CloseFlow() {
	conn := w.conn.Load()
	if conn != nil {
		conn.Close()
	}
}

func (w *GoPacketConn) inspect(payload []byte, reverse bool) bool {
	if w.inspection.inspect(payload, reverse) {
		return true
	}
	w.CloseFlow()
	return false
}

func (w *GoPacketConn) handleSessionClose(err error) {
	trackerPointer := w.tracker.Load()
	if trackerPointer == nil {
		return
	}
	if !w.trackerClosed.CompareAndSwap(false, true) {
		return
	}
	if err != nil && !E.IsClosedOrCanceled(err) {
		(*trackerPointer).CloseFlow(FlowCloseReset)
	} else {
		(*trackerPointer).CloseFlow(FlowCloseTimeout)
	}
}

var (
	_ N.FrontHeadroom           = (*GoPacketConn)(nil)
	_ N.HandshakeSuccess        = (*GoPacketConn)(nil)
	_ N.HandshakeFailure        = (*GoPacketConn)(nil)
	_ N.PacketBatchWriteCreator = (*GoPacketConn)(nil)
)
