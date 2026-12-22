package tun

import (
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-tun/gtcpip"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	goVirtioHeaderLength      = 12
	goVirtioFlagNeedsChecksum = 1
	goVirtioFlagDataValid     = 2
	goVirtioGSOECN            = 0x80

	goEthernetTypeARP     = 0x0806
	goARPHardwareEthernet = 1
	goARPRequest          = 1
	goARPReply            = 2
	goARPPacketLength     = 28

	goNDPRouterHopLimit              = 64
	goNDPRouterLifetime              = 30 * time.Minute
	goNDPRouterAdvertisementInterval = goNDPRouterLifetime / 3
	goNDPValidLifetime               = 30 * 24 * time.Hour
	goNDPPreferredLifetime           = 7 * 24 * time.Hour

	goPeerSolicitationInterval = 100 * time.Millisecond
)

const (
	goLinkOffloadChecksum uint32 = 1 << iota
	goLinkOffloadTCPSegmentation
	goLinkOffloadUDPSegmentation
)

var goEthernetBroadcast = [header.EthernetAddressSize]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

type goOutboundClass uint8

const (
	goOutboundControl goOutboundClass = iota
	goOutboundDatagram
	goOutboundData
)

type goLink struct {
	mtu              atomic.Int32
	headroom         int
	rearSpace        int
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
}

type goLinkWriter interface {
	writeARPFrame(frame *buf.Buffer, target netip.Addr) error
	writePacket(packet []byte, meta ForwardFrameMeta) error
}

type goLinkIO struct {
	stack                *Go
	link                 *goLink
	writer               goLinkWriter
	epoch                time.Time
	solicitationDeadline atomic.Int64
}

func (t *goLink) initLink(mtu int, ethernet, virtioHeader bool, gatewayMAC, peerMAC net.HardwareAddr, inet6Prefix []netip.Prefix) {
	t.mtu.Store(int32(mtu))
	t.ethernet = ethernet
	t.virtioHeader = virtioHeader
	t.inet6Prefix = inet6Prefix
	if virtioHeader {
		t.linkHeaderLength += goVirtioHeaderLength
	}
	if ethernet {
		t.linkHeaderLength += header.EthernetMinimumSize
		if len(gatewayMAC) == header.EthernetAddressSize {
			t.gatewayMAC = [header.EthernetAddressSize]byte(gatewayMAC)
		} else {
			rand.Read(t.gatewayMAC[:])
			t.gatewayMAC[0] = t.gatewayMAC[0]&^1 | 2
		}
		if len(peerMAC) == header.EthernetAddressSize {
			t.peerMACFixed = true
			t.peerMAC.Store(goPackMAC(peerMAC))
		}
	}
}

func (t *goLink) MTU() int {
	return int(t.mtu.Load())
}

func (t *goLink) UpdateMTU(mtu int) {
	t.mtu.Store(int32(mtu))
}

func (t *goLink) SetOffload(checksum bool, tcpSegmentation bool, udpSegmentation bool) {
	var offload uint32
	if t.virtioHeader && checksum {
		offload = goLinkOffloadChecksum
		if tcpSegmentation {
			offload |= goLinkOffloadTCPSegmentation
		}
		if udpSegmentation {
			offload |= goLinkOffloadUDPSegmentation
		}
	}
	t.offload.Store(offload)
}

func (o *goLinkIO) mtu() int {
	return o.link.MTU()
}

func (o *goLinkIO) transmitPrefix() int {
	return 0
}

func (o *goLinkIO) transmitChecksumOffload() bool {
	return o.link.offload.Load()&goLinkOffloadChecksum != 0
}

func (o *goLinkIO) transmitSegmentOffload() bool {
	return o.link.offload.Load()&goLinkOffloadTCPSegmentation != 0
}

func goPackMAC(address []byte) uint64 {
	var packed [8]byte
	copy(packed[2:], address)
	return binary.BigEndian.Uint64(packed[:])
}

func (t *goLink) linkDestination(packet []byte) ([header.EthernetAddressSize]byte, bool) {
	if header.IPVersion(packet) == header.IPv4Version {
		destination := header.IPv4(packet).DestinationAddressSlice()
		switch {
		case [header.IPv4AddressSize]byte(destination) == [header.IPv4AddressSize]byte{0xff, 0xff, 0xff, 0xff}:
			return goEthernetBroadcast, true
		case destination[0]&0xf0 == 0xe0:
			return [header.EthernetAddressSize]byte{0x01, 0x00, 0x5e, destination[1] & 0x7f, destination[2], destination[3]}, true
		}
	} else {
		destination := header.IPv6(packet).DestinationAddressSlice()
		if destination[0] == 0xff {
			return [header.EthernetAddressSize]byte{0x33, 0x33, destination[12], destination[13], destination[14], destination[15]}, true
		}
	}
	packed := t.peerMAC.Load()
	if packed == 0 {
		return [header.EthernetAddressSize]byte{}, false
	}
	var address [8]byte
	binary.BigEndian.PutUint64(address[:], packed)
	return [header.EthernetAddressSize]byte(address[2:]), true
}

func (t *goLink) routerAddress() netip.Addr {
	return netip.AddrFrom16(header.LinkLocalAddr(tcpip.LinkAddress(t.gatewayMAC[:])).As16())
}

func (o *goLinkIO) learnPeer(source []byte) {
	if o.link.peerMACFixed || source[0]&1 != 0 {
		return
	}
	packed := goPackMAC(source)
	previous := o.link.peerMAC.Load()
	if packed == 0 || previous == packed {
		return
	}
	o.link.peerMAC.Store(packed)
	if previous == 0 {
		o.stack.engines[0].sendPendingSyns()
	}
}

func (t *goLink) newOutboundFrame(length int) *buf.Buffer {
	frame := buf.NewSize(t.headroom + t.linkHeaderLength + length + t.rearSpace)
	frame.Resize(t.headroom, t.linkHeaderLength)
	return frame
}

func (t *goLink) prependLinkHeader(packet *buf.Buffer) *buf.Buffer {
	if packet.Start() >= t.linkHeaderLength {
		packet.ExtendHeader(t.linkHeaderLength)
	} else {
		frame := t.newOutboundFrame(packet.Len())
		common.Must1(frame.Write(packet.Bytes()))
		packet.Release()
		packet = frame
	}
	t.encodeLinkHeader(packet.Bytes(), ForwardFrameMeta{})
	return packet
}

func goIPHeaderComplete(packet []byte) bool {
	switch header.IPVersion(packet) {
	case header.IPv4Version:
		return len(packet) >= header.IPv4MinimumSize
	case header.IPv6Version:
		return len(packet) >= header.IPv6MinimumSize
	default:
		return false
	}
}

func (t *goLink) encodeLinkHeader(frame []byte, meta ForwardFrameMeta) {
	t.encodeLinkHeaderFor(frame[:t.linkHeaderLength], frame[t.linkHeaderLength:], meta)
}

func (t *goLink) encodeLinkHeaderFor(link []byte, packet []byte, meta ForwardFrameMeta) {
	if t.virtioHeader {
		t.encodeVirtioHeader(link, packet, meta)
		link = link[goVirtioHeaderLength:]
	}
	if !t.ethernet {
		return
	}
	destination, _ := t.linkDestination(packet)
	etherType := header.IPv6ProtocolNumber
	if header.IPVersion(packet) == header.IPv4Version {
		etherType = header.IPv4ProtocolNumber
	}
	t.encodeEthernetHeader(link, destination, uint16(etherType))
}

func (t *goLink) encodeVirtioHeader(virtioHeader []byte, packet []byte, meta ForwardFrameMeta) {
	offset := uint16(t.linkHeaderLength - goVirtioHeaderLength)
	clear(virtioHeader[:goVirtioHeaderLength])
	if meta.needsChecksum {
		virtioHeader[0] = goVirtioFlagNeedsChecksum
		binary.LittleEndian.PutUint16(virtioHeader[6:], offset+meta.checksumStart)
		binary.LittleEndian.PutUint16(virtioHeader[8:], meta.checksumOffset)
	}
	if meta.gsoType != goGSONone {
		virtioHeader[1] = meta.gsoType
		binary.LittleEndian.PutUint16(virtioHeader[2:], offset+meta.segmentHeaderLength(packet))
		binary.LittleEndian.PutUint16(virtioHeader[4:], meta.gsoSize)
	}
	binary.LittleEndian.PutUint16(virtioHeader[10:], 1)
}

func (t *goLink) encodeEthernetHeader(link []byte, destination [header.EthernetAddressSize]byte, etherType uint16) {
	copy(link[:header.EthernetAddressSize], destination[:])
	copy(link[header.EthernetAddressSize:], t.gatewayMAC[:])
	binary.BigEndian.PutUint16(link[2*header.EthernetAddressSize:], etherType)
}

func (t *goLink) decodeVirtioHeader(virtioHeader []byte) (ForwardFrameMeta, bool) {
	options := GSOOptions{
		NeedsCsum:  virtioHeader[0]&goVirtioFlagNeedsChecksum != 0,
		GSOSize:    binary.LittleEndian.Uint16(virtioHeader[4:]),
		CsumStart:  binary.LittleEndian.Uint16(virtioHeader[6:]),
		CsumOffset: binary.LittleEndian.Uint16(virtioHeader[8:]),
	}
	switch virtioHeader[1] &^ goVirtioGSOECN {
	case goGSONone:
	case goGSOTypeIPv4:
		options.GSOType = GSOTCPv4
	case goGSOTypeIPv6:
		options.GSOType = GSOTCPv6
	case goUDPGSOType:
		options.GSOType = GSOUDPL4
	default:
		return ForwardFrameMeta{}, false
	}
	if options.GSOType != GSONone && (!options.NeedsCsum || options.GSOSize == 0) {
		return ForwardFrameMeta{}, false
	}
	if options.NeedsCsum {
		ethernetOffset := uint16(t.linkHeaderLength - goVirtioHeaderLength)
		if options.CsumStart < ethernetOffset {
			return ForwardFrameMeta{}, false
		}
		options.CsumStart -= ethernetOffset
	}
	meta := goFrameMeta(options)
	meta.dataValid = virtioHeader[0]&goVirtioFlagDataValid != 0
	return meta, true
}

func (o *goLinkIO) receiveLink(buffer *buf.Buffer) (ForwardFrameMeta, bool) {
	var meta ForwardFrameMeta
	if o.link.virtioHeader {
		if buffer.Len() < goVirtioHeaderLength {
			return meta, false
		}
		var valid bool
		meta, valid = o.link.decodeVirtioHeader(buffer.To(goVirtioHeaderLength))
		if !valid {
			return meta, false
		}
		buffer.Advance(goVirtioHeaderLength)
	}
	if o.link.ethernet {
		if buffer.Len() < header.EthernetMinimumSize {
			return meta, false
		}
		ethernet := header.Ethernet(buffer.To(header.EthernetMinimumSize))
		o.learnPeer(ethernet[header.EthernetAddressSize : 2*header.EthernetAddressSize])
		etherType := ethernet.Type()
		buffer.Advance(header.EthernetMinimumSize)
		packet := buffer.Bytes()
		switch etherType {
		case header.IPv4ProtocolNumber:
			if meta.gsoType == goGSONone && len(packet) >= header.IPv4MinimumSize {
				totalLength := int(header.IPv4(packet).TotalLength())
				if totalLength >= header.IPv4MinimumSize && totalLength < len(packet) {
					buffer.Truncate(totalLength)
				}
			}
		case header.IPv6ProtocolNumber:
			if meta.gsoType == goGSONone && len(packet) >= header.IPv6MinimumSize {
				payloadLength := int(header.IPv6(packet).PayloadLength())
				if payloadLength > 0 && header.IPv6MinimumSize+payloadLength < len(packet) {
					buffer.Truncate(header.IPv6MinimumSize + payloadLength)
				}
			}
			if o.answerNDP(buffer.Bytes()) {
				return meta, false
			}
		case goEthernetTypeARP:
			o.answerARP(packet)
			return meta, false
		default:
			return meta, false
		}
	}
	packet := buffer.Bytes()
	if meta.needsChecksum && int(meta.checksumStart)+int(meta.checksumOffset)+2 > len(packet) {
		return meta, false
	}
	if meta.gsoType == goGSONone {
		return meta, true
	}
	var (
		ipHeaderLength int
		protocol       uint8
	)
	switch header.IPVersion(packet) {
	case header.IPv4Version:
		if meta.gsoType == goGSOTypeIPv6 || len(packet) < header.IPv4MinimumSize {
			return meta, false
		}
		ipHeader := header.IPv4(packet)
		ipHeaderLength = int(ipHeader.HeaderLength())
		protocol = ipHeader.Protocol()
	case header.IPv6Version:
		if meta.gsoType == goGSOTypeIPv4 || len(packet) < header.IPv6MinimumSize {
			return meta, false
		}
		ipHeaderLength = header.IPv6MinimumSize
		protocol = header.IPv6(packet).NextHeader()
	default:
		return meta, false
	}
	if ipHeaderLength < header.IPv4MinimumSize || int(meta.checksumStart) != ipHeaderLength {
		return meta, false
	}
	switch meta.gsoType {
	case goGSOTypeIPv4, goGSOTypeIPv6:
		if protocol != uint8(header.TCPProtocolNumber) || meta.checksumOffset != header.TCPChecksumOffset || ipHeaderLength+header.TCPMinimumSize > len(packet) {
			return meta, false
		}
		tcpHeaderLength := int(header.TCP(packet[ipHeaderLength:]).DataOffset())
		return meta, tcpHeaderLength >= header.TCPMinimumSize && ipHeaderLength+tcpHeaderLength < len(packet)
	case goUDPGSOType:
		return meta, protocol == uint8(header.UDPProtocolNumber) && meta.checksumOffset == goUDPChecksumOffset && ipHeaderLength+header.UDPMinimumSize <= len(packet)
	default:
		return meta, false
	}
}

func (o *goLinkIO) answerARP(packet []byte) {
	if len(packet) < goARPPacketLength ||
		binary.BigEndian.Uint16(packet[0:]) != goARPHardwareEthernet ||
		binary.BigEndian.Uint16(packet[2:]) != uint16(header.IPv4ProtocolNumber) ||
		packet[4] != header.EthernetAddressSize || packet[5] != header.IPv4AddressSize ||
		binary.BigEndian.Uint16(packet[6:]) != goARPRequest {
		return
	}
	senderAddress := [header.EthernetAddressSize]byte(packet[8:14])
	senderIP := [header.IPv4AddressSize]byte(packet[14:18])
	targetIP := [header.IPv4AddressSize]byte(packet[24:28])
	if senderIP == [header.IPv4AddressSize]byte{} || senderIP == targetIP {
		return
	}
	o.writeARP(goARPReply, senderAddress, targetIP, senderAddress, senderIP)
}

func (o *goLinkIO) writeARP(operation uint16, destination [header.EthernetAddressSize]byte, senderIP [header.IPv4AddressSize]byte, targetAddress [header.EthernetAddressSize]byte, targetIP [header.IPv4AddressSize]byte) {
	frame := o.link.newOutboundFrame(goARPPacketLength)
	packet := frame.Extend(goARPPacketLength)
	binary.BigEndian.PutUint16(packet[0:], goARPHardwareEthernet)
	binary.BigEndian.PutUint16(packet[2:], uint16(header.IPv4ProtocolNumber))
	packet[4] = header.EthernetAddressSize
	packet[5] = header.IPv4AddressSize
	binary.BigEndian.PutUint16(packet[6:], operation)
	copy(packet[8:14], o.link.gatewayMAC[:])
	copy(packet[14:18], senderIP[:])
	copy(packet[18:24], targetAddress[:])
	copy(packet[24:28], targetIP[:])
	link := frame.To(o.link.linkHeaderLength)
	if o.link.virtioHeader {
		o.link.encodeVirtioHeader(link, nil, ForwardFrameMeta{})
		link = link[goVirtioHeaderLength:]
	}
	o.link.encodeEthernetHeader(link, destination, goEthernetTypeARP)
	err := o.writer.writeARPFrame(frame, netip.AddrFrom4(targetIP))
	if err != nil {
		o.stack.logger.Trace(E.Cause(err, "go: write ARP"))
	}
}

func (o *goLinkIO) solicitPeer(packet []byte) {
	now := int64(time.Since(o.epoch))
	deadline := o.solicitationDeadline.Load()
	if now < deadline || !o.solicitationDeadline.CompareAndSwap(deadline, now+int64(goPeerSolicitationInterval)) {
		return
	}
	if header.IPVersion(packet) == header.IPv4Version {
		var senderIP [header.IPv4AddressSize]byte
		if o.stack.inet4Address.Is4() {
			senderIP = o.stack.inet4Address.As4()
		}
		o.writeARP(goARPRequest, goEthernetBroadcast, senderIP, [header.EthernetAddressSize]byte{}, [header.IPv4AddressSize]byte(header.IPv4(packet).DestinationAddressSlice()))
		return
	}
	target := header.IPv6(packet).DestinationAddress()
	var request [header.IPv6MinimumSize + header.ICMPv6NeighborSolicitMinimumSize + header.NDPLinkLayerAddressSize]byte
	message := header.ICMPv6(request[header.IPv6MinimumSize:])
	message.SetType(header.ICMPv6NeighborSolicit)
	solicit := header.NDPNeighborSolicit(message.MessageBody())
	solicit.SetTargetAddress(target)
	solicit.Options().Serialize(header.NDPOptionsSerializer{header.NDPSourceLinkLayerAddressOption(o.link.gatewayMAC[:])})
	o.writeNDP(request[:], o.link.routerAddress(), netip.AddrFrom16(header.SolicitedNodeAddr(target).As16()))
}

func (o *goLinkIO) answerNDP(packet []byte) bool {
	ipHeader := header.IPv6(packet)
	if !ipHeader.IsValid(len(packet)) || ipHeader.TransportProtocol() != header.ICMPv6ProtocolNumber || ipHeader.HopLimit() != header.NDPHopLimit {
		return false
	}
	message := header.ICMPv6(ipHeader.Payload())
	if len(message) < header.ICMPv6HeaderSize {
		return false
	}
	switch message.Type() {
	case header.ICMPv6NeighborSolicit:
		if len(message) >= header.ICMPv6NeighborSolicitMinimumSize {
			o.answerNeighborSolicitation(ipHeader.SourceAddr(), header.NDPNeighborSolicit(message.MessageBody()).TargetAddr())
		}
		return true
	case header.ICMPv6RouterSolicit:
		if len(o.link.inet6Prefix) > 0 {
			destination := ipHeader.SourceAddr()
			if destination.IsUnspecified() {
				destination = netip.IPv6LinkLocalAllNodes()
			}
			o.advertiseRouter(destination)
		}
		return true
	default:
		return false
	}
}

func (o *goLinkIO) answerNeighborSolicitation(source netip.Addr, target netip.Addr) {
	if source.IsUnspecified() || target == source || target.IsMulticast() {
		return
	}
	var reply [header.IPv6MinimumSize + header.ICMPv6NeighborAdvertMinimumSize + header.NDPLinkLayerAddressSize]byte
	message := header.ICMPv6(reply[header.IPv6MinimumSize:])
	message.SetType(header.ICMPv6NeighborAdvert)
	advert := header.NDPNeighborAdvert(message.MessageBody())
	advert.SetRouterFlag(true)
	advert.SetSolicitedFlag(true)
	advert.SetOverrideFlag(true)
	advert.SetTargetAddr(target)
	advert.Options().Serialize(header.NDPOptionsSerializer{header.NDPTargetLinkLayerAddressOption(o.link.gatewayMAC[:])})
	o.writeNDP(reply[:], target, source)
}

func (o *goLinkIO) advertiseRouter(destination netip.Addr) {
	options := header.NDPOptionsSerializer{
		header.NDPSourceLinkLayerAddressOption(o.link.gatewayMAC[:]),
		header.NDPMTUOption(o.link.MTU()),
	}
	for _, prefix := range o.link.inet6Prefix {
		options = append(options, header.NewNDPPrefixInformation(prefix, true, prefix.Bits() == 64, goNDPValidLifetime, goNDPPreferredLifetime))
	}
	reply := make([]byte, header.IPv6MinimumSize+header.ICMPv6RouterAdvertMinimumSize+options.Length())
	message := header.ICMPv6(reply[header.IPv6MinimumSize:])
	message.SetType(header.ICMPv6RouterAdvert)
	advert := header.NDPRouterAdvert(message.MessageBody())
	advert.SetCurrHopLimit(goNDPRouterHopLimit)
	advert.SetRouterLifetime(goNDPRouterLifetime)
	advert.Options().Serialize(options)
	o.writeNDP(reply, o.link.routerAddress(), destination)
}

func (o *goLinkIO) writeNDP(packet []byte, source netip.Addr, destination netip.Addr) {
	header.IPv6(packet).EncodeNDP(source, destination)
	err := o.writer.writePacket(packet, ForwardFrameMeta{})
	if err != nil {
		o.stack.logger.Trace(E.Cause(err, "go: write NDP"))
	}
}

func (t *goLink) segmentForMTU(packet []byte, mtu int, local bool) ([][]byte, bool) {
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

func (t *goLink) segment(mtu int, packet []byte, meta *ForwardFrameMeta, offload uint32) ([][]byte, bool) {
	if meta.gsoType == goGSONone {
		if len(packet) <= mtu {
			return nil, true
		}
		meta.completeChecksum(packet)
		return t.segmentForMTU(packet, mtu, !meta.forwarded)
	}
	size := mtu - int(meta.segmentHeaderLength(packet))
	if int(meta.gsoSize) > size {
		if meta.gsoType == goUDPGSOType || size <= 0 {
			return t.fragmentSegments(packet, *meta, mtu)
		}
		meta.gsoSize = uint16(size)
	}
	segmentation := goLinkOffloadTCPSegmentation
	if meta.gsoType == goUDPGSOType {
		segmentation = goLinkOffloadUDPSegmentation
	}
	if offload&segmentation != 0 {
		return nil, true
	}
	return goSegmentPacket(packet, *meta)
}

func (t *goLink) fragmentSegments(packet []byte, meta ForwardFrameMeta, mtu int) ([][]byte, bool) {
	segments, ok := goSegmentPacket(packet, meta)
	if !ok {
		return nil, false
	}
	var fragments [][]byte
	for _, segment := range segments {
		if len(segment) <= mtu {
			fragments = append(fragments, segment)
			continue
		}
		parts, ok := goFragmentPacket(&t.fragmentID, segment, mtu)
		if !ok {
			return nil, false
		}
		fragments = append(fragments, parts...)
	}
	return fragments, true
}

func goSegmentPacket(packet []byte, meta ForwardFrameMeta) ([][]byte, bool) {
	headerLength := int(meta.segmentHeaderLength(packet))
	count := max((len(packet)-headerLength+int(meta.gsoSize)-1)/int(meta.gsoSize), 1)
	if count > goGSOMaxSegments {
		return nil, false
	}
	options := GSOOptions{
		GSOType:    GSOUDPL4,
		HdrLen:     uint16(headerLength),
		CsumStart:  meta.checksumStart,
		CsumOffset: meta.checksumOffset,
		GSOSize:    meta.gsoSize,
		NeedsCsum:  meta.needsChecksum,
	}
	switch meta.gsoType {
	case goGSOTypeIPv4:
		options.GSOType = GSOTCPv4
	case goGSOTypeIPv6:
		options.GSOType = GSOTCPv6
	}
	segmentLength := headerLength + int(meta.gsoSize)
	storage := make([]byte, count*segmentLength)
	segments := make([][]byte, count)
	for index := range segments {
		segments[index] = storage[index*segmentLength : (index+1)*segmentLength]
	}
	sizes := make([]int, count)
	count, err := GSOSplit(packet, options, 0, segments, sizes, 0)
	if err != nil {
		return nil, false
	}
	for index := range count {
		segments[index] = segments[index][:sizes[index]]
	}
	return segments[:count], true
}

func goWriteUDPBatch(frames []goUDPFrame, udpSegmentation bool, write func([][]byte, ForwardFrameMeta) error) error {
	var writeErr error
	var segments [goPacketBatchSize + 1][]byte
	for index := 0; index < len(frames); {
		frame := &frames[index]
		end := index + 1
		meta := frame.meta
		if udpSegmentation && frame.meta.needsChecksum {
			var payloadLength int
			end, payloadLength = goUDPSegmentRun(frames, index)
			if end-index > 1 {
				meta = frame.coalesce(payloadLength)
			}
		}
		segments[0] = frame.header[:frame.length]
		for packetIndex := index; packetIndex < end; packetIndex++ {
			segments[packetIndex-index+1] = frames[packetIndex].payload
		}
		writeErr = E.Errors(writeErr, write(segments[:end-index+1], meta))
		index = end
	}
	return writeErr
}
