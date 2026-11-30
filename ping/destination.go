package ping

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"time"

	"github.com/sagernet/sing-tun/gtcpip"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"

	"golang.org/x/net/ipv4"
)

const (
	// Although its theoretical maximum may be 64k, I don’t yet know of any practical use case for that. For memory-usage reasons, I’m just using a 2k buffer.
	maxICMPPacketSize = 2048
	requestsLimit     = 4096
)

type PacketWriter interface {
	WritePacket(packet []byte) error
}

type requestKey struct {
	destination    netip.Addr
	wireIdentifier uint16
	sequence       uint16
}

type trackedPingRequest struct {
	key        requestKey
	source     netip.Addr
	identifier uint16
	createdAt  time.Time
	previous   int
	next       int
}

type requestTable struct {
	access    sync.Mutex
	timeout   time.Duration
	requests  map[requestKey]int
	slots     []trackedPingRequest
	head      int
	tail      int
	free      int
	nextIdent uint16
}

func (t *requestTable) init(timeout time.Duration) {
	t.timeout = timeout
	t.requests = make(map[requestKey]int)
	t.head = -1
	t.tail = -1
	t.free = -1
}

func (t *requestTable) register(source netip.Addr, destination netip.Addr, identifier uint16, sequence uint16, now time.Time) requestKey {
	t.access.Lock()
	defer t.access.Unlock()
	t.pruneLocked(now)
	wireIdentifier := ^identifier
	key := requestKey{
		destination:    destination,
		wireIdentifier: wireIdentifier,
		sequence:       sequence,
	}
	if existingIndex, loaded := t.requests[key]; loaded {
		existing := &t.slots[existingIndex]
		if existing.source == source && existing.identifier == identifier {
			t.removeAtLocked(existingIndex)
		} else {
			for {
				t.nextIdent++
				candidate := t.nextIdent
				if candidate == identifier {
					continue
				}
				candidateKey := requestKey{
					destination:    destination,
					wireIdentifier: candidate,
					sequence:       sequence,
				}
				if _, taken := t.requests[candidateKey]; !taken {
					key = candidateKey
					break
				}
			}
		}
	}
	if len(t.requests) >= requestsLimit {
		t.removeAtLocked(t.head)
	}
	entry := trackedPingRequest{
		key:        key,
		source:     source,
		identifier: identifier,
		createdAt:  now,
		previous:   t.tail,
		next:       -1,
	}
	var slotIndex int
	if t.free >= 0 {
		slotIndex = t.free
		t.free = t.slots[slotIndex].next
		t.slots[slotIndex] = entry
	} else {
		slotIndex = len(t.slots)
		t.slots = append(t.slots, entry)
	}
	if t.tail >= 0 {
		t.slots[t.tail].next = slotIndex
	} else {
		t.head = slotIndex
	}
	t.tail = slotIndex
	t.requests[key] = slotIndex
	return key
}

func (t *requestTable) take(key requestKey) (source netip.Addr, identifier uint16, loaded bool) {
	t.access.Lock()
	defer t.access.Unlock()
	slotIndex, loaded := t.requests[key]
	if !loaded {
		return netip.Addr{}, 0, false
	}
	entry := &t.slots[slotIndex]
	source = entry.source
	identifier = entry.identifier
	t.removeAtLocked(slotIndex)
	return source, identifier, true
}

func (t *requestTable) remove(key requestKey) {
	t.access.Lock()
	defer t.access.Unlock()
	if slotIndex, loaded := t.requests[key]; loaded {
		t.removeAtLocked(slotIndex)
	}
}

func (t *requestTable) pruneLocked(now time.Time) {
	for t.head >= 0 && now.Sub(t.slots[t.head].createdAt) > t.timeout {
		t.removeAtLocked(t.head)
	}
}

func (t *requestTable) removeAtLocked(slotIndex int) {
	entry := &t.slots[slotIndex]
	if entry.previous >= 0 {
		t.slots[entry.previous].next = entry.next
	} else {
		t.head = entry.next
	}
	if entry.next >= 0 {
		t.slots[entry.next].previous = entry.previous
	} else {
		t.tail = entry.previous
	}
	delete(t.requests, entry.key)
	*entry = trackedPingRequest{
		previous: -1,
		next:     t.free,
	}
	t.free = slotIndex
}

type Destination struct {
	conn       *Conn
	ctx        context.Context
	logger     logger.ContextLogger
	isIPv6     bool
	writer     PacketWriter
	timeout    time.Duration
	lastActive common.TypedValue[time.Time]
	requests   *requestTable
}

func ConnectDestination(
	ctx context.Context,
	logger logger.ContextLogger,
	controlFunc control.Func,
	destination netip.Addr,
	writer PacketWriter,
	timeout time.Duration,
) (*Destination, error) {
	var requests requestTable
	requests.init(timeout)
	return connectDestination(ctx, logger, controlFunc, destination, writer, timeout, &requests)
}

func connectDestination(
	ctx context.Context,
	logger logger.ContextLogger,
	controlFunc control.Func,
	destination netip.Addr,
	writer PacketWriter,
	timeout time.Duration,
	requests *requestTable,
) (*Destination, error) {
	var (
		conn *Conn
		err  error
	)
	switch runtime.GOOS {
	case "darwin", "ios", "windows":
		conn, err = Connect(ctx, false, controlFunc, destination, timeout)
	default:
		conn, err = Connect(ctx, true, controlFunc, destination, timeout)
		if errors.Is(err, os.ErrPermission) {
			conn, err = Connect(ctx, false, controlFunc, destination, timeout)
		}
	}
	if err != nil {
		return nil, err
	}
	d := &Destination{
		conn:     conn,
		ctx:      ctx,
		logger:   logger,
		isIPv6:   destination.Is6(),
		writer:   writer,
		timeout:  timeout,
		requests: requests,
	}
	d.lastActive.Store(time.Now())
	go d.loopRead()
	return d, nil
}

func (d *Destination) loopRead() {
	defer d.Close()
	for {
		deadline := d.lastActive.Load().Add(d.timeout)
		if !time.Now().Before(deadline) {
			return
		}
		err := d.conn.SetReadDeadline(deadline)
		if err != nil && !E.IsClosed(err) {
			d.logger.ErrorContext(d.ctx, E.Cause(err, "set read deadline for ICMP conn"))
		}
		buffer := buf.NewSize(maxICMPPacketSize)
		if !d.isIPv6 {
			if !d.readIPv4(buffer) {
				buffer.Release()
				if d.conn.IsClosed() {
					return
				}
				continue
			}
		} else {
			if !d.readIPv6(buffer) {
				buffer.Release()
				if d.conn.IsClosed() {
					return
				}
				continue
			}
		}
		d.lastActive.Store(time.Now())
		if d.writer != nil {
			err = d.writer.WritePacket(buffer.Bytes())
			if err != nil {
				d.logger.ErrorContext(d.ctx, E.Cause(err, "write ICMP echo reply"))
			}
		}
		buffer.Release()
	}
}

func (d *Destination) readIPv4(buffer *buf.Buffer) bool {
	if d.conn.isLinuxUnprivileged() {
		oob := ipv4.NewControlMessage(ipv4.FlagTTL)
		buffer.Advance(header.IPv4MinimumSize)
		n, oobn, addr, err := d.conn.readMsg(buffer.FreeBytes(), oob)
		if err != nil {
			if !E.IsTimeout(err) {
				if !E.IsClosed(err) {
					d.logger.ErrorContext(d.ctx, E.Cause(err, "receive ICMP echo reply"))
				}
				_ = d.Close()
			}
			return false
		}
		if n < header.ICMPv4MinimumSize {
			return false
		}
		buffer.Truncate(n)
		var ttl int
		if oobn > 0 {
			var controlMessage ipv4.ControlMessage
			if controlMessage.Parse(oob[:oobn]) == nil {
				ttl = controlMessage.TTL
			}
		}
		addr = addr.Unmap()
		icmpHdr := header.ICMPv4(buffer.Bytes())
		if icmpHdr.Type() != header.ICMPv4EchoReply {
			return false
		}
		clientSource, originalIdent, loaded := d.requests.take(requestKey{
			destination:    addr,
			wireIdentifier: icmpHdr.Ident(),
			sequence:       icmpHdr.Sequence(),
		})
		if !loaded {
			return false
		}
		icmpHdr.SetIdent(originalIdent)
		icmpHdr.SetChecksum(header.ICMPv4Checksum(icmpHdr, 0))
		ipHdr := header.IPv4(buffer.ExtendHeader(header.IPv4MinimumSize))
		ipHdr.Encode(&header.IPv4Fields{
			SrcAddr:     addr,
			DstAddr:     clientSource,
			Protocol:    uint8(header.ICMPv4ProtocolNumber),
			TTL:         uint8(ttl),
			TotalLength: uint16(buffer.Len()),
		})
		ipHdr.SetChecksum(^ipHdr.CalculateChecksum())
		d.logger.TraceContext(d.ctx, "read ICMPv4 echo reply from ", addr, " to ", clientSource, " id ", originalIdent, " seq ", icmpHdr.Sequence())
		return true
	}

	n, _, _, err := d.conn.readMsg(buffer.FreeBytes(), nil)
	if err != nil {
		if !E.IsTimeout(err) {
			if !E.IsClosed(err) {
				d.logger.ErrorContext(d.ctx, E.Cause(err, "receive ICMP echo reply"))
			}
			_ = d.Close()
		}
		return false
	}
	buffer.Truncate(n)
	if buffer.Len() < header.IPv4MinimumSize {
		return false
	}
	ipHdr := header.IPv4(buffer.Bytes())
	if runtime.GOOS == "darwin" || runtime.GOOS == "ios" {
		ipHdr.SetTotalLength(ipHdr.TotalLengthDarwinRaw())
		ipHdr.SetFlagsFragmentOffset(ipHdr.FlagsDarwinRaw(), ipHdr.FragmentOffsetDarwinRaw())
	}
	if !ipHdr.IsValid(buffer.Len()) || ipHdr.PayloadLength() < header.ICMPv4MinimumSize {
		return false
	}
	buffer.Truncate(int(ipHdr.TotalLength()))
	icmpHdr := header.ICMPv4(ipHdr.Payload())
	switch icmpHdr.Type() {
	case header.ICMPv4EchoReply:
		sourceAddr := ipHdr.SourceAddr()
		clientSource, originalIdent, loaded := d.requests.take(requestKey{
			destination:    sourceAddr,
			wireIdentifier: icmpHdr.Ident(),
			sequence:       icmpHdr.Sequence(),
		})
		if !loaded {
			return false
		}
		icmpHdr.SetIdent(originalIdent)
		icmpHdr.SetChecksum(header.ICMPv4Checksum(icmpHdr, 0))
		ipHdr.SetDestinationAddr(clientSource)
		ipHdr.SetChecksum(^ipHdr.CalculateChecksum())
		d.logger.TraceContext(d.ctx, "read ICMPv4 echo reply from ", sourceAddr, " to ", clientSource, " id ", originalIdent, " seq ", icmpHdr.Sequence())
		return true
	case header.ICMPv4TimeExceeded, header.ICMPv4DstUnreachable:
		return d.rewriteICMPv4Error(ipHdr, icmpHdr)
	default:
		return false
	}
}

func (d *Destination) readIPv6(buffer *buf.Buffer) bool {
	var oob [1024]byte
	buffer.Advance(header.IPv6MinimumSize)
	n, oobn, addr, err := d.conn.readMsg(buffer.FreeBytes(), oob[:])
	if err != nil {
		if !E.IsTimeout(err) {
			if !E.IsClosed(err) {
				d.logger.ErrorContext(d.ctx, E.Cause(err, "receive ICMP echo reply"))
			}
			_ = d.Close()
		}
		return false
	}
	if n < header.ICMPv6MinimumSize {
		return false
	}
	buffer.Truncate(n)
	var (
		hopLimit     int
		trafficClass int
	)
	if oobn > 0 {
		controlMessage, parseErr := parseIPv6ControlMessage(oob[:oobn])
		if parseErr == nil {
			hopLimit = controlMessage.HopLimit
			trafficClass = controlMessage.TrafficClass
		}
	}
	addr = addr.Unmap().WithZone("")
	icmpHdr := header.ICMPv6(buffer.Bytes())
	var (
		clientSource netip.Addr
		loaded       bool
	)
	switch icmpHdr.Type() {
	case header.ICMPv6EchoReply:
		var originalIdent uint16
		clientSource, originalIdent, loaded = d.requests.take(requestKey{
			destination:    addr,
			wireIdentifier: icmpHdr.Ident(),
			sequence:       icmpHdr.Sequence(),
		})
		if !loaded {
			return false
		}
		icmpHdr.SetIdent(originalIdent)
		icmpHdr.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
			Header: icmpHdr,
			Src:    addr.AsSlice(),
			Dst:    clientSource.AsSlice(),
		}))
		d.logger.TraceContext(d.ctx, "read ICMPv6 echo reply from ", addr, " to ", clientSource, " id ", originalIdent, " seq ", icmpHdr.Sequence())
	case header.ICMPv6TimeExceeded, header.ICMPv6DstUnreachable:
		clientSource, loaded = d.rewriteICMPv6Error(addr, icmpHdr)
		if !loaded {
			return false
		}
	default:
		return false
	}
	ipHdr := header.IPv6(buffer.ExtendHeader(header.IPv6MinimumSize))
	ipHdr.Encode(&header.IPv6Fields{
		TrafficClass:      uint8(trafficClass),
		PayloadLength:     uint16(buffer.Len() - header.IPv6MinimumSize),
		TransportProtocol: header.ICMPv6ProtocolNumber,
		HopLimit:          uint8(hopLimit),
		SrcAddr:           addr,
		DstAddr:           clientSource,
	})
	return true
}

func (d *Destination) WritePacket(packet *buf.Buffer) error {
	defer packet.Release()
	now := time.Now()
	d.lastActive.Store(now)
	if !d.isIPv6 {
		ipHdr := header.IPv4(packet.Bytes())
		if !ipHdr.IsValid(packet.Len()) {
			return E.New("invalid IPv4 header")
		}
		if ipHdr.PayloadLength() < header.ICMPv4MinimumSize {
			return E.New("invalid ICMPv4 header")
		}
		source := ipHdr.SourceAddr()
		destination := ipHdr.DestinationAddr()
		rawPayload := ipHdr.Payload()
		icmpHdr := header.ICMPv4(rawPayload)
		key := d.requests.register(source, destination, icmpHdr.Ident(), icmpHdr.Sequence(), now)
		wireBuffer := buf.NewSize(len(rawPayload))
		defer wireBuffer.Release()
		wirePayload := wireBuffer.Extend(len(rawPayload))
		copy(wirePayload, rawPayload)
		wireICMP := header.ICMPv4(wirePayload)
		wireICMP.SetIdent(key.wireIdentifier)
		wireICMP.SetChecksum(header.ICMPv4Checksum(wireICMP, 0))
		ttl := -1
		if !d.conn.isLinuxUnprivileged() {
			ttl = int(ipHdr.TTL())
		}
		d.logger.TraceContext(d.ctx, "write ICMPv4 echo request from ", source, " to ", destination, " id ", icmpHdr.Ident(), " seq ", icmpHdr.Sequence())
		err := d.conn.writeTo(wirePayload, destination, ttl)
		if err != nil {
			d.requests.remove(key)
			return err
		}
		return nil
	}
	ipHdr := header.IPv6(packet.Bytes())
	if !ipHdr.IsValid(packet.Len()) {
		return E.New("invalid IPv6 header")
	}
	if ipHdr.PayloadLength() < header.ICMPv6MinimumSize {
		return E.New("invalid ICMPv6 header")
	}
	source := ipHdr.SourceAddr()
	destination := ipHdr.DestinationAddr()
	rawPayload := ipHdr.Payload()
	icmpHdr := header.ICMPv6(rawPayload)
	key := d.requests.register(source, destination, icmpHdr.Ident(), icmpHdr.Sequence(), now)
	wireBuffer := buf.NewSize(len(rawPayload))
	defer wireBuffer.Release()
	wirePayload := wireBuffer.Extend(len(rawPayload))
	copy(wirePayload, rawPayload)
	wireICMP := header.ICMPv6(wirePayload)
	wireICMP.SetIdent(key.wireIdentifier)
	if !d.conn.isLinuxUnprivileged() {
		wireICMP.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
			Header: wireICMP,
			Src:    ipHdr.SourceAddressSlice(),
			Dst:    ipHdr.DestinationAddressSlice(),
		}))
	}
	hopLimit := -1
	if !d.conn.isLinuxUnprivileged() {
		hopLimit = int(ipHdr.HopLimit())
	}
	d.logger.TraceContext(d.ctx, "write ICMPv6 echo request from ", source, " to ", destination, " id ", icmpHdr.Ident(), " seq ", icmpHdr.Sequence())
	err := d.conn.writeTo(wirePayload, destination, hopLimit)
	if err != nil {
		d.requests.remove(key)
		return err
	}
	return nil
}

func (d *Destination) rewriteICMPv4Error(ipHdr header.IPv4, icmpHdr header.ICMPv4) bool {
	inner := icmpHdr.Payload()
	if len(inner) < header.IPv4MinimumSize {
		return false
	}
	innerIPHdr := header.IPv4(inner)
	headerLen := int(innerIPHdr.HeaderLength())
	if headerLen < header.IPv4MinimumSize || len(inner) < headerLen+header.ICMPv4MinimumSize {
		return false
	}
	if innerIPHdr.TransportProtocol() != header.ICMPv4ProtocolNumber {
		return false
	}
	innerICMP := header.ICMPv4(inner[headerLen:])
	if innerICMP.Type() != header.ICMPv4Echo {
		return false
	}
	clientSource, originalIdent, loaded := d.requests.take(requestKey{
		destination:    innerIPHdr.DestinationAddr(),
		wireIdentifier: innerICMP.Ident(),
		sequence:       innerICMP.Sequence(),
	})
	if !loaded {
		return false
	}
	innerICMP.SetIdentWithChecksumUpdate(originalIdent)
	innerIPHdr.SetSourceAddr(clientSource)
	innerIPHdr.SetChecksum(^innerIPHdr.CalculateChecksum())
	icmpHdr.SetChecksum(header.ICMPv4Checksum(icmpHdr, 0))
	ipHdr.SetDestinationAddr(clientSource)
	ipHdr.SetChecksum(^ipHdr.CalculateChecksum())
	d.logger.TraceContext(d.ctx, "read ICMPv4 error type ", int(icmpHdr.Type()), " from ", ipHdr.SourceAddr(), " seq ", innerICMP.Sequence())
	return true
}

func (d *Destination) rewriteICMPv6Error(outerSource netip.Addr, icmpHdr header.ICMPv6) (netip.Addr, bool) {
	inner := icmpHdr.Payload()
	if len(inner) < header.IPv6MinimumSize+header.ICMPv6MinimumSize {
		return netip.Addr{}, false
	}
	innerIPHdr := header.IPv6(inner)
	if innerIPHdr.TransportProtocol() != header.ICMPv6ProtocolNumber {
		return netip.Addr{}, false
	}
	innerICMP := header.ICMPv6(inner[header.IPv6MinimumSize:])
	if innerICMP.Type() != header.ICMPv6EchoRequest {
		return netip.Addr{}, false
	}
	clientSource, originalIdent, loaded := d.requests.take(requestKey{
		destination:    innerIPHdr.DestinationAddr(),
		wireIdentifier: innerICMP.Ident(),
		sequence:       innerICMP.Sequence(),
	})
	if !loaded {
		return netip.Addr{}, false
	}
	oldInnerSource := innerIPHdr.SourceAddress()
	newInnerSource := tcpip.AddrFrom16(clientSource.As16())
	innerICMP.SetIdentWithChecksumUpdate(originalIdent)
	innerICMP.UpdateChecksumPseudoHeaderAddress(oldInnerSource, newInnerSource)
	innerIPHdr.SetSourceAddress(newInnerSource)
	icmpHdr.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
		Header: icmpHdr,
		Src:    outerSource.AsSlice(),
		Dst:    clientSource.AsSlice(),
	}))
	d.logger.TraceContext(d.ctx, "read ICMPv6 error type ", int(icmpHdr.Type()), " from ", outerSource, " seq ", innerICMP.Sequence())
	return clientSource, true
}

func (d *Destination) Close() error {
	return d.conn.Close()
}

func (d *Destination) IsClosed() bool {
	return d.conn.IsClosed()
}
