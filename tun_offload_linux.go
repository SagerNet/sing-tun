/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package tun

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"unsafe"

	"github.com/sagernet/sing-tun/gtcpip"
	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"

	"golang.org/x/sys/unix"
)

const (
	gsoMaxSize     = 65536
	idealBatchSize = 128
)

// virtioNetHdr is defined in the kernel in include/uapi/linux/virtio_net.h. The
// kernel symbol is virtio_net_hdr.
type virtioNetHdr struct {
	flags      uint8
	gsoType    uint8
	hdrLen     uint16
	gsoSize    uint16
	csumStart  uint16
	csumOffset uint16
}

func (v *virtioNetHdr) toGSOOptions() (GSOOptions, error) {
	var gsoType GSOType
	switch v.gsoType {
	case unix.VIRTIO_NET_HDR_GSO_NONE:
		gsoType = GSONone
	case unix.VIRTIO_NET_HDR_GSO_TCPV4:
		gsoType = GSOTCPv4
	case unix.VIRTIO_NET_HDR_GSO_TCPV6:
		gsoType = GSOTCPv6
	case unix.VIRTIO_NET_HDR_GSO_UDP_L4:
		gsoType = GSOUDPL4
	default:
		return GSOOptions{}, fmt.Errorf("unsupported virtio gsoType: %d", v.gsoType)
	}
	return GSOOptions{
		GSOType:    gsoType,
		HdrLen:     v.hdrLen,
		CsumStart:  v.csumStart,
		CsumOffset: v.csumOffset,
		GSOSize:    v.gsoSize,
		NeedsCsum:  v.flags&unix.VIRTIO_NET_HDR_F_NEEDS_CSUM != 0,
	}, nil
}

func (v *virtioNetHdr) decode(b []byte) error {
	if len(b) < virtioNetHdrLen {
		return io.ErrShortBuffer
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(v)), virtioNetHdrLen), b[:virtioNetHdrLen])
	return nil
}

func (v *virtioNetHdr) encode(b []byte) error {
	if len(b) < virtioNetHdrLen {
		return io.ErrShortBuffer
	}
	copy(b[:virtioNetHdrLen], unsafe.Slice((*byte)(unsafe.Pointer(v)), virtioNetHdrLen))
	return nil
}

const (
	// virtioNetHdrLen is the length in bytes of virtioNetHdr. This matches the
	// shape of the C ABI for its kernel counterpart -- sizeof(virtio_net_hdr).
	virtioNetHdrLen = int(unsafe.Sizeof(virtioNetHdr{}))
)

type groFlowKey struct {
	srcAddr, dstAddr [16]byte
	srcPort, dstPort uint16
	rxAck            uint32
	protocol         tcpip.TransportProtocolNumber
	isV6             bool
}

type groDisablementFlags int

const (
	tcpGRODisabled groDisablementFlags = 1 << iota
	udpGRODisabled
)

func (g *groDisablementFlags) disableTCPGRO() {
	*g |= tcpGRODisabled
}

func (g *groDisablementFlags) canTCPGRO() bool {
	return (*g)&tcpGRODisabled == 0
}

func (g *groDisablementFlags) disableUDPGRO() {
	*g |= udpGRODisabled
}

func (g *groDisablementFlags) canUDPGRO() bool {
	return (*g)&udpGRODisabled == 0
}

type canCoalesce int

const (
	coalescePrepend     canCoalesce = -1
	coalesceUnavailable canCoalesce = 0
	coalesceAppend      canCoalesce = 1
)

// ipHeadersCanCoalesce returns true if the IP headers found in pktA and pktB
// meet all requirements to be merged as part of a GRO operation, otherwise it
// returns false.
func ipHeadersCanCoalesce(pktA, pktB []byte) bool {
	if len(pktA) < 9 || len(pktB) < 9 {
		return false
	}
	if pktA[0]>>4 == 6 {
		if pktA[0] != pktB[0] || pktA[1]>>4 != pktB[1]>>4 {
			// cannot coalesce with unequal Traffic class values
			return false
		}
		if pktA[7] != pktB[7] {
			// cannot coalesce with unequal Hop limit values
			return false
		}
	} else {
		if pktA[1] != pktB[1] {
			// cannot coalesce with unequal ToS values
			return false
		}
		if pktA[6]>>5 != pktB[6]>>5 {
			// cannot coalesce with unequal DF or reserved bits. MF is checked
			// further up the stack.
			return false
		}
		if pktA[8] != pktB[8] {
			// cannot coalesce with unequal TTL values
			return false
		}
	}
	return true
}

type groPacket struct {
	frame                   []byte
	next, tail              *groPacket
	previous                *groPacket
	length                  int
	seq                     uint32
	gsoSize                 uint16
	iphLen, transportLen    uint8
	pshSet, invalidChecksum bool
}

func (p *groPacket) parse(key *groFlowKey, gro groDisablementFlags) bool {
	pkt := p.frame[virtioNetHdrLen:]
	if len(pkt) < header.IPv4MinimumSize || len(pkt) > math.MaxUint16 {
		return false
	}
	switch pkt[0] >> 4 {
	case 4:
		ip := header.IPv4(pkt)
		if ip.HeaderLength() != header.IPv4MinimumSize || int(ip.TotalLength()) != len(pkt) || ip.IsFragment() {
			return false
		}
		p.iphLen = header.IPv4MinimumSize
		key.protocol = ip.TransportProtocol()
		copy(key.srcAddr[:], ip.SourceAddressSlice())
		copy(key.dstAddr[:], ip.DestinationAddressSlice())
	case 6:
		ip := header.IPv6(pkt)
		if len(pkt) < header.IPv6MinimumSize || int(ip.PayloadLength()) != len(pkt)-header.IPv6MinimumSize {
			return false
		}
		p.iphLen = header.IPv6MinimumSize
		key.isV6 = true
		key.protocol = ip.TransportProtocol()
		copy(key.srcAddr[:], ip.SourceAddressSlice())
		copy(key.dstAddr[:], ip.DestinationAddressSlice())
	default:
		return false
	}
	transport := pkt[p.iphLen:]
	switch key.protocol {
	case unix.IPPROTO_TCP:
		tcp := header.TCP(transport)
		if !gro.canTCPGRO() || len(tcp) < header.TCPMinimumSize {
			return false
		}
		p.transportLen = tcp.DataOffset()
		if p.transportLen < header.TCPMinimumSize || int(p.transportLen) >= len(tcp) {
			return false
		}
		flags := tcp.Flags()
		if flags != header.TCPFlagAck && flags != header.TCPFlagAck|header.TCPFlagPsh {
			return false
		}
		key.rxAck = tcp.AckNumber()
		p.seq = tcp.SequenceNumber()
		p.pshSet = flags&header.TCPFlagPsh != 0
	case unix.IPPROTO_UDP:
		if !gro.canUDPGRO() || len(transport) <= header.UDPMinimumSize {
			return false
		}
		p.transportLen = header.UDPMinimumSize
	default:
		return false
	}
	key.srcPort = binary.BigEndian.Uint16(transport)
	key.dstPort = binary.BigEndian.Uint16(transport[2:])
	p.gsoSize = uint16(len(transport) - int(p.transportLen))
	return true
}

func (p *groPacket) checksumValid(key *groFlowKey) bool {
	if p.next != nil {
		return true
	}
	if p.invalidChecksum {
		return false
	}
	addrLen := 4
	if key.isV6 {
		addrLen = 16
	}
	transport := p.frame[virtioNetHdrLen+int(p.iphLen):]
	pseudo := header.PseudoHeaderChecksum(key.protocol, key.srcAddr[:addrLen], key.dstAddr[:addrLen], uint16(len(transport)))
	p.invalidChecksum = ^checksum.Checksum(transport, pseudo) != 0
	return !p.invalidChecksum
}

func (p *groPacket) canMerge(other *groPacket, protocol tcpip.TransportProtocolNumber) canCoalesce {
	if p.invalidChecksum || p.transportLen != other.transportLen || p.length+int(other.gsoSize) > math.MaxUint16 {
		return coalesceUnavailable
	}
	pkt := p.frame[virtioNetHdrLen:]
	incoming := other.frame[virtioNetHdrLen:]
	if !ipHeadersCanCoalesce(pkt, incoming) {
		return coalesceUnavailable
	}
	payloadLen := p.length - int(p.iphLen+p.transportLen)
	if protocol == unix.IPPROTO_TCP {
		if p.transportLen > header.TCPMinimumSize && !bytes.Equal(header.TCP(pkt[p.iphLen:]).Options(), header.TCP(incoming[p.iphLen:]).Options()) {
			return coalesceUnavailable
		}
		if other.seq+uint32(other.gsoSize) == p.seq {
			if other.pshSet || other.gsoSize < p.gsoSize || other.gsoSize > p.gsoSize && p.next != nil {
				return coalesceUnavailable
			}
			return coalescePrepend
		}
		if p.pshSet || other.seq != p.seq+uint32(payloadLen) {
			return coalesceUnavailable
		}
	}
	if payloadLen%int(p.gsoSize) != 0 || other.gsoSize > p.gsoSize {
		return coalesceUnavailable
	}
	return coalesceAppend
}

func (p *groPacket) merge(other *groPacket, mode canCoalesce) {
	p.length += int(other.gsoSize)
	p.pshSet = p.pshSet || other.pshSet
	other.length = 0
	if mode == coalescePrepend {
		p.seq = other.seq
		p.gsoSize = other.gsoSize
		p.frame, other.frame = other.frame, p.frame
		other.next = p.next
		p.next = other
		if p.tail == nil {
			p.tail = other
		}
	} else {
		if p.tail == nil {
			p.next = other
		} else {
			p.tail.next = other
		}
		p.tail = other
	}
	other.frame = other.frame[virtioNetHdrLen+int(p.iphLen+p.transportLen):]
}

func (w *groWriter) coalesce(buffers [][]byte, offset int, gro groDisablementFlags) {
	defer clear(w.flows)
	for i, b := range buffers {
		frame := b[offset-virtioNetHdrLen:]
		clear(frame[:virtioNetHdrLen])
		packet := &w.packets[i]
		*packet = groPacket{frame: frame, length: len(b) - offset}
		var key groFlowKey
		if !packet.parse(&key, gro) {
			continue
		}
		head := w.flows[key]
		for target := head; target != nil; target = target.previous {
			mode := target.canMerge(packet, key.protocol)
			if mode == coalesceUnavailable || !target.checksumValid(&key) {
				continue
			}
			if packet.checksumValid(&key) {
				target.merge(packet, mode)
			}
			break
		}
		if packet.length != 0 {
			if key.protocol == unix.IPPROTO_TCP {
				if packet.invalidChecksum {
					continue
				}
				packet.previous = head
			}
			w.flows[key] = packet
		}
	}
}

func (p *groPacket) prepareGSO() error {
	hdr := virtioNetHdr{
		flags:     unix.VIRTIO_NET_HDR_F_NEEDS_CSUM,
		hdrLen:    uint16(p.iphLen + p.transportLen),
		gsoSize:   p.gsoSize,
		csumStart: uint16(p.iphLen),
	}
	pkt := p.frame[virtioNetHdrLen:]
	transportSize := uint16(p.length - int(p.iphLen))
	var src, dst []byte
	var protocol tcpip.TransportProtocolNumber
	if p.iphLen == header.IPv6MinimumSize {
		ip := header.IPv6(pkt)
		ip.SetPayloadLength(transportSize)
		src, dst = ip.SourceAddressSlice(), ip.DestinationAddressSlice()
		protocol = ip.TransportProtocol()
		hdr.gsoType = unix.VIRTIO_NET_HDR_GSO_TCPV6
	} else {
		ip := header.IPv4(pkt)
		ip.SetTotalLength(uint16(p.length))
		ip.SetChecksum(^ip.CalculateChecksum())
		src, dst = ip.SourceAddressSlice(), ip.DestinationAddressSlice()
		protocol = ip.TransportProtocol()
		hdr.gsoType = unix.VIRTIO_NET_HDR_GSO_TCPV4
	}
	if protocol == unix.IPPROTO_UDP {
		hdr.gsoType = unix.VIRTIO_NET_HDR_GSO_UDP_L4
		hdr.csumOffset = 6
		header.UDP(pkt[p.iphLen:]).SetLength(transportSize)
	} else {
		if p.pshSet {
			pkt[p.iphLen+tcpFlagsOffset] |= tcpFlagPSH
		}
		hdr.csumOffset = header.TCPChecksumOffset
	}
	psum := header.PseudoHeaderChecksum(protocol, src, dst, transportSize)
	binary.BigEndian.PutUint16(pkt[hdr.csumStart+hdr.csumOffset:], psum)
	return hdr.encode(p.frame)
}
