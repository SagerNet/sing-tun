package tun

import (
	"net/netip"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

const (
	goTransmitBackoffMin    = 250 * time.Microsecond
	goTransmitBackoffMax    = time.Millisecond
	goTransmitBackoffBudget = 3 * time.Millisecond
)

var errGoFrameDropped = E.New("go: frame dropped")

type goFrame struct {
	buffer *buf.Buffer
	meta   ForwardFrameMeta
}

type goSocketEvent struct {
	token    uint32
	readable bool
	writable bool
	hangup   bool
}

const (
	goInterestRead uint8 = 1 << iota
	goInterestWrite
	goInterestHangup
)

var errGoQueueUnavailable = E.New("go: tun queue unavailable")

type goPlatformIO interface {
	start() error
	wait(timeout time.Duration, events []goSocketEvent) (tunReadable bool, count int, err error)
	setDeviceReadEnabled(enabled bool) error
	registerSocket(socket *goSocket, token uint32, interest uint8) error
	updateSocket(socket *goSocket, interest uint8) error
	unregisterSocket(socket *goSocket)
	readBurst(frames []goFrame, options N.ReadWaitOptions) (count int, drained bool, err error)
	writeFrame(frame [][]byte, meta ForwardFrameMeta) error
	writePacket(packet []byte, meta ForwardFrameMeta) error
	writeDatagram(packet []byte, meta ForwardFrameMeta) error
	writeData(frame [][]byte, meta ForwardFrameMeta, owner *GoConn, segmentEnd uint64) error
	writePacketBatch(frames []goUDPFrame) error
	transmitBacklogBelowBatch(conn *GoConn) bool
	releaseReadBuffers()
	flush()
	mtu() int
	pathMTU(destination netip.Addr) int
	supportsSockets() bool
	transmitPrefix() int
	transmitChecksumOffload() bool
	transmitSegmentOffload() bool
	armTransmitWritable(conn *GoConn) (*goBlockedWriters, error)
	takeTransmitWritable(writable []*goBlockedWriters) []*goBlockedWriters
	wake()
	close() error
}

func (s *Go) writeDeviceDatagram(platformIO goPlatformIO, packet []byte, meta ForwardFrameMeta) error {
	if len(packet) <= s.mtu {
		return platformIO.writePacket(packet, meta)
	}
	meta.completeChecksum(packet)
	fragments, ok := goFragmentPacket(&s.fragmentIdentification, packet, s.mtu)
	if !ok {
		return errGoFrameDropped
	}
	var writeErr error
	for _, fragment := range fragments {
		writeErr = E.Errors(writeErr, goIgnoreDropped(platformIO.writePacket(fragment, ForwardFrameMeta{})))
	}
	return writeErr
}

type goWriteback struct {
	platformIO goPlatformIO
}

func (w *goWriteback) PathMTU(destination netip.Addr) uint32 {
	return uint32(w.platformIO.pathMTU(destination))
}

func (w *goWriteback) ReturnHeadroom() int {
	return w.platformIO.transmitPrefix()
}

func (w *goWriteback) WriteReturnPackets(packets [][]byte) error {
	prefix := w.platformIO.transmitPrefix()
	var writeErr error
	for _, packet := range packets {
		writeErr = E.Errors(writeErr, goIgnoreDropped(w.platformIO.writeDatagram(packet[prefix:], ForwardFrameMeta{forwarded: true})))
	}
	return writeErr
}

func goFrameMeta(options GSOOptions) ForwardFrameMeta {
	meta := ForwardFrameMeta{
		needsChecksum:  options.NeedsCsum,
		checksumStart:  options.CsumStart,
		checksumOffset: options.CsumOffset,
	}
	switch options.GSOType {
	case GSOTCPv4:
		meta.gsoType = goGSOTypeIPv4
	case GSOTCPv6:
		meta.gsoType = goGSOTypeIPv6
	case GSOUDPL4:
		meta.gsoType = goUDPGSOType
	default:
		return meta
	}
	meta.gsoSize = options.GSOSize
	return meta
}

func (m *ForwardFrameMeta) segmentHeaderLength(headers []byte) uint16 {
	switch m.gsoType {
	case goGSONone:
		return 0
	case goUDPGSOType:
		return m.checksumStart + header.UDPMinimumSize
	default:
		return m.checksumStart + uint16(header.TCP(headers[m.checksumStart:]).DataOffset())
	}
}

func goIgnoreDropped(err error) error {
	if err == errGoFrameDropped {
		return nil
	}
	return err
}
