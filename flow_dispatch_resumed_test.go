package tun

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func encodeIPv4TCPPacket(src, dst netip.AddrPort, flags header.TCPFlags, seq, ack uint32, ident uint16) []byte {
	const total = header.IPv4MinimumSize + header.TCPMinimumSize
	packet := make([]byte, total)
	pseudoSum := goEncodeNetworkHeader(packet, 4, header.TCPProtocolNumber, src.Addr(), dst.Addr(), header.TCPMinimumSize, ident)
	tcpHdr := header.TCP(packet[header.IPv4MinimumSize:])
	tcpHdr.Encode(&header.TCPFields{SrcPort: src.Port(), DstPort: dst.Port(), SeqNum: seq, AckNum: ack, DataOffset: header.TCPMinimumSize, Flags: flags, WindowSize: 65535})
	tcpHdr.SetChecksum(0)
	sum := checksum.Checksum(tcpHdr, pseudoSum)
	tcpHdr.SetChecksum(^sum)
	return packet
}

type goResumeLoopTestHandler struct {
	Handler
	entered    chan struct{}
	release    chan struct{}
	connected  chan struct{}
	judgeCalls atomic.Int32
	connCalls  atomic.Int32
}

func (h *goResumeLoopTestHandler) JudgeFlow(uint8, netip.AddrPort, netip.AddrPort, []byte) FlowVerdict {
	if h.judgeCalls.Add(1) == 1 {
		close(h.entered)
		select {
		case <-h.release:
		case <-time.After(2 * time.Second):
		}
	}
	return FlowVerdict{Action: ActionAccept}
}

func (h *goResumeLoopTestHandler) NewConnectionEx(_ context.Context, conn net.Conn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	if h.connCalls.Add(1) == 1 {
		close(h.connected)
	}
	_ = conn.Close()
}

func TestGoStackResumeJudgedNoLoopOnSynAndNonSyn(t *testing.T) {
	device := NewMemoryTun(MemoryTunOptions{MTU: 1500})
	t.Cleanup(func() { _ = device.Close() })
	handler := &goResumeLoopTestHandler{entered: make(chan struct{}), release: make(chan struct{}), connected: make(chan struct{})}
	stack, err := NewGo(StackOptions{Context: context.Background(), Tun: device, TunOptions: Options{MTU: 1500}, Handler: handler, Logger: logger.NOP(), UDPTimeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if err = stack.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stack.Close() })
	src := netip.MustParseAddrPort("198.18.0.2:41234")
	dst := netip.MustParseAddrPort("203.0.113.1:443")
	if _, err = device.Write(encodeIPv4TCPPacket(src, dst, header.TCPFlagSyn, 1000, 0, 1)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-handler.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("judge never entered")
	}
	if _, err = device.Write(encodeIPv4TCPPacket(src, dst, header.TCPFlagAck, 1001, 1, 2)); err != nil {
		t.Fatal(err)
	}
	held := 0
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		held = 0
		for _, engine := range stack.engines {
			stage := engine.dispatchStage
			stage.access.Lock()
			held += stage.held
			stage.access.Unlock()
		}
		if held >= 2 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if held < 2 {
		t.Fatalf("expected 2 held packets in ForwardStage before release, got %d", held)
	}
	close(handler.release)
	select {
	case <-handler.connected:
	case <-time.After(2 * time.Second):
		t.Fatal("connection never delivered")
	}
	time.Sleep(150 * time.Millisecond)
	if calls := handler.judgeCalls.Load(); calls != 1 {
		t.Fatalf("expected 1 JudgeFlow call, got %d", calls)
	}
	if calls := handler.connCalls.Load(); calls != 1 {
		t.Fatalf("expected 1 NewConnectionEx call, got %d", calls)
	}
}