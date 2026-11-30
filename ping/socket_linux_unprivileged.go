package ping

import (
	"context"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/pipe"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

type unprivilegedSocket struct {
	conn        *net.UDPConn
	writeAccess sync.Mutex
	lastTTL     int
}

type UnprivilegedConn struct {
	ctx           context.Context
	cancel        context.CancelFunc
	controlFunc   control.Func
	destination   netip.Addr
	idleTimeout   time.Duration
	receiveChan   chan *unprivilegedResponse
	readDeadline  pipe.Deadline
	mappingAccess sync.Mutex
	mapping       map[uint16]*unprivilegedSocket
}

type unprivilegedResponse struct {
	Buffer *buf.Buffer
	Cmsg   *buf.Buffer
	Addr   netip.Addr
}

func newUnprivilegedConn(ctx context.Context, controlFunc control.Func, destination netip.Addr, idleTimeout time.Duration) (*UnprivilegedConn, error) {
	unspecAddr := netip.IPv4Unspecified()
	if destination.Is6() {
		unspecAddr = netip.IPv6Unspecified()
	}
	conn, err := listenPacket(false, controlFunc, unspecAddr)
	if err != nil {
		return nil, err
	}
	_ = conn.Close()
	ctx, cancel := context.WithCancel(ctx)
	return &UnprivilegedConn{
		ctx:          ctx,
		cancel:       cancel,
		controlFunc:  controlFunc,
		destination:  destination,
		idleTimeout:  idleTimeout,
		receiveChan:  make(chan *unprivilegedResponse),
		readDeadline: pipe.MakeDeadline(),
		mapping:      make(map[uint16]*unprivilegedSocket),
	}, nil
}

func (c *UnprivilegedConn) Read(b []byte) (n int, err error) {
	select {
	case packet := <-c.receiveChan:
		n = copy(b, packet.Buffer.Bytes())
		packet.Buffer.Release()
		packet.Cmsg.Release()
		return
	case <-c.readDeadline.Wait():
		return 0, os.ErrDeadlineExceeded
	case <-c.ctx.Done():
		return 0, os.ErrClosed
	}
}

func (c *UnprivilegedConn) ReadMsg(b []byte, oob []byte) (n, oobn int, addr netip.Addr, err error) {
	select {
	case packet := <-c.receiveChan:
		n = copy(b, packet.Buffer.Bytes())
		oobn = copy(oob, packet.Cmsg.Bytes())
		addr = packet.Addr
		packet.Buffer.Release()
		packet.Cmsg.Release()
		return
	case <-c.readDeadline.Wait():
		return 0, 0, netip.Addr{}, os.ErrDeadlineExceeded
	case <-c.ctx.Done():
		return 0, 0, netip.Addr{}, os.ErrClosed
	}
}

func (c *UnprivilegedConn) Write(b []byte) (n int, err error) {
	return c.WriteTo(b, c.destination, -1)
}

func (c *UnprivilegedConn) WriteTo(b []byte, destination netip.Addr, ttl int) (n int, err error) {
	var identifier uint16
	if !c.destination.Is6() {
		identifier = header.ICMPv4(b).Ident()
	} else {
		identifier = header.ICMPv6(b).Ident()
	}

	c.mappingAccess.Lock()
	if err = c.ctx.Err(); err != nil {
		c.mappingAccess.Unlock()
		return 0, err
	}
	sock, loaded := c.mapping[identifier]
	if !loaded {
		unspecAddr := netip.IPv4Unspecified()
		if c.destination.Is6() {
			unspecAddr = netip.IPv6Unspecified()
		}
		var packetConn net.PacketConn
		packetConn, err = listenPacket(false, c.controlFunc, unspecAddr)
		if err != nil {
			c.mappingAccess.Unlock()
			return 0, err
		}
		sock = &unprivilegedSocket{
			conn:    packetConn.(*net.UDPConn),
			lastTTL: -1,
		}
		c.mapping[identifier] = sock
		go c.fetchResponse(sock, identifier)
	}
	c.mappingAccess.Unlock()

	sock.writeAccess.Lock()
	if ttl >= 0 && ttl != sock.lastTTL {
		if !c.destination.Is6() {
			err = ipv4.NewPacketConn(sock.conn).SetTTL(ttl)
		} else {
			err = ipv6.NewPacketConn(sock.conn).SetHopLimit(ttl)
		}
		if err != nil {
			sock.writeAccess.Unlock()
			return 0, err
		}
		sock.lastTTL = ttl
	}
	if !c.destination.Is6() {
		destination = destination.Unmap()
	}
	n, err = sock.conn.WriteToUDPAddrPort(b, netip.AddrPortFrom(destination, 0))
	sock.writeAccess.Unlock()
	if err != nil && (E.IsClosed(err) || c.ctx.Err() != nil) {
		c.removeConn(sock, identifier)
	}
	return n, err
}

func (c *UnprivilegedConn) fetchResponse(sock *unprivilegedSocket, identifier uint16) {
	defer c.removeConn(sock, identifier)
	for {
		if c.idleTimeout > 0 {
			err := sock.conn.SetReadDeadline(time.Now().Add(c.idleTimeout))
			if err != nil {
				return
			}
		}
		buffer := buf.NewSize(maxICMPPacketSize)
		cmsgBuffer := buf.NewSize(1024)
		n, oobN, _, addr, err := sock.conn.ReadMsgUDPAddrPort(buffer.FreeBytes(), cmsgBuffer.FreeBytes())
		if err != nil {
			buffer.Release()
			cmsgBuffer.Release()
			return
		}
		buffer.Truncate(n)
		cmsgBuffer.Truncate(oobN)
		if n >= header.ICMPv4MinimumSize {
			if !c.destination.Is6() {
				icmpHdr := header.ICMPv4(buffer.Bytes())
				icmpHdr.SetIdent(identifier)
				icmpHdr.SetChecksum(header.ICMPv4Checksum(icmpHdr, 0))
			} else {
				icmpHdr := header.ICMPv6(buffer.Bytes())
				icmpHdr.SetIdent(identifier)
			}
		}
		select {
		case c.receiveChan <- &unprivilegedResponse{
			Buffer: buffer,
			Cmsg:   cmsgBuffer,
			Addr:   addr.Addr(),
		}:
		case <-c.ctx.Done():
			buffer.Release()
			cmsgBuffer.Release()
			return
		}
	}
}

func (c *UnprivilegedConn) removeConn(sock *unprivilegedSocket, identifier uint16) {
	c.mappingAccess.Lock()
	mappedSock, loaded := c.mapping[identifier]
	if loaded && mappedSock == sock {
		delete(c.mapping, identifier)
	}
	c.mappingAccess.Unlock()
	_ = sock.conn.Close()
}

func (c *UnprivilegedConn) Close() error {
	c.mappingAccess.Lock()
	defer c.mappingAccess.Unlock()
	c.cancel()
	for _, sock := range c.mapping {
		_ = sock.conn.Close()
	}
	clear(c.mapping)
	return nil
}

func (c *UnprivilegedConn) LocalAddr() net.Addr {
	return M.Socksaddr{}
}

func (c *UnprivilegedConn) RemoteAddr() net.Addr {
	return M.SocksaddrFrom(c.destination, 0).UDPAddr()
}

func (c *UnprivilegedConn) SetDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *UnprivilegedConn) SetReadDeadline(t time.Time) error {
	c.readDeadline.Set(t)
	return nil
}

func (c *UnprivilegedConn) SetWriteDeadline(t time.Time) error {
	return os.ErrInvalid
}
