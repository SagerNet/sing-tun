package ping

import (
	"context"
	"net"
	"net/netip"
	"syscall"

	"github.com/sagernet/sing/common/control"

	"golang.org/x/sys/windows"
)

func listenPacket(privileged bool, controlFunc control.Func, destination netip.Addr) (net.PacketConn, error) {
	var listenConfig net.ListenConfig
	listenConfig.Control = controlFunc
	if destination.Is6() {
		listenConfig.Control = control.Append(listenConfig.Control, func(network, address string, conn syscall.RawConn) error {
			return control.Raw(conn, func(fd uintptr) error {
				err := windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, IPV6_HOPLIMIT, 1)
				if err != nil {
					return err
				}
				return windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, IPV6_RECVTCLASS, 1)
			})
		})
	}
	network := "ip4:icmp"
	bindAddress := "0.0.0.0"
	if destination.Is6() {
		network = "ip6:ipv6-icmp"
		bindAddress = "::"
	}
	return listenConfig.ListenPacket(context.Background(), network, bindAddress)
}
