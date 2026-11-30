//go:build !linux

package ping

import "net"

func setICMPFilter(packetConn net.PacketConn, isIPv6 bool) error {
	return nil
}
