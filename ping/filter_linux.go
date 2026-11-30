//go:build linux

package ping

import (
	"net"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

func setICMPFilter(packetConn net.PacketConn, isIPv6 bool) error {
	if !isIPv6 {
		var filter ipv4.ICMPFilter
		filter.SetAll(true)
		filter.Accept(ipv4.ICMPTypeEchoReply)
		filter.Accept(ipv4.ICMPTypeDestinationUnreachable)
		filter.Accept(ipv4.ICMPTypeTimeExceeded)
		return ipv4.NewPacketConn(packetConn).SetICMPFilter(&filter)
	}
	var filter ipv6.ICMPFilter
	filter.SetAll(true)
	filter.Accept(ipv6.ICMPTypeEchoReply)
	filter.Accept(ipv6.ICMPTypeDestinationUnreachable)
	filter.Accept(ipv6.ICMPTypeTimeExceeded)
	return ipv6.NewPacketConn(packetConn).SetICMPFilter(&filter)
}
