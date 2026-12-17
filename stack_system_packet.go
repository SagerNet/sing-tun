package tun

import (
	"net/netip"
	"syscall"

	"github.com/sagernet/sing-tun/gtcpip/header"
)

func PacketIPVersion(packet []byte) int {
	return header.IPVersion(packet)
}

func PacketFillHeader(packet []byte, ipVersion int) {
	if PacketOffset > 0 {
		clear(packet[:3])
		switch ipVersion {
		case header.IPv4Version:
			packet[3] = syscall.AF_INET
		case header.IPv6Version:
			packet[3] = syscall.AF_INET6
		}
	}
}

func PacketDestination(packet []byte) netip.Addr {
	_, destination := header.IPAddresses(packet)
	return destination
}
