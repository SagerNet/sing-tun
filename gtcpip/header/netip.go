package header

import "net/netip"

func IPAddresses(packet []byte) (netip.Addr, netip.Addr) {
	switch IPVersion(packet) {
	case IPv4Version:
		if len(packet) >= IPv4MinimumSize {
			ip := IPv4(packet)
			return ip.SourceAddr(), ip.DestinationAddr()
		}
	case IPv6Version:
		if len(packet) >= IPv6MinimumSize {
			ip := IPv6(packet)
			return ip.SourceAddr(), ip.DestinationAddr()
		}
	}
	return netip.Addr{}, netip.Addr{}
}

func LinkLocalAddrWithIID(iid [IIDSize]byte) netip.Addr {
	address := IPv6LinkLocalPrefix.Address.As16()
	copy(address[IIDOffsetInIPv6Address:], iid[:])
	return netip.AddrFrom16(address)
}

func (b IPv4) SourceAddr() netip.Addr {
	return netip.AddrFrom4([4]byte(b[srcAddr : srcAddr+IPv4AddressSize]))
}

func (b IPv4) DestinationAddr() netip.Addr {
	return netip.AddrFrom4([4]byte(b[dstAddr : dstAddr+IPv4AddressSize]))
}

func (b IPv4) SetSourceAddr(addr netip.Addr) {
	copy(b[srcAddr:srcAddr+IPv4AddressSize], addr.AsSlice())
}

func (b IPv4) SetDestinationAddr(addr netip.Addr) {
	copy(b[dstAddr:dstAddr+IPv4AddressSize], addr.AsSlice())
}

func (b IPv6) SourceAddr() netip.Addr {
	return netip.AddrFrom16([16]byte(b[v6SrcAddr:][:IPv6AddressSize]))
}

func (b IPv6) DestinationAddr() netip.Addr {
	return netip.AddrFrom16([16]byte(b[v6DstAddr:][:IPv6AddressSize]))
}

func (b IPv6) SetSourceAddr(addr netip.Addr) {
	copy(b[v6SrcAddr:][:IPv6AddressSize], addr.AsSlice())
}

func (b IPv6) SetDestinationAddr(addr netip.Addr) {
	copy(b[v6DstAddr:][:IPv6AddressSize], addr.AsSlice())
}

func (b NDPNeighborSolicit) TargetAddr() netip.Addr {
	return netip.AddrFrom16(b.TargetAddress().As16())
}

func (b NDPNeighborAdvert) SetTargetAddr(addr netip.Addr) {
	copy(b[ndpNATargetAddressOffset:][:IPv6AddressSize], addr.AsSlice())
}

func (o NDPPrefixInformation) NetipPrefix() netip.Prefix {
	return netip.PrefixFrom(netip.AddrFrom16(o.Prefix().As16()), int(o.PrefixLength())).Masked()
}

func (o NDPRouteInformation) NetipPrefix() netip.Prefix {
	var addr [IPv6AddressSize]byte
	copy(addr[:], o[ndpRouteInformationRoutePrefixIdx:])
	return netip.PrefixFrom(netip.AddrFrom16(addr), int(o.PrefixLength())).Masked()
}
