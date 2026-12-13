//go:build with_gvisor

package tun

import (
	"context"
	"net/netip"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type GVisorUser struct {
	UserHandler
	Name    string
	Context context.Context
}

func (u *GVisorUser) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) FlowVerdict {
	return u.JudgeFlowWithUser(u.Name, network, source, destination, firstPacket)
}

func (u *GVisorUser) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	u.NewDNSPacketWithUser(u.Name, payload, source, destination, writer)
}
