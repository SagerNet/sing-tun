package tun

import (
	"encoding/binary"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/netlink"
	"github.com/sagernet/netlink/nl"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestIsNetworkUpdateMainTableOnly(t *testing.T) {
	require.True(t, isNetworkUpdate(buildNetlinkMessage(unix.RTM_NEWLINK, nil)))
	require.True(t, isNetworkUpdate(buildRouteNetlinkMessage(unix.RT_TABLE_MAIN, 0, nil)))
	require.False(t, isNetworkUpdate(buildRouteNetlinkMessage(200, 0, nil)))
	require.False(t, isNetworkUpdate(buildRouteNetlinkMessage(unix.RT_TABLE_UNSPEC, 0, []syscall.NetlinkRouteAttr{{
		Attr:  syscall.RtAttr{Type: unix.RTA_TABLE},
		Value: binary.NativeEndian.AppendUint32(nil, 21000),
	}})))
	require.False(t, isNetworkUpdate(buildRouteNetlinkMessage(unix.RT_TABLE_MAIN, 24, []syscall.NetlinkRouteAttr{
		{Attr: syscall.RtAttr{Type: unix.RTA_OIF}, Value: binary.NativeEndian.AppendUint32(nil, 2)},
		{Attr: syscall.RtAttr{Type: unix.RTA_GATEWAY}, Value: []byte{192, 0, 2, 1}},
	})))
	require.True(t, isNetworkUpdate(buildRouteNetlinkMessage(unix.RT_TABLE_MAIN, 24, []syscall.NetlinkRouteAttr{
		{Attr: syscall.RtAttr{Type: unix.RTA_OIF}, Value: binary.NativeEndian.AppendUint32(nil, 2)},
	})))
}

func TestNetworkUpdateMonitorReceiveOverrun(t *testing.T) {
	if os.Getuid() != 0 {
		t.SkipNow()
	}
	monitor, err := NewNetworkUpdateMonitor(logger.NOP())
	require.NoError(t, err)
	updates := make(chan struct{}, 1)
	monitor.RegisterCallback(func() {
		select {
		case updates <- struct{}{}:
		default:
		}
	})
	require.NoError(t, monitor.Start())
	defer monitor.Close()

	rawConn, err := monitor.(*networkUpdateMonitor).socket.SyscallConn()
	require.NoError(t, err)
	var (
		socketInode uint64
		controlErr  error
	)
	err = rawConn.Control(func(descriptor uintptr) {
		controlErr = unix.SetsockoptInt(int(descriptor), unix.SOL_SOCKET, unix.SO_RCVBUF, 0)
		if controlErr != nil {
			return
		}
		var stat unix.Stat_t
		controlErr = unix.Fstat(int(descriptor), &stat)
		socketInode = stat.Ino
	})
	require.NoError(t, err)
	require.NoError(t, controlErr)

	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "tunmon" + strconv.Itoa(os.Getpid())}}
	require.NoError(t, netlink.LinkAdd(link))
	defer netlink.LinkDel(link)
	require.NoError(t, netlink.LinkSetUp(link))
	for i := range 4096 {
		err = netlink.RouteAdd(&netlink.Route{
			LinkIndex: link.Index,
			Scope:     netlink.SCOPE_LINK,
			Dst:       &net.IPNet{IP: net.IPv4(10, byte(i>>8), byte(i), 0), Mask: net.CIDRMask(24, 32)},
			Table:     179,
		})
		require.NoError(t, err)
	}
	require.Greater(t, netlinkSocketDrops(t, socketInode), 0)

drain:
	for {
		select {
		case <-updates:
		case <-time.After(1500 * time.Millisecond):
			break drain
		}
	}
	var usageBefore, usageAfter unix.Rusage
	require.NoError(t, unix.Getrusage(unix.RUSAGE_SELF, &usageBefore))
	time.Sleep(2 * time.Second)
	require.NoError(t, unix.Getrusage(unix.RUSAGE_SELF, &usageAfter))
	cpuTime := time.Duration(usageAfter.Utime.Nano()+usageAfter.Stime.Nano()) -
		time.Duration(usageBefore.Utime.Nano()+usageBefore.Stime.Nano())
	require.Less(t, cpuTime, 200*time.Millisecond)

	require.NoError(t, netlink.LinkSetDown(link))
	select {
	case <-updates:
	case <-time.After(3 * time.Second):
		t.Fatal("no update after link change")
	}
}

func buildRouteNetlinkMessage(table uint8, dstLen uint8, attributes []syscall.NetlinkRouteAttr) []byte {
	routeMessage := nl.NewRtMsg()
	routeMessage.Family = unix.AF_INET
	routeMessage.Table = table
	routeMessage.Dst_len = dstLen
	routeMessage.Type = unix.RTN_UNICAST
	payload := routeMessage.Serialize()
	for _, attribute := range attributes {
		payload = append(payload, serializeNetlinkRouteAttr(attribute)...)
	}
	return buildNetlinkMessage(unix.RTM_NEWROUTE, payload)
}

func buildNetlinkMessage(messageType uint16, payload []byte) []byte {
	length := unix.NLMSG_HDRLEN + len(payload)
	aligned := (length + unix.NLMSG_ALIGNTO - 1) & ^(unix.NLMSG_ALIGNTO - 1)
	buffer := make([]byte, aligned)
	binary.NativeEndian.PutUint32(buffer[0:4], uint32(length))
	binary.NativeEndian.PutUint16(buffer[4:6], messageType)
	copy(buffer[unix.NLMSG_HDRLEN:], payload)
	return buffer
}

func serializeNetlinkRouteAttr(attribute syscall.NetlinkRouteAttr) []byte {
	return nl.NewRtAttr(int(attribute.Attr.Type), attribute.Value).Serialize()
}

func netlinkSocketDrops(t *testing.T, inode uint64) int {
	content, err := os.ReadFile("/proc/net/netlink")
	require.NoError(t, err)
	for _, line := range strings.Split(string(content), "\n")[1:] {
		fields := strings.Fields(line)
		if len(fields) < 10 || fields[9] != strconv.FormatUint(inode, 10) {
			continue
		}
		var drops int
		drops, err = strconv.Atoi(fields[8])
		require.NoError(t, err)
		return drops
	}
	t.Fatal("netlink socket not found in /proc/net/netlink")
	return 0
}
