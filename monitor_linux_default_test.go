//go:build linux && !android

package tun

import (
	"os"
	"testing"

	"github.com/sagernet/netlink"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestListMainTableRoutesDefault(t *testing.T) {
	if os.Getuid() != 0 {
		t.SkipNow()
	}
	var (
		strictLink int
		legacyLink int
	)
	require.NoError(t, listMainTableRoutes(func(route netlink.Route) bool {
		if route.Dst != nil || route.Type != unix.RTN_UNICAST {
			return true
		}
		strictLink = route.LinkIndex
		return false
	}))
	require.NoError(t, dumpMainTableRoutes(&netlink.Route{Table: unix.RT_TABLE_MAIN}, func(route netlink.Route) bool {
		if route.Dst != nil || route.Type != unix.RTN_UNICAST {
			return true
		}
		legacyLink = route.LinkIndex
		return false
	}))
	require.Equal(t, legacyLink, strictLink)

	var dumped int
	require.NoError(t, listMainTableRoutes(func(route netlink.Route) bool {
		require.Equal(t, unix.RT_TABLE_MAIN, route.Table)
		require.True(t, route.Family == unix.AF_INET || route.Family == unix.AF_INET6)
		dumped++
		return true
	}))
	require.NotZero(t, dumped)
}
