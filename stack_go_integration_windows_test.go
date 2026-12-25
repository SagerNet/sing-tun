package tun

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/sagernet/sing-tun/internal/winipcfg"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/rw"

	"golang.org/x/sys/windows"
)

const (
	kernelConnectionRefused = windows.WSAECONNREFUSED
	kernelConnectionReset   = windows.WSAECONNRESET
)

func TestMain(m *testing.M) {
	architecture := runtime.GOARCH
	if architecture == "386" {
		architecture = "x86"
	}
	executable := common.Must1(os.Executable())
	dllPath := filepath.Join(filepath.Dir(executable), "wintun.dll")
	if !rw.IsFile(dllPath) {
		common.Must(rw.CopyFile(filepath.Join("internal", "wintun", architecture, "wintun.dll"), dllPath))
	}
	os.Exit(m.Run())
}

func kernelSetSocketBuffers(descriptor uintptr, size int) error {
	return E.Errors(
		windows.SetsockoptInt(windows.Handle(descriptor), windows.SOL_SOCKET, windows.SO_RCVBUF, size),
		windows.SetsockoptInt(windows.Handle(descriptor), windows.SOL_SOCKET, windows.SO_SNDBUF, size),
	)
}

func configureKernelInterface(t *testing.T, device Tun, options Options) {
	t.Helper()
	luid := winipcfg.LUID(device.(*NativeTun).adapter.LUID())
	for _, family := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		addresses := options.Inet4Address
		if family == windows.AF_INET6 {
			addresses = options.Inet6Address
		}
		err := luid.SetIPAddressesForFamily(family, addresses)
		if err != nil {
			t.Fatal(err)
		}
		row, err := luid.IPInterface(family)
		if err != nil {
			t.Fatal(err)
		}
		row.NLMTU = options.MTU
		row.DadTransmits = 0
		row.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
		err = row.Set()
		if err != nil {
			t.Fatal(err)
		}
	}
}
