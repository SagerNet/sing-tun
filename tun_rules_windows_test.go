package tun

import (
	"net/netip"
	"testing"
)

func TestBuildAutoRouteRangesAvoidsDefaultRouteOnWindows(t *testing.T) {
	options := Options{
		AutoRoute:    true,
		Inet4Address: []netip.Prefix{netip.MustParsePrefix("172.18.0.1/30")},
		Inet6Address: []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/126")},
	}
	routeRanges, err := options.BuildAutoRouteRanges(false)
	if err != nil {
		t.Fatal(err)
	}
	for _, prefix := range routeRanges {
		if prefix.Bits() == 0 {
			t.Fatalf("default route %s ties with physical interfaces that also use metric 0", prefix)
		}
	}
	for _, want := range []string{"128.0.0.0/1", "1.0.0.0/8", "8000::/1", "100::/8"} {
		found := false
		for _, prefix := range routeRanges {
			if prefix == netip.MustParsePrefix(want) {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing %s in %v", want, routeRanges)
		}
	}
}
