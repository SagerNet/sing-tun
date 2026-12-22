package tun

import (
	"crypto/md5"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/sagernet/sing-tun/internal/winipcfg"
	"github.com/sagernet/sing-tun/internal/winsys"
	"github.com/sagernet/sing-tun/internal/wintun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/windnsapi"
	"github.com/sagernet/sing/common/x/list"

	"golang.org/x/sys/windows"
)

var (
	TunnelType              = "sing-tun"
	ipv6AllRoutersMulticast = winsys.FWP_BYTE_ARRAY16{ByteArray16: [16]uint8{0xff, 0x02, 15: 0x02}}
)

type NativeTun struct {
	adapter     *wintun.Adapter
	options     Options
	session     wintun.Session
	readWait    windows.Handle
	rate        rateJuggler
	running     sync.WaitGroup
	closeOnce   sync.Once
	close       atomic.Int32
	fwpmSession uintptr

	routes                   []winipcfg.RouteData
	skippedRoutes            []netip.Prefix
	routeAccess              sync.Mutex
	networkCallback          *list.Element[NetworkUpdateCallback]
	routeFamilies            []winipcfg.AddressFamily
	interfaceAccess          sync.Mutex
	forwardingWarned         []interfaceFamily
	interfaceChangeListener  *winipcfg.InterfaceChangeCallback
	defaultInterfaceListener *list.Element[DefaultInterfaceUpdateCallback]
}

func New(options Options) (WinTun, error) {
	if options.FileDescriptor != 0 {
		return nil, os.ErrInvalid
	}
	adapter, err := wintun.CreateAdapter(options.Name, TunnelType, generateGUIDByDeviceName(options.Name))
	if err != nil {
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		createErr := err
		adapter, err = wintun.OpenAdapter(options.Name)
		if err != nil {
			return nil, E.Errors(E.Cause(createErr, "create adapter"), E.Cause(err, "open existing adapter"))
		}
	}
	nativeTun := &NativeTun{
		adapter: adapter,
		options: options,
	}
	session, err := adapter.StartSession(0x800000)
	if err != nil {
		return nil, err
	}
	nativeTun.session = session
	nativeTun.readWait = session.ReadWaitEvent()
	err = nativeTun.configure(nil)
	if err != nil {
		session.End()
		adapter.Close()
		return nil, err
	}
	return nativeTun, nil
}

func (t *NativeTun) configure(previous *Options) error {
	if t.options.EXP_ExternalConfiguration {
		return nil
	}
	luid := winipcfg.LUID(t.adapter.LUID())
	var old4, old6 []netip.Prefix
	if previous != nil {
		old4, old6 = previous.Inet4Address, previous.Inet6Address
	}
	for _, family := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		old, addresses := old4, t.options.Inet4Address
		if family == windows.AF_INET6 {
			old, addresses = old6, t.options.Inet6Address
		}
		if len(old) == 0 && len(addresses) == 0 {
			continue
		}
		if previous == nil {
			err := luid.SetIPAddressesForFamily(family, addresses)
			if err != nil {
				return E.Cause(err, "set ", addressFamilyName(family), " address")
			}
		} else {
			for _, address := range difference(old, addresses) {
				err := luid.DeleteIPAddress(address)
				if err != nil {
					return E.Cause(err, "delete address ", address)
				}
			}
			for _, address := range difference(addresses, old) {
				err := luid.AddIPAddress(address)
				if err != nil {
					return E.Cause(err, "add address ", address)
				}
			}
		}
		if len(addresses) == 0 {
			if err := luid.FlushDNS(family); err != nil {
				return E.Cause(err, "clear ", addressFamilyName(family), " dns")
			}
			continue
		}
		err := t.configureFamily(luid, family)
		if err != nil {
			return err
		}
	}
	_ = luid.DisableDNSRegistration()
	return nil
}

func (t *NativeTun) configureFamily(luid winipcfg.LUID, family winipcfg.AddressFamily) error {
	var dnsServers []netip.Addr
	var err error
	if t.options.DNSModeOrDefault() != DNSModeDisabled {
		if family == windows.AF_INET {
			dnsServers, err = t.options.Inet4DNSAddress()
		} else {
			dnsServers, err = t.options.Inet6DNSAddress()
		}
		if err != nil {
			return err
		}
	}
	err = luid.SetDNS(family, dnsServers, nil)
	if err != nil {
		return E.Cause(err, "set ", addressFamilyName(family), " dns")
	}
	row, err := luid.IPInterface(family)
	if err != nil {
		return err
	}
	if family == windows.AF_INET {
		row.ForwardingEnabled = true
	}
	row.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
	row.DadTransmits = 0
	row.ManagedAddressConfigurationSupported = false
	row.OtherStatefulConfigurationSupported = false
	row.NLMTU = t.options.MTU
	if t.options.AutoRoute {
		row.DisableDefaultRoutes = false
		row.UseAutomaticMetric = false
		row.Metric = 0
	}
	err = row.Set()
	if err != nil {
		return E.Cause(err, "set ", addressFamilyName(family), " options")
	}
	return nil
}

func (t *NativeTun) Name() (string, error) {
	return t.options.Name, nil
}

func (t *NativeTun) Start() error {
	if t.options.EXP_ExternalConfiguration {
		return nil
	}
	luid := winipcfg.LUID(t.adapter.LUID())
	if t.options.AutoRoute {
		t.options.InterfaceMonitor.RegisterMyInterface(t.options.Name)
		interfaceChangeListener, err := winipcfg.RegisterInterfaceChangeCallback(func(_ winipcfg.MibNotificationType, _ *winipcfg.MibIPInterfaceRow) {
			t.enforceInterfaceOptions(luid)
		})
		if err != nil {
			return E.Cause(err, "register interface change callback")
		}
		t.interfaceChangeListener = interfaceChangeListener
		t.defaultInterfaceListener = t.options.InterfaceMonitor.RegisterCallback(func(_ *control.Interface, _ int) {
			t.enforceInterfaceOptions(luid)
		})
	}
	err := t.setRoutes(luid)
	if err != nil {
		return err
	}
	if t.options.NetworkMonitor != nil {
		t.networkCallback = t.options.NetworkMonitor.RegisterCallback(t.retrySkippedRoutes)
	}
	if t.options.AutoRoute && t.options.StrictRoute {
		major, _, _ := windows.RtlGetNtVersionNumbers()
		if major < 10 {
			if t.options.Logger != nil {
				t.options.Logger.Warn("strict routing is not supported on Windows versions below 10")
			}
			return nil
		}
		var engine uintptr
		session := &winsys.FWPM_SESSION0{Flags: winsys.FWPM_SESSION_FLAG_DYNAMIC}
		err := winsys.FwpmEngineOpen0(nil, winsys.RPC_C_AUTHN_DEFAULT, nil, session, unsafe.Pointer(&engine))
		if err != nil {
			return os.NewSyscallError("FwpmEngineOpen0", err)
		}
		t.fwpmSession = engine

		subLayerKey, err := windows.GenerateGUID()
		if err != nil {
			return os.NewSyscallError("CoCreateGuid", err)
		}

		subLayer := winsys.FWPM_SUBLAYER0{}
		subLayer.SubLayerKey = subLayerKey
		subLayer.DisplayData = winsys.CreateDisplayData(TunnelType, "auto-route rules")
		subLayer.Weight = math.MaxUint16
		err = winsys.FwpmSubLayerAdd0(engine, &subLayer, 0)
		if err != nil {
			return os.NewSyscallError("FwpmSubLayerAdd0", err)
		}

		processAppID, err := winsys.GetCurrentProcessAppID()
		if err != nil {
			return err
		}
		defer winsys.FwpmFreeMemory0(unsafe.Pointer(&processAppID))

		var filterId uint64
		permitCondition := make([]winsys.FWPM_FILTER_CONDITION0, 1)
		permitCondition[0].FieldKey = winsys.FWPM_CONDITION_ALE_APP_ID
		permitCondition[0].MatchType = winsys.FWP_MATCH_EQUAL
		permitCondition[0].ConditionValue.Type = winsys.FWP_BYTE_BLOB_TYPE
		permitCondition[0].ConditionValue.Value = uintptr(unsafe.Pointer(processAppID))

		permitFilter4 := winsys.FWPM_FILTER0{}
		permitFilter4.FilterCondition = &permitCondition[0]
		permitFilter4.NumFilterConditions = 1
		permitFilter4.DisplayData = winsys.CreateDisplayData(TunnelType, "protect ipv4")
		permitFilter4.SubLayerKey = subLayerKey
		permitFilter4.LayerKey = winsys.FWPM_LAYER_ALE_AUTH_CONNECT_V4
		permitFilter4.Action.Type = winsys.FWP_ACTION_PERMIT
		permitFilter4.Weight.Type = winsys.FWP_UINT8
		permitFilter4.Weight.Value = uintptr(13)
		permitFilter4.Flags = winsys.FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT
		err = winsys.FwpmFilterAdd0(engine, &permitFilter4, 0, &filterId)
		if err != nil {
			return os.NewSyscallError("FwpmFilterAdd0", err)
		}

		permitFilter6 := winsys.FWPM_FILTER0{}
		permitFilter6.FilterCondition = &permitCondition[0]
		permitFilter6.NumFilterConditions = 1
		permitFilter6.DisplayData = winsys.CreateDisplayData(TunnelType, "protect ipv6")
		permitFilter6.SubLayerKey = subLayerKey
		permitFilter6.LayerKey = winsys.FWPM_LAYER_ALE_AUTH_CONNECT_V6
		permitFilter6.Action.Type = winsys.FWP_ACTION_PERMIT
		permitFilter6.Weight.Type = winsys.FWP_UINT8
		permitFilter6.Weight.Value = uintptr(13)
		permitFilter6.Flags = winsys.FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT
		err = winsys.FwpmFilterAdd0(engine, &permitFilter6, 0, &filterId)
		if err != nil {
			return os.NewSyscallError("FwpmFilterAdd0", err)
		}

		/*if len(t.options.Inet4Address) == 0 {
			blockFilter := winsys.FWPM_FILTER0{}
			blockFilter.DisplayData = winsys.CreateDisplayData(TunnelType, "block ipv4")
			blockFilter.SubLayerKey = subLayerKey
			blockFilter.LayerKey = winsys.FWPM_LAYER_ALE_AUTH_CONNECT_V4
			blockFilter.Action.Type = winsys.FWP_ACTION_BLOCK
			blockFilter.Weight.Type = winsys.FWP_UINT8
			blockFilter.Weight.Value = uintptr(12)
			err = winsys.FwpmFilterAdd0(engine, &blockFilter, 0, &filterId)
			if err != nil {
				return os.NewSyscallError("FwpmFilterAdd0", err)
			}
		}*/

		if len(t.options.Inet6Address) == 0 {
			ndpCondition := make([]winsys.FWPM_FILTER_CONDITION0, 4)
			ndpCondition[0].FieldKey = winsys.FWPM_CONDITION_IP_PROTOCOL
			ndpCondition[0].MatchType = winsys.FWP_MATCH_EQUAL
			ndpCondition[0].ConditionValue.Type = winsys.FWP_UINT8
			ndpCondition[0].ConditionValue.Value = uintptr(winsys.IPPROTO_ICMPV6)
			ndpCondition[1].FieldKey = winsys.FWPM_CONDITION_ICMP_TYPE
			ndpCondition[1].MatchType = winsys.FWP_MATCH_EQUAL
			ndpCondition[1].ConditionValue.Type = winsys.FWP_UINT16
			ndpCondition[2].FieldKey = winsys.FWPM_CONDITION_ICMP_CODE
			ndpCondition[2].MatchType = winsys.FWP_MATCH_EQUAL
			ndpCondition[2].ConditionValue.Type = winsys.FWP_UINT16
			ndpCondition[2].ConditionValue.Value = 0
			ndpCondition[3].FieldKey = winsys.FWPM_CONDITION_IP_REMOTE_ADDRESS
			ndpCondition[3].MatchType = winsys.FWP_MATCH_EQUAL
			ndpCondition[3].ConditionValue.Type = winsys.FWP_BYTE_ARRAY16_TYPE
			ndpCondition[3].ConditionValue.Value = uintptr(unsafe.Pointer(&ipv6AllRoutersMulticast))
			for _, ndpMessage := range []struct {
				name          string
				icmpType      uint16
				numConditions uint32
			}{
				{"router solicitation", 133, 4},
				{"neighbor solicitation", 135, 3},
				{"neighbor advertisement", 136, 3},
			} {
				ndpCondition[1].ConditionValue.Value = uintptr(ndpMessage.icmpType)
				ndpFilter := winsys.FWPM_FILTER0{}
				ndpFilter.FilterCondition = &ndpCondition[0]
				ndpFilter.NumFilterConditions = ndpMessage.numConditions
				ndpFilter.DisplayData = winsys.CreateDisplayData(TunnelType, "allow ipv6 "+ndpMessage.name)
				ndpFilter.SubLayerKey = subLayerKey
				ndpFilter.LayerKey = winsys.FWPM_LAYER_ALE_AUTH_CONNECT_V6
				ndpFilter.Action.Type = winsys.FWP_ACTION_PERMIT
				ndpFilter.Weight.Type = winsys.FWP_UINT8
				ndpFilter.Weight.Value = uintptr(13)
				err = winsys.FwpmFilterAdd0(engine, &ndpFilter, 0, &filterId)
				if err != nil {
					return os.NewSyscallError("FwpmFilterAdd0", err)
				}
			}

			blockFilter := winsys.FWPM_FILTER0{}
			blockFilter.DisplayData = winsys.CreateDisplayData(TunnelType, "block ipv6")
			blockFilter.SubLayerKey = subLayerKey
			blockFilter.LayerKey = winsys.FWPM_LAYER_ALE_AUTH_CONNECT_V6
			blockFilter.Action.Type = winsys.FWP_ACTION_BLOCK
			blockFilter.Weight.Type = winsys.FWP_UINT8
			blockFilter.Weight.Value = uintptr(12)
			err = winsys.FwpmFilterAdd0(engine, &blockFilter, 0, &filterId)
			if err != nil {
				return os.NewSyscallError("FwpmFilterAdd0", err)
			}
		}

		netInterface, err := net.InterfaceByName(t.options.Name)
		if err != nil {
			return err
		}

		tunCondition := make([]winsys.FWPM_FILTER_CONDITION0, 1)
		tunCondition[0].FieldKey = winsys.FWPM_CONDITION_LOCAL_INTERFACE_INDEX
		tunCondition[0].MatchType = winsys.FWP_MATCH_EQUAL
		tunCondition[0].ConditionValue.Type = winsys.FWP_UINT32
		tunCondition[0].ConditionValue.Value = uintptr(uint32(netInterface.Index))

		if len(t.options.Inet4Address) > 0 {
			tunFilter4 := winsys.FWPM_FILTER0{}
			tunFilter4.FilterCondition = &tunCondition[0]
			tunFilter4.NumFilterConditions = 1
			tunFilter4.DisplayData = winsys.CreateDisplayData(TunnelType, "allow ipv4")
			tunFilter4.SubLayerKey = subLayerKey
			tunFilter4.LayerKey = winsys.FWPM_LAYER_ALE_AUTH_CONNECT_V4
			tunFilter4.Action.Type = winsys.FWP_ACTION_PERMIT
			tunFilter4.Weight.Type = winsys.FWP_UINT8
			tunFilter4.Weight.Value = uintptr(11)
			err = winsys.FwpmFilterAdd0(engine, &tunFilter4, 0, &filterId)
			if err != nil {
				return os.NewSyscallError("FwpmFilterAdd0", err)
			}
		}

		if len(t.options.Inet6Address) > 0 {
			tunFilter6 := winsys.FWPM_FILTER0{}
			tunFilter6.FilterCondition = &tunCondition[0]
			tunFilter6.NumFilterConditions = 1
			tunFilter6.DisplayData = winsys.CreateDisplayData(TunnelType, "allow ipv6")
			tunFilter6.SubLayerKey = subLayerKey
			tunFilter6.LayerKey = winsys.FWPM_LAYER_ALE_AUTH_CONNECT_V6
			tunFilter6.Action.Type = winsys.FWP_ACTION_PERMIT
			tunFilter6.Weight.Type = winsys.FWP_UINT8
			tunFilter6.Weight.Value = uintptr(11)
			err = winsys.FwpmFilterAdd0(engine, &tunFilter6, 0, &filterId)
			if err != nil {
				return os.NewSyscallError("FwpmFilterAdd0", err)
			}
		}

		if t.options.DNSModeOrDefault() == DNSModeHijack {
			blockDNSCondition := make([]winsys.FWPM_FILTER_CONDITION0, 1)
			blockDNSCondition[0].FieldKey = winsys.FWPM_CONDITION_IP_REMOTE_PORT
			blockDNSCondition[0].MatchType = winsys.FWP_MATCH_EQUAL
			blockDNSCondition[0].ConditionValue.Type = winsys.FWP_UINT16
			blockDNSCondition[0].ConditionValue.Value = uintptr(uint16(53))

			blockDNSFilter4 := winsys.FWPM_FILTER0{}
			blockDNSFilter4.FilterCondition = &blockDNSCondition[0]
			blockDNSFilter4.NumFilterConditions = 1
			blockDNSFilter4.DisplayData = winsys.CreateDisplayData(TunnelType, "block ipv4 dns")
			blockDNSFilter4.SubLayerKey = subLayerKey
			blockDNSFilter4.LayerKey = winsys.FWPM_LAYER_ALE_AUTH_CONNECT_V4
			blockDNSFilter4.Action.Type = winsys.FWP_ACTION_BLOCK
			blockDNSFilter4.Weight.Type = winsys.FWP_UINT8
			blockDNSFilter4.Weight.Value = uintptr(10)
			err = winsys.FwpmFilterAdd0(engine, &blockDNSFilter4, 0, &filterId)
			if err != nil {
				return os.NewSyscallError("FwpmFilterAdd0", err)
			}

			blockDNSFilter6 := winsys.FWPM_FILTER0{}
			blockDNSFilter6.FilterCondition = &blockDNSCondition[0]
			blockDNSFilter6.NumFilterConditions = 1
			blockDNSFilter6.DisplayData = winsys.CreateDisplayData(TunnelType, "block ipv6 dns")
			blockDNSFilter6.SubLayerKey = subLayerKey
			blockDNSFilter6.LayerKey = winsys.FWPM_LAYER_ALE_AUTH_CONNECT_V6
			blockDNSFilter6.Action.Type = winsys.FWP_ACTION_BLOCK
			blockDNSFilter6.Weight.Type = winsys.FWP_UINT8
			blockDNSFilter6.Weight.Value = uintptr(10)
			err = winsys.FwpmFilterAdd0(engine, &blockDNSFilter6, 0, &filterId)
			if err != nil {
				return os.NewSyscallError("FwpmFilterAdd0", err)
			}
		}
	}
	return nil
}

func (t *NativeTun) Read(p []byte) (n int, err error) {
	t.running.Add(1)
	defer t.running.Done()
retry:
	if t.close.Load() == 1 {
		return 0, os.ErrClosed
	}
	start := nanotime()
	shouldSpin := t.rate.current.Load() >= spinloopRateThreshold && uint64(start-t.rate.nextStartTime.Load()) <= rateMeasurementGranularity*2
	for {
		if t.close.Load() == 1 {
			return 0, os.ErrClosed
		}
		packet, errno := t.session.ReceivePacket()
		switch errno {
		case 0:
			n = copy(p, packet)
			t.session.ReleaseReceivePacket(packet)
			t.rate.update(uint64(n))
			return
		case windows.ERROR_NO_MORE_ITEMS:
			if !shouldSpin || uint64(nanotime()-start) >= spinloopDuration {
				windows.WaitForSingleObject(t.readWait, windows.INFINITE)
				goto retry
			}
			procyield(1)
			continue
		case windows.ERROR_HANDLE_EOF:
			return 0, os.ErrClosed
		case windows.ERROR_INVALID_DATA:
			return 0, errors.New("send ring corrupt")
		}
		return 0, fmt.Errorf("read failed: %w", errno)
	}
}

func (t *NativeTun) MTU() (int, error) {
	return int(t.options.MTU), nil
}

func (t *NativeTun) ForceMTU(mtu int) {
	if mtu <= 0 {
		return
	}
	t.options.MTU = uint32(mtu)
}

func (t *NativeTun) LUID() uint64 {
	return t.adapter.LUID()
}

func (t *NativeTun) ReadPacket() ([]byte, func(), error) {
	t.running.Add(1)
retry:
	if t.close.Load() == 1 {
		t.running.Done()
		return nil, nil, os.ErrClosed
	}
	start := nanotime()
	shouldSpin := t.rate.current.Load() >= spinloopRateThreshold && uint64(start-t.rate.nextStartTime.Load()) <= rateMeasurementGranularity*2
	for {
		if t.close.Load() == 1 {
			t.running.Done()
			return nil, nil, os.ErrClosed
		}
		packet, errno := t.session.ReceivePacket()
		switch errno {
		case 0:
			packetSize := len(packet)
			t.rate.update(uint64(packetSize))
			return packet, func() {
				t.session.ReleaseReceivePacket(packet)
				t.running.Done()
			}, nil
		case windows.ERROR_NO_MORE_ITEMS:
			if !shouldSpin || uint64(nanotime()-start) >= spinloopDuration {
				windows.WaitForSingleObject(t.readWait, windows.INFINITE)
				goto retry
			}
			procyield(1)
			continue
		case windows.ERROR_HANDLE_EOF:
			t.running.Done()
			return nil, nil, os.ErrClosed
		case windows.ERROR_INVALID_DATA:
			t.running.Done()
			return nil, nil, errors.New("send ring corrupt")
		}
		t.running.Done()
		return nil, nil, fmt.Errorf("read failed: %w", errno)
	}
}

func (t *NativeTun) ReadFunc(block func(b []byte)) error {
	return t.readPackets(func(packet []byte) bool {
		block(packet)
		return false
	})
}

func (t *NativeTun) BatchRead(frontHeadroom int, rearHeadroom int) ([]*buf.Buffer, error) {
	var packets []*buf.Buffer
	err := t.readPackets(func(packet []byte) bool {
		buffer := buf.NewSize(frontHeadroom + len(packet) + rearHeadroom)
		buffer.Resize(frontHeadroom, 0)
		common.Must1(buffer.Write(packet))
		packets = append(packets, buffer)
		return len(packets) < bufio.DefaultPacketReadBatchSize
	})
	return packets, err
}

func (t *NativeTun) readPackets(block func([]byte) bool) error {
	var received bool
	t.running.Add(1)
	defer t.running.Done()
retry:
	if t.close.Load() == 1 {
		return os.ErrClosed
	}
	start := nanotime()
	shouldSpin := t.rate.current.Load() >= spinloopRateThreshold && uint64(start-t.rate.nextStartTime.Load()) <= rateMeasurementGranularity*2
	for {
		if t.close.Load() == 1 {
			return os.ErrClosed
		}
		packet, errno := t.session.ReceivePacket()
		switch errno {
		case 0:
			packetSize := len(packet)
			more := block(packet)
			t.session.ReleaseReceivePacket(packet)
			t.rate.update(uint64(packetSize))
			if !more {
				return nil
			}
			received = true
		case windows.ERROR_NO_MORE_ITEMS:
			if received {
				return nil
			}
			if !shouldSpin || uint64(nanotime()-start) >= spinloopDuration {
				windows.WaitForSingleObject(t.readWait, windows.INFINITE)
				goto retry
			}
			procyield(1)
		case windows.ERROR_HANDLE_EOF:
			return os.ErrClosed
		case windows.ERROR_INVALID_DATA:
			return errors.New("send ring corrupt")
		default:
			return E.Cause(errno, "read packet")
		}
	}
}

func (t *NativeTun) Write(p []byte) (n int, err error) {
	t.running.Add(1)
	defer t.running.Done()
	if t.close.Load() == 1 {
		return 0, os.ErrClosed
	}
	t.rate.update(uint64(len(p)))
	packet, errno := t.session.AllocateSendPacket(len(p))
	copy(packet, p)
	if errno == 0 {
		t.session.SendPacket(packet)
		return len(p), nil
	}
	switch errno {
	case windows.ERROR_HANDLE_EOF:
		return 0, os.ErrClosed
	case windows.ERROR_BUFFER_OVERFLOW:
		return 0, nil // Dropping when ring is full.
	}
	return 0, fmt.Errorf("write failed: %w", errno)
}

func (t *NativeTun) write(packetElementList [][]byte) (n int, err error) {
	t.running.Add(1)
	defer t.running.Done()
	if t.close.Load() == 1 {
		return 0, os.ErrClosed
	}
	var packetSize int
	for _, packetElement := range packetElementList {
		packetSize += len(packetElement)
	}
	t.rate.update(uint64(packetSize))
	packet, errno := t.session.AllocateSendPacket(packetSize)
	if errno == 0 {
		var index int
		for _, packetElement := range packetElementList {
			index += copy(packet[index:], packetElement)
		}
		t.session.SendPacket(packet)
		return
	}
	switch errno {
	case windows.ERROR_HANDLE_EOF:
		return 0, os.ErrClosed
	case windows.ERROR_BUFFER_OVERFLOW:
		return 0, nil // Dropping when ring is full.
	}
	return 0, fmt.Errorf("write failed: %w", errno)
}

func (t *NativeTun) readWaitHandle() windows.Handle {
	return t.readWait
}

func (t *NativeTun) receiveInto(buffer []byte) (int, error) {
	t.running.Add(1)
	defer t.running.Done()
	for {
		if t.close.Load() == 1 {
			return 0, os.ErrClosed
		}
		packet, errno := t.session.ReceivePacket()
		if errno != 0 {
			switch errno {
			case windows.ERROR_NO_MORE_ITEMS:
				return 0, nil
			case windows.ERROR_HANDLE_EOF:
				return 0, os.ErrClosed
			case windows.ERROR_INVALID_DATA:
				return 0, E.New("wintun: receive ring corrupt")
			}
			return 0, E.Cause(errno, "wintun: receive packet")
		}
		if len(packet) > len(buffer) {
			t.session.ReleaseReceivePacket(packet)
			continue
		}
		n := copy(buffer, packet)
		t.session.ReleaseReceivePacket(packet)
		return n, nil
	}
}

func (t *NativeTun) transmitGather(segments [][]byte) error {
	t.running.Add(1)
	defer t.running.Done()
	if t.close.Load() == 1 {
		return os.ErrClosed
	}
	var packetSize int
	for _, segment := range segments {
		packetSize += len(segment)
	}
	packet, errno := t.session.AllocateSendPacket(packetSize)
	if errno != 0 {
		if errno == windows.ERROR_HANDLE_EOF {
			return os.ErrClosed
		}
		return errno
	}
	var index int
	for _, segment := range segments {
		index += copy(packet[index:], segment)
	}
	t.session.SendPacket(packet)
	return nil
}

func (t *NativeTun) Close() error {
	var err error
	t.closeOnce.Do(func() {
		if t.networkCallback != nil {
			t.options.NetworkMonitor.UnregisterCallback(t.networkCallback)
		}
		t.routeAccess.Lock()
		t.skippedRoutes = nil
		t.routeAccess.Unlock()
		t.close.Store(1)
		windows.SetEvent(t.readWait)
		t.running.Wait()
		if t.session != (wintun.Session{}) {
			t.session.End()
		}
		t.adapter.Close()
		if t.fwpmSession != 0 {
			winsys.FwpmEngineClose0(t.fwpmSession)
		}
		if t.interfaceChangeListener != nil {
			t.interfaceChangeListener.Unregister()
		}
		if t.defaultInterfaceListener != nil {
			t.options.InterfaceMonitor.UnregisterCallback(t.defaultInterfaceListener)
		}
		if t.options.AutoRoute || len(t.routes) > 0 {
			windnsapi.FlushResolverCache()
		}
	})
	return err
}

func (t *NativeTun) UpdateOptions(tunOptions Options) error {
	t.routeAccess.Lock()
	defer t.routeAccess.Unlock()
	t.interfaceAccess.Lock()
	previous := t.options
	t.options = tunOptions
	t.interfaceAccess.Unlock()
	err := t.configure(&previous)
	if err != nil {
		return err
	}
	if t.options.EXP_ExternalConfiguration {
		return nil
	}
	return t.setRoutes(winipcfg.LUID(t.adapter.LUID()))
}

func (t *NativeTun) retrySkippedRoutes() {
	t.routeAccess.Lock()
	defer t.routeAccess.Unlock()
	if len(t.skippedRoutes) == 0 {
		return
	}
	luid := winipcfg.LUID(t.adapter.LUID())
	foreignRoutes, err := routesOfOtherInterfaces(luid)
	if err == nil {
		if common.All(t.skippedRoutes, func(destination netip.Prefix) bool {
			return foreignRoutes[destination]
		}) {
			return
		}
		err = t.setRoutes(luid)
	}
	if err != nil && t.options.Logger != nil {
		t.options.Logger.Error(E.Cause(err, "retry skipped routes"))
	}
}

func (t *NativeTun) setRoutes(luid winipcfg.LUID) error {
	var routes []winipcfg.RouteData
	if t.options.AutoRoute {
		routeRanges, err := t.options.BuildAutoRouteRanges(false)
		if err != nil {
			return err
		}
		t.interfaceAccess.Lock()
		t.routeFamilies = routeFamilies(routeRanges)
		t.interfaceAccess.Unlock()
		t.enforceInterfaceOptions(luid)
		gateway4, gateway6 := t.options.Inet4GatewayAddr(), t.options.Inet6GatewayAddr()
		routes = common.Map(routeRanges, func(destination netip.Prefix) winipcfg.RouteData {
			gateway := gateway4
			if destination.Addr().Is6() {
				gateway = gateway6
			}
			return winipcfg.RouteData{Destination: destination, NextHop: gateway}
		})
	}
	interfaceRanges, err := t.options.BuildInterfaceRouteRanges()
	if err != nil {
		return err
	}
	for _, destination := range interfaceRanges {
		gateway := t.options.Inet4Gateway
		if destination.Addr().Is6() {
			gateway = t.options.Inet6Gateway
		}
		if !gateway.IsValid() || destination.IsSingleIP() {
			gateway = netip.IPv6Unspecified()
			if destination.Addr().Is4() {
				gateway = netip.IPv4Unspecified()
			}
		}
		routes = append(routes, winipcfg.RouteData{Destination: destination, NextHop: gateway})
	}
	routes = common.Uniq(routes)
	removed := difference(t.routes, routes)
	added := difference(routes, t.routes)
	for _, route := range removed {
		err = luid.DeleteRoute(route.Destination, route.NextHop)
		if err != nil {
			return E.Cause(err, "delete route ", route.Destination)
		}
	}
	t.routes = difference(t.routes, removed)
	var (
		foreignRoutes map[netip.Prefix]bool
		skipped       []netip.Prefix
	)
	for _, route := range added {
		if !t.options.AutoRoute {
			if foreignRoutes == nil {
				foreignRoutes, err = routesOfOtherInterfaces(luid)
				if err != nil {
					return err
				}
			}
			if foreignRoutes[route.Destination] {
				if t.options.Logger != nil && !slices.Contains(t.skippedRoutes, route.Destination) {
					t.options.Logger.Warn("skip route ", route.Destination, ": already routed by another interface")
				}
				skipped = append(skipped, route.Destination)
				continue
			}
		}
		err = luid.AddRoute(route.Destination, route.NextHop, route.Metric)
		if err != nil {
			return E.Cause(err, "add route ", route.Destination)
		}
		t.routes = append(t.routes, route)
	}
	t.skippedRoutes = skipped
	if !t.options.AutoRoute && len(removed)+len(added) == 0 {
		return nil
	}
	return windnsapi.FlushResolverCache()
}

func routesOfOtherInterfaces(luid winipcfg.LUID) (map[netip.Prefix]bool, error) {
	table, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		return nil, E.Cause(err, "get route table")
	}
	routes := make(map[netip.Prefix]bool)
	for _, row := range table {
		if row.InterfaceLUID != luid {
			routes[row.DestinationPrefix.Prefix()] = true
		}
	}
	return routes, nil
}

func generateGUIDByDeviceName(name string) *windows.GUID {
	hash := md5.New()
	hash.Write([]byte("wintun"))
	hash.Write([]byte(name))
	sum := hash.Sum(nil)
	return (*windows.GUID)(unsafe.Pointer(&sum[0]))
}

//go:linkname procyield runtime.procyield
func procyield(cycles uint32)

//go:linkname nanotime runtime.nanotime
func nanotime() int64

type rateJuggler struct {
	current       atomic.Uint64
	nextByteCount atomic.Uint64
	nextStartTime atomic.Int64
	changing      atomic.Int32
}

func (rate *rateJuggler) update(packetLen uint64) {
	now := nanotime()
	total := rate.nextByteCount.Add(packetLen)
	period := uint64(now - rate.nextStartTime.Load())
	if period >= rateMeasurementGranularity {
		if !rate.changing.CompareAndSwap(0, 1) {
			return
		}
		rate.nextStartTime.Store(now)
		rate.current.Store(total * uint64(time.Second/time.Nanosecond) / period)
		rate.nextByteCount.Store(0)
		rate.changing.Store(0)
	}
}

const (
	rateMeasurementGranularity = uint64((time.Second / 2) / time.Nanosecond)
	spinloopRateThreshold      = 800000000 / 8                                   // 800mbps
	spinloopDuration           = uint64(time.Millisecond / 80 / time.Nanosecond) // ~1gbit/s
)
