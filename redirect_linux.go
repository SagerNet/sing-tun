package tun

import (
	"context"
	"math"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"

	"github.com/sagernet/netlink"
	"github.com/sagernet/nftables"
	"github.com/sagernet/nftables/binaryutil"
	"github.com/sagernet/nftables/expr"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/x/list"

	"golang.org/x/sys/unix"
)

type autoRedirect struct {
	tunOptions                   *Options
	ctx                          context.Context
	handler                      AutoRedirectHandler
	logger                       logger.Logger
	tableName                    string
	networkMonitor               NetworkUpdateMonitor
	ownedNetworkMonitor          bool
	networkListener              *list.Element[NetworkUpdateCallback]
	interfaceListener            *list.Element[DefaultInterfaceUpdateCallback]
	interfaceFinder              control.InterfaceFinder
	localAddresses               []netip.Prefix
	customRedirectPortFunc       func() int
	customRedirectPort           int
	customRedirectListenerFD     func() (int, error)
	customRedirectPacketFD       func() (int, error)
	customRedirectTransparent    bool
	routeAddressSet              func() ([]netip.Prefix, []netip.Prefix, error)
	bypassRouteTableIndex        int
	bypassRouteAccess            sync.Mutex
	bypassRouteActive            bool
	bypassRouteDportUnsupported  bool
	bypassAddresses              routeAddresses
	redirectServer               *RedirectServer
	redirectPacketRelay          *redirectPacketRelay
	redirectPacketPort           uint16
	enableIPv4                   bool
	enableIPv6                   bool
	iptablesPath                 string
	ip6tablesPath                string
	useNFTables                  bool
	nftablesAccess               sync.Mutex
	nftablesActive               bool
	androidVPNService            bool
	nfqueueHandler               *nfqueueHandler
	preroutingReject             bool
	fibAddrType                  bool
	iptablesAccess               sync.Mutex
	iptablesLocalChains          []iptablesLocalChain
	redirectRouteTableIndex      int
	tproxyRouteTableIndex        int
	redirectRouteAccess          sync.Mutex
	redirectRoutesActive         bool
	tunFallbackIPv4Active        bool
	tunFallbackIPv6Active        bool
	androidVPNServiceRuleAccess  sync.Mutex
	androidVPNServiceRules       []*netlink.Rule
	androidVPNServiceRulesActive bool
	androidIngressDiscardValues  map[netip.Addr][8]byte
	androidUIDOwnerInterfaces    map[uint32]uint32
	dockerFirewallMonitor        *nftables.Monitor
	dockerFirewallDone           chan struct{}
	outputMarkMask               uint32
	androidMarkMask              uint32
	ctMarkMask                   uint32
	tunFlowMark                  uint32
	tproxyMark                   uint32
}

func NewAutoRedirect(options AutoRedirectOptions) (AutoRedirect, error) {
	r := &autoRedirect{
		tunOptions:               options.TunOptions,
		ctx:                      options.Context,
		handler:                  options.Handler,
		logger:                   options.Logger,
		networkMonitor:           options.NetworkMonitor,
		interfaceFinder:          options.InterfaceFinder,
		tableName:                options.TableName,
		useNFTables:              runtime.GOOS != "android" && !options.DisableNFTables,
		androidVPNService:        options.AndroidVPNService,
		customRedirectPortFunc:   options.CustomRedirectPort,
		customRedirectListenerFD: options.CustomRedirectListenerFD,
		customRedirectPacketFD:   options.CustomRedirectPacketFD,
		routeAddressSet:          options.RouteAddressSet,
	}
	if options.TunOptions.NetNs != "" {
		r.interfaceFinder = &networkNamespaceInterfaceFinder{control.NewDefaultInterfaceFinder(), options.TunOptions}
	}
	for _, mark := range []struct {
		field               *uint32
		defaultValue        uint32
		androidDefaultValue uint32
	}{
		{&r.tunOptions.AutoRedirectInputMark, DefaultAutoRedirectInputMark, DefaultAutoRedirectInputMarkAndroid},
		{&r.tunOptions.AutoRedirectOutputMark, DefaultAutoRedirectOutputMark, DefaultAutoRedirectOutputMarkAndroid},
		{&r.tunOptions.AutoRedirectResetMark, DefaultAutoRedirectResetMark, DefaultAutoRedirectResetMarkAndroid},
	} {
		value := effectiveMark(*mark.field, mark.defaultValue, mark.androidDefaultValue)
		if *mark.field != 0 && *mark.field != value {
			r.logger.Warn("configured mark ", iptablesHex(*mark.field), " overlaps the fwmark bits reserved by Android and is replaced by ", iptablesHex(value))
		}
		*mark.field = value
	}
	inputMark := r.tunOptions.AutoRedirectInputMark
	outputMark := r.tunOptions.AutoRedirectOutputMark
	resetMark := r.tunOptions.AutoRedirectResetMark
	if inputMark == outputMark || inputMark == resetMark || outputMark == resetMark {
		return nil, E.New("auto_redirect marks must be distinct")
	}
	r.configureMarks(false)
	err := r.initializeBackend()
	if err != nil {
		return nil, err
	}
	r.tunOptions.autoRedirectIPTablesDNS = !r.useNFTables
	return r, nil
}

type routeAddresses struct {
	include4        []netip.Prefix
	include6        []netip.Prefix
	exclude4        []netip.Prefix
	exclude6        []netip.Prefix
	dynamicInclude4 bool
	dynamicInclude6 bool
}

func (r *autoRedirect) hasRouteAddressConfig() bool {
	return len(r.tunOptions.Inet4RouteAddress) > 0 || len(r.tunOptions.Inet6RouteAddress) > 0 || r.routeAddressSet != nil
}

func (r *autoRedirect) hasRouteExcludeAddressConfig() bool {
	return len(r.tunOptions.Inet4RouteExcludeAddress) > 0 || len(r.tunOptions.Inet6RouteExcludeAddress) > 0 || r.routeAddressSet != nil
}

func (r *autoRedirect) hasAddressFilter() bool {
	return r.hasRouteAddressConfig() || r.hasRouteExcludeAddressConfig()
}

func (r *autoRedirect) loadRouteAddressSets() (routeAddresses, error) {
	addresses := routeAddresses{
		include4: slices.Clone(r.tunOptions.Inet4RouteAddress),
		include6: slices.Clone(r.tunOptions.Inet6RouteAddress),
		exclude4: slices.Clone(r.tunOptions.Inet4RouteExcludeAddress),
		exclude6: slices.Clone(r.tunOptions.Inet6RouteExcludeAddress),
	}
	if r.routeAddressSet != nil {
		dynamicInclude, dynamicExclude, err := r.routeAddressSet()
		if err != nil {
			return routeAddresses{}, E.Cause(err, "fetch route address set")
		}
		for _, prefix := range dynamicInclude {
			if prefix.Addr().Is4() {
				addresses.include4 = append(addresses.include4, prefix)
				addresses.dynamicInclude4 = true
			} else if prefix.Addr().Is6() {
				addresses.include6 = append(addresses.include6, prefix)
				addresses.dynamicInclude6 = true
			}
		}
		for _, prefix := range dynamicExclude {
			if prefix.Addr().Is4() {
				addresses.exclude4 = append(addresses.exclude4, prefix)
			} else if prefix.Addr().Is6() {
				addresses.exclude6 = append(addresses.exclude6, prefix)
			}
		}
	}
	return addresses, nil
}

func (r *autoRedirect) Start() error {
	var addresses routeAddresses
	if r.hasAddressFilter() {
		var err error
		addresses, err = r.loadRouteAddressSets()
		if err != nil {
			return err
		}
	}
	err := r.startRedirectServer()
	if err != nil {
		return err
	}
	r.configureMarks(r.tproxyEnabled())
	err = r.startNFQueue(addresses)
	if err != nil {
		_ = r.Close()
		return E.Cause(err, "start nfqueue")
	}
	if r.useNFTables {
		if r.tunOptions.NetNs != "" {
			var monitor NetworkUpdateMonitor
			monitor, err = NewNetworkUpdateMonitor(r.logger)
			if err != nil {
				_ = r.Close()
				return E.Cause(err, "create netns network monitor")
			}
			err = runInNetworkNamespace(r.tunOptions.NetNs, monitor.Start)
			if err != nil {
				_ = monitor.Close()
				_ = r.Close()
				return E.Cause(err, "start netns network monitor")
			}
			r.networkMonitor = monitor
			r.ownedNetworkMonitor = true
		}
		err = runInNetworkNamespace(r.tunOptions.NetNs, func() error {
			r.cleanupNFTables()
			setupErr := r.setupNFTables(addresses)
			if setupErr != nil {
				return E.Cause(setupErr, "setup nftables")
			}
			if r.tunOptions.AutoRedirectMarkMode {
				setupErr = r.setupRedirectRoutes(addresses)
				if setupErr != nil {
					return E.Cause(setupErr, "setup redirect routes")
				}
			}
			r.enableForwarding()
			return nil
		})
		if err != nil {
			_ = r.Close()
			return err
		}
		return nil
	}
	r.cleanupIPTables()
	err = r.setupRedirectRoutes(addresses)
	if err != nil {
		_ = r.Close()
		return E.Cause(err, "setup redirect routes")
	}
	if r.androidVPNService {
		err = r.setupAndroidVPNServiceRules()
		if err != nil {
			_ = r.Close()
			return E.Cause(err, "setup android vpn service rules")
		}
		r.setupBypassRoute(addresses)
	}
	err = r.setupIPTables()
	if err != nil {
		_ = r.Close()
		return E.Cause(err, "setup iptables")
	}
	r.enableForwarding()
	r.registerNetworkCallback(func() {
		updateErr := r.updateIPTablesNetwork()
		if updateErr != nil {
			r.logger.Error(updateErr)
		}
	})
	return nil
}

func (r *autoRedirect) UpdateRouteAddressSet() error {
	if !r.hasAddressFilter() {
		return nil
	}
	addresses, err := r.loadRouteAddressSets()
	if err != nil {
		return err
	}
	if r.useNFTables {
		return runInNetworkNamespace(r.tunOptions.NetNs, func() error {
			nftErr := r.nftablesUpdateRouteAddressSet(addresses)
			var routeErr error
			if r.tunOptions.AutoRedirectMarkMode {
				routeErr = r.reconcileTunFallbackRoutes(addresses)
			}
			return E.Errors(nftErr, routeErr)
		})
	}
	if r.nfqueueHandler != nil {
		filter, filterErr := buildNFQueueAddressFilter(addresses)
		if filterErr != nil {
			return filterErr
		}
		r.nfqueueHandler.addressFilter.Store(filter)
	}
	routeErr := r.reconcileTunFallbackRoutes(addresses)
	var bypassErr error
	if r.androidVPNService {
		bypassErr = r.updateBypassRouteAddresses(addresses)
	}
	return E.Errors(routeErr, bypassErr)
}

func (r *autoRedirect) registerNetworkCallback(callback NetworkUpdateCallback) {
	if r.networkMonitor != nil {
		r.networkListener = r.networkMonitor.RegisterCallback(callback)
		return
	}
	if r.tunOptions.InterfaceMonitor != nil {
		r.interfaceListener = r.tunOptions.InterfaceMonitor.RegisterCallback(func(defaultInterface *control.Interface, flags int) {
			callback()
		})
		return
	}
	r.logger.Warn("no network monitor available, address and route updates are disabled")
}

func (r *autoRedirect) unregisterNetworkCallback() {
	if r.networkListener != nil {
		r.networkMonitor.UnregisterCallback(r.networkListener)
		r.networkListener = nil
	}
	if r.interfaceListener != nil {
		r.tunOptions.InterfaceMonitor.UnregisterCallback(r.interfaceListener)
		r.interfaceListener = nil
	}
}

func (r *autoRedirect) initializeBackend() error {
	var err error
	// iptables-nft refuses DROP in the nat table, where the MPTCP fallback drop belongs.
	if r.tunOptions.ExcludeMPTCP && !r.useNFTables {
		return E.New("exclude_mptcp requires nftables")
	}
	if runtime.GOOS == "android" {
		if os.Getuid() != 0 {
			return E.New("auto_redirect requires root")
		}
		if len(r.tunOptions.Inet4Address) > 0 {
			r.iptablesPath, err = findIPTablesBinary(false)
			if err != nil {
				return E.Cause(err, "iptables is required")
			}
			r.enableIPv4 = true
		}
		if len(r.tunOptions.Inet6Address) > 0 {
			r.ip6tablesPath, err = findIPTablesBinary(true)
			if err != nil {
				return E.Cause(err, "ip6tables is required")
			}
			r.enableIPv6 = true
		}
		return nil
	}
	if r.tunOptions.NetNs != "" && !r.useNFTables {
		return E.New("auto_redirect in network namespace requires nftables")
	}
	if r.useNFTables {
		err = runInNetworkNamespace(r.tunOptions.NetNs, r.initializeNFTables)
		if err != nil {
			_, lookErr := exec.LookPath("iptables")
			if r.tunOptions.NetNs != "" || r.tunOptions.ExcludeMPTCP || lookErr != nil {
				return E.Cause(err, "missing nftables support")
			}
			r.logger.Warn("nftables not available, fallback to iptables: ", err)
			r.useNFTables = false
		}
	}
	if len(r.tunOptions.Inet4Address) > 0 {
		r.enableIPv4 = true
		if !r.useNFTables {
			r.iptablesPath, err = exec.LookPath("iptables")
			if err != nil {
				return E.Cause(err, "iptables is required")
			}
			err = exec.Command(r.iptablesPath, "-w", "-t", iptablesTableNAT, "-S").Run()
			if err != nil {
				return E.Cause(err, "iptables nat table is required")
			}
		}
	}
	if len(r.tunOptions.Inet6Address) > 0 {
		r.enableIPv6 = true
		if !r.useNFTables {
			r.ip6tablesPath, err = exec.LookPath("ip6tables")
			if err != nil {
				return E.Cause(err, "ip6tables is required")
			}
		}
	}
	return nil
}

func (r *autoRedirect) tproxyEnabled() bool {
	return !r.useNFTables && r.enableIPv6 && (!r.androidVPNService || r.customRedirectTransparent)
}

func (r *autoRedirect) prepareCustomTransparentListener() error {
	fd, err := r.customRedirectListenerFD()
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	err = syscall.SetsockoptInt(fd, syscall.SOL_IPV6, unix.IPV6_TRANSPARENT, 1)
	if err != nil {
		return E.Cause(err, "set IPV6_TRANSPARENT")
	}
	err = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_MARK, int(r.tunOptions.AutoRedirectOutputMark|androidSecureVPNMask))
	if err != nil {
		return E.Cause(err, "set SO_MARK")
	}
	return nil
}

func (r *autoRedirect) startCustomRedirectPacketRelay() error {
	fd, err := r.customRedirectPacketFD()
	if err != nil {
		return err
	}
	socket, err := newRedirectPacketSocket(fd)
	if err != nil {
		return err
	}
	listener, err := listenRedirectPacket(r.ctx, net.ListenConfig{
		Control: redirectTransparentControl(r.tunOptions.AutoRedirectOutputMark | androidSecureVPNMask),
	}, true)
	if err != nil {
		_ = socket.Close()
		return err
	}
	r.redirectPacketRelay = &redirectPacketRelay{
		logger:   r.logger,
		listener: listener,
		socket:   socket,
	}
	r.redirectPacketPort = listener.Port()
	r.redirectPacketRelay.Start()
	return nil
}

func (r *autoRedirect) startRedirectServer() error {
	if r.customRedirectPortFunc != nil {
		r.customRedirectPort = r.customRedirectPortFunc()
	}
	if r.customRedirectPort > 0 {
		if !r.useNFTables && r.enableIPv6 && r.androidVPNService && r.customRedirectListenerFD != nil {
			err := r.prepareCustomTransparentListener()
			if err != nil {
				r.logger.Warn("IPv6 TCP falls back to the tun stack: prepare transparent listener: ", err)
			} else {
				r.customRedirectTransparent = true
				var dnsServers []netip.Addr
				if r.tunOptions.DNSModeOrDefault() == DNSModeHijack {
					dnsServers, err = r.tunOptions.Inet6DNSAddress()
					if err != nil {
						return err
					}
				}
				if len(dnsServers) > 0 {
					err = r.startCustomRedirectPacketRelay()
					if err != nil {
						r.logger.Warn("IPv6 UDP DNS queries to local addresses are not hijacked: start redirect packet relay: ", err)
					}
				}
			}
		}
		return nil
	}
	var listenAddress netip.Addr
	if r.enableIPv6 {
		listenAddress = netip.IPv6Unspecified()
	} else {
		listenAddress = netip.IPv4Unspecified()
	}
	server := NewRedirectServer(r.ctx, r.handler, r.logger, listenAddress, r.tunOptions, r.interfaceFinder)
	server.useNFTables = r.useNFTables
	if r.tproxyEnabled() {
		server.transparent = true
		server.listenMark = r.tunOptions.AutoRedirectOutputMark
	}
	err := runInNetworkNamespace(r.tunOptions.NetNs, server.Start)
	if err != nil {
		return E.Cause(err, "start redirect server")
	}
	r.redirectServer = server
	r.redirectPacketPort = server.PacketPort()
	return nil
}

const tcpOptionMultipathTCP = 30

func (r *autoRedirect) startNFQueue(addresses routeAddresses) error {
	handler := &nfqueueHandler{
		handler:         r.handler,
		tunOptions:      r.tunOptions,
		interfaceFinder: r.interfaceFinder,
		logger:          r.logger,
		queue:           r.effectiveNFQueue(),
		inputMark:       r.tunOptions.AutoRedirectInputMark,
		outputMark:      r.tunOptions.AutoRedirectOutputMark,
		resetMark:       r.tunOptions.AutoRedirectResetMark,
		tproxyMark:      r.tproxyMark,
		markMask:        r.packetMarkMask,
		// A queue verdict leaves the whole iptables mangle hook, while nftables base chains
		// continue on NF_ACCEPT.
		repeatOnAccept: !r.useNFTables,
	}
	if !r.useNFTables {
		if r.tunOptions.DNSModeOrDefault() == DNSModeHijack {
			if r.enableIPv4 {
				dns4, err := r.tunOptions.Inet4DNSAddress()
				if err != nil {
					return err
				}
				if len(dns4) > 0 {
					handler.dnsServer4 = dns4[0]
				}
			}
			if r.enableIPv6 {
				dns6, err := r.tunOptions.Inet6DNSAddress()
				if err != nil {
					return err
				}
				if len(dns6) > 0 {
					handler.dnsServer6 = dns6[0]
				}
			}
		}
		if r.hasAddressFilter() {
			filter, err := buildNFQueueAddressFilter(addresses)
			if err != nil {
				return err
			}
			handler.addressFilter.Store(filter)
		}
	}
	err := runInNetworkNamespace(r.tunOptions.NetNs, handler.Start)
	if err != nil {
		return err
	}
	r.nfqueueHandler = handler
	return nil
}

func (r *autoRedirect) updateIPTablesNetwork() error {
	r.iptablesAccess.Lock()
	defer r.iptablesAccess.Unlock()
	err := r.updateIPTablesLocalAddresses()
	if err != nil {
		err = E.Cause(err, "update local address chains")
	}
	routeErr := r.updateRedirectRoutes()
	if routeErr != nil {
		routeErr = E.Cause(routeErr, "update redirect routes")
	}
	var vpnServiceErr error
	var bypassErr error
	if r.androidVPNService {
		vpnServiceErr = r.updateAndroidVPNServiceRules()
		if vpnServiceErr != nil {
			vpnServiceErr = E.Cause(vpnServiceErr, "update android vpn service rules")
		}
		bypassErr = r.updateBypassRoute()
		if bypassErr != nil {
			bypassErr = E.Cause(bypassErr, "update bypass route")
		}
	}
	return E.Errors(err, routeErr, vpnServiceErr, bypassErr)
}

func (r *autoRedirect) Close() error {
	var err error
	if r.redirectServer != nil {
		err = r.redirectServer.Close()
		r.redirectServer = nil
	}
	if r.redirectPacketRelay != nil {
		err = E.Errors(err, r.redirectPacketRelay.Close())
		r.redirectPacketRelay = nil
	}
	if r.useNFTables {
		_ = runInNetworkNamespace(r.tunOptions.NetNs, func() error {
			r.cleanupNFTables()
			r.cleanupRedirectRoutes()
			return nil
		})
		if r.ownedNetworkMonitor {
			_ = r.networkMonitor.Close()
			r.ownedNetworkMonitor = false
		}
	} else {
		r.unregisterNetworkCallback()
		r.cleanupIPTables()
		r.cleanupRedirectRoutes()
		if r.androidVPNService {
			r.cleanupBypassRoute()
			r.cleanupAndroidVPNServiceRules()
		}
	}
	if r.nfqueueHandler != nil {
		r.nfqueueHandler.Close()
		r.nfqueueHandler = nil
	}
	return err
}

func (r *autoRedirect) initializeNFTables() error {
	nft, err := nftables.New()
	if err != nil {
		return err
	}
	defer nft.CloseLasting()
	_, err = nft.ListTablesOfFamily(nftables.TableFamilyIPv4)
	if err != nil {
		return err
	}
	err = r.nftablesProbe(nftables.ChainTypeNAT)
	if err != nil {
		return E.Cause(err, "create inet nat chain (Linux 5.2 or later is required)")
	}
	err = r.nftablesProbe(nftables.ChainTypeFilter, &expr.Reject{Type: unix.NFT_REJECT_TCP_RST})
	if err != nil {
		r.logger.Debug("reject in prerouting is not supported (Linux 5.9 or later is required), reject in input and forward instead: ", err)
	} else {
		r.preroutingReject = true
	}
	err = r.nftablesProbe(nftables.ChainTypeFilter,
		&expr.Fib{Register: 1, FlagDADDR: true, ResultADDRTYPE: true},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(unix.RTN_LOCAL)},
	)
	if err != nil {
		r.logger.Warn("fib expression not available, local addresses are excluded by address sets only (missing nft_fib_inet kernel module?): ", err)
	} else {
		r.fibAddrType = true
	}
	err = r.nftablesProbe(nftables.ChainTypeFilter, &expr.Queue{Num: r.effectiveNFQueue(), Flag: expr.QueueFlagBypass})
	if err != nil {
		return E.Cause(err, "create queue rule (missing nft_queue kernel module?)")
	}
	r.useNFTables = true
	return nil
}

func (r *autoRedirect) redirectPort() uint16 {
	if r.customRedirectPort > 0 {
		return uint16(r.customRedirectPort)
	}
	return r.redirectServer.Port()
}

// netd (server/RouteController.cpp) identifies a network's route table as
// ifindex + ROUTE_TABLE_OFFSET_FROM_INDEX, selects VPN traffic with the
// secure (fwmark 0x0/0x20000) and bypassable (fwmark 0x0/0x30000) uid range
// rules, the local network with a rule matching fwmark 0x0/0x10000, and the
// default network with a rule matching fwmark 0x0/0xffff without a uid range.
const (
	androidRouteTableOffsetFromIndex = 1000
	androidLocalNetID                = 99
	androidExplicitSelectMask        = 0x10000
	androidSecureVPNMask             = 0x20000
	androidBypassableVPNMask         = 0x30000
	androidNetIDMask                 = 0xFFFF
)

func autoRedirectOutputMarkMask(inputMark uint32, outputMark uint32, resetMark uint32) uint32 {
	mask := outputMark
	for _, other := range []uint32{inputMark, resetMark} {
		if other&mask == outputMark {
			diff := other ^ outputMark
			mask |= diff & -diff
		}
	}
	return mask
}

func (r *autoRedirect) configureMarks(enableTProxy bool) {
	inputMark := r.tunOptions.AutoRedirectInputMark
	outputMark := r.tunOptions.AutoRedirectOutputMark
	resetMark := r.tunOptions.AutoRedirectResetMark
	ctMarkMask := inputMark | outputMark
	tunFlowMark := ctMarkMask
	switch tunFlowMark {
	case inputMark:
		tunFlowMark = ctMarkMask &^ outputMark
	case outputMark:
		tunFlowMark = ctMarkMask &^ inputMark
	}
	var tproxyMark uint32
	if runtime.GOOS == "android" {
		androidMarkMask := inputMark | outputMark | resetMark
		if enableTProxy {
			freeBits := ^uint32(androidReservedMarkMask)
			for bit := uint32(1); bit != 0; bit <<= 1 {
				if freeBits&bit != 0 && androidMarkMask&bit == 0 {
					tproxyMark = bit
					break
				}
			}
			if tproxyMark == 0 {
				for candidate := freeBits; candidate != 0; candidate = (candidate - 1) & freeBits {
					if candidate != inputMark && candidate != outputMark && candidate != resetMark && candidate != tunFlowMark {
						tproxyMark = candidate
						break
					}
				}
			}
			androidMarkMask |= tproxyMark
			ctMarkMask |= tproxyMark
		}
		r.androidMarkMask = androidMarkMask
	} else {
		outputMarkMask := autoRedirectOutputMarkMask(inputMark, outputMark, resetMark)
		if enableTProxy {
			valid := func(candidate uint32) bool {
				return candidate != 0 &&
					candidate != inputMark &&
					candidate != outputMark &&
					candidate != resetMark &&
					candidate != tunFlowMark &&
					candidate&outputMarkMask != outputMark
			}
			for bit := uint32(1); bit != 0 && tproxyMark == 0; bit <<= 1 {
				if ctMarkMask&bit == 0 {
					continue
				}
				if valid(bit) {
					tproxyMark = bit
				} else if valid(ctMarkMask &^ bit) {
					tproxyMark = ctMarkMask &^ bit
				}
			}
			if tproxyMark == 0 {
				for bit := uint32(1); bit != 0; bit <<= 1 {
					if ctMarkMask&bit == 0 && valid(bit) {
						tproxyMark = bit
						ctMarkMask |= bit
						break
					}
				}
			}
		}
		r.outputMarkMask = outputMarkMask
	}
	r.ctMarkMask = ctMarkMask
	r.tunFlowMark = tunFlowMark
	r.tproxyMark = tproxyMark
}

func (r *autoRedirect) packetMarkMask(mark uint32) uint32 {
	if runtime.GOOS == "android" {
		return r.androidMarkMask
	}
	if mark == r.tunOptions.AutoRedirectOutputMark {
		return r.outputMarkMask
	}
	return math.MaxUint32
}

func (r *autoRedirect) effectiveNFQueue() uint16 {
	if r.tunOptions.AutoRedirectNFQueue != 0 {
		return r.tunOptions.AutoRedirectNFQueue
	}
	return DefaultAutoRedirectNFQueue
}

func (r *autoRedirect) shouldSkipOutputChain() bool {
	return len(r.tunOptions.IncludeInterface) > 0 && !common.Contains(r.tunOptions.IncludeInterface, "lo") || common.Contains(r.tunOptions.ExcludeInterface, "lo")
}

func (r *autoRedirect) enableForwarding() {
	if runtime.GOOS == "android" {
		return
	}
	write := func(path string, value string, prepare func()) {
		content, err := os.ReadFile(path)
		if err != nil {
			r.logger.Debug(E.Cause(err, "read ", path))
			return
		}
		if strings.TrimSpace(string(content)) == value {
			return
		}
		if prepare != nil {
			prepare()
		}
		err = os.WriteFile(path, []byte(value), 0o644)
		if err != nil {
			r.logger.Warn(E.Cause(err, "write ", path))
		}
	}
	if r.enableIPv4 {
		write("/proc/sys/net/ipv4/ip_forward", "1", nil)
		entries, err := os.ReadDir("/proc/sys/net/ipv4/conf")
		if err != nil {
			r.logger.Debug(E.Cause(err, "read /proc/sys/net/ipv4/conf"))
		}
		for _, entry := range entries {
			write("/proc/sys/net/ipv4/conf/"+entry.Name()+"/rp_filter", "0", nil)
		}
	}
	if r.enableIPv6 {
		write("/proc/sys/net/ipv6/conf/all/forwarding", "1", r.overruleAcceptRA)
	}
}

// Writing conf/all/forwarding=1 purges RA-learned default routes on every
// interface whose accept_ra is not 2 (rt6_purge_dflt_routers) and copies
// forwarding=1 to conf/default and every existing interface
// (addrconf_fixup_forwarding), after which ipv6_accept_ra() requires
// accept_ra=2; raise interfaces left at the host default of 1 beforehand so
// SLAAC default routes survive.
func (r *autoRedirect) overruleAcceptRA() {
	entries, err := os.ReadDir("/proc/sys/net/ipv6/conf")
	if err != nil {
		r.logger.Debug(E.Cause(err, "read /proc/sys/net/ipv6/conf"))
		return
	}
	for _, entry := range entries {
		if entry.Name() == "all" {
			continue
		}
		path := "/proc/sys/net/ipv6/conf/" + entry.Name() + "/accept_ra"
		content, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if strings.TrimSpace(string(content)) != "1" {
			continue
		}
		err = os.WriteFile(path, []byte("2"), 0o644)
		if err != nil {
			r.logger.Debug(E.Cause(err, "overrule ", path))
		}
	}
}
