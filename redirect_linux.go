package tun

import (
	"context"
	"math"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/sagernet/nftables"
	"github.com/sagernet/nftables/binaryutil"
	"github.com/sagernet/nftables/expr"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/x/list"

	"go4.org/netipx"
	"golang.org/x/sys/unix"
)

type autoRedirect struct {
	tunOptions              *Options
	ctx                     context.Context
	handler                 Handler
	logger                  logger.Logger
	tableName               string
	networkMonitor          NetworkUpdateMonitor
	ownedNetworkMonitor     bool
	networkListener         *list.Element[NetworkUpdateCallback]
	interfaceFinder         control.InterfaceFinder
	localAddresses          []netip.Prefix
	customRedirectPortFunc  func() int
	customRedirectPort      int
	redirectServer          *redirectServer
	enableIPv4              bool
	enableIPv6              bool
	rpFilterRestore         []rpFilterState
	iptablesPath            string
	ip6tablesPath           string
	useNFTables             bool
	androidSu               bool
	suPath                  string
	routeAddressSet         *[]*netipx.IPSet
	routeExcludeAddressSet  *[]*netipx.IPSet
	outputMarkMask          uint32
	ctMarkMask              uint32
	tunFlowMark             uint32
	nfqueueHandler          *nfqueueHandler
	nfqueueEnabled          bool
	preroutingReject        bool
	fibAddrType             bool
	redirectRouteTableIndex int
	redirectRouteAccess     sync.Mutex
	redirectRoutesActive    bool
	dockerFirewallMonitor   *nftables.Monitor
	dockerFirewallDone      chan struct{}
}

type rpFilterState struct {
	path  string
	value string
}

func NewAutoRedirect(options AutoRedirectOptions) (AutoRedirect, error) {
	if options.TunOptions.AutoRedirectInputMark == 0 {
		options.TunOptions.AutoRedirectInputMark = DefaultAutoRedirectInputMark
	}
	if options.TunOptions.AutoRedirectOutputMark == 0 {
		options.TunOptions.AutoRedirectOutputMark = DefaultAutoRedirectOutputMark
	}
	if options.TunOptions.AutoRedirectResetMark == 0 {
		options.TunOptions.AutoRedirectResetMark = DefaultAutoRedirectResetMark
	}
	inputMark := options.TunOptions.AutoRedirectInputMark
	outputMark := options.TunOptions.AutoRedirectOutputMark
	resetMark := options.TunOptions.AutoRedirectResetMark
	if inputMark == outputMark || inputMark == resetMark || outputMark == resetMark {
		return nil, E.New("auto_redirect marks must be distinct")
	}
	ctMarkMask := inputMark | outputMark
	tunFlowMark := ctMarkMask
	if tunFlowMark == inputMark {
		tunFlowMark = ctMarkMask &^ outputMark
	} else if tunFlowMark == outputMark {
		tunFlowMark = ctMarkMask &^ inputMark
	}
	r := &autoRedirect{
		tunOptions:             options.TunOptions,
		ctx:                    options.Context,
		handler:                options.Handler,
		logger:                 options.Logger,
		networkMonitor:         options.NetworkMonitor,
		interfaceFinder:        options.InterfaceFinder,
		tableName:              options.TableName,
		useNFTables:            runtime.GOOS != "android" && !options.DisableNFTables,
		customRedirectPortFunc: options.CustomRedirectPort,
		routeAddressSet:        options.RouteAddressSet,
		routeExcludeAddressSet: options.RouteExcludeAddressSet,
		outputMarkMask:         autoRedirectOutputMarkMask(inputMark, outputMark, resetMark),
		ctMarkMask:             ctMarkMask,
		tunFlowMark:            tunFlowMark,
	}
	if options.TunOptions.NetNs != "" {
		r.interfaceFinder = &networkNamespaceInterfaceFinder{control.NewDefaultInterfaceFinder(), options.TunOptions}
	}
	return r, nil
}

func findAndroidSuPath() (string, error) {
	searchPaths := common.Uniq(common.FilterNotDefault(append(
		strings.Split(os.Getenv("PATH"), ":"),
		"/system/bin",
		"/system/xbin",
		"/product/bin",
		"/odm/bin",
		"/vendor/bin",
		"/vendor/xbin",
		"/apex/com.android.runtime/bin",
		"/sbin",
	)))
	for _, searchPath := range searchPaths {
		suPath, err := exec.LookPath(filepath.Join(searchPath, "su"))
		if err == nil {
			return suPath, nil
		}
	}
	return "", E.New("su not found in ", strings.Join(searchPaths, ":"))
}

func (r *autoRedirect) Start() error {
	var err error
	if runtime.GOOS == "android" {
		r.enableIPv4 = true
		r.iptablesPath = "/system/bin/iptables"
		userId := os.Getuid()
		if userId != 0 {
			r.androidSu = true
			r.suPath, err = findAndroidSuPath()
			if err != nil {
				return E.Cause(err, "root permission is required for auto redirect")
			}
		}
	} else {
		if r.tunOptions.NetNs != "" && !r.useNFTables {
			return E.New("auto_redirect in network namespace requires nftables")
		}
		if r.useNFTables {
			err = runInNetworkNamespace(r.tunOptions.NetNs, r.initializeNFTables)
			if err != nil {
				return E.Cause(err, "missing nftables support")
			}
		}
		if len(r.tunOptions.Inet4Address) > 0 {
			r.enableIPv4 = true
			if !r.useNFTables {
				r.iptablesPath, err = exec.LookPath("iptables")
				if err != nil {
					return E.Cause(err, "iptables is required")
				}
			}
		}
		if len(r.tunOptions.Inet6Address) > 0 {
			r.enableIPv6 = true
			if !r.useNFTables {
				r.ip6tablesPath, err = exec.LookPath("ip6tables")
				if err != nil {
					if !r.enableIPv4 {
						return E.Cause(err, "ip6tables is required")
					} else {
						r.enableIPv6 = false
						r.logger.Error("device has no ip6tables nat support: ", err)
					}
				}
			}
		}
	}
	if r.customRedirectPortFunc != nil {
		r.customRedirectPort = r.customRedirectPortFunc()
	}
	if r.customRedirectPort == 0 {
		var listenAddr netip.Addr
		if runtime.GOOS == "android" {
			listenAddr = netip.AddrFrom4([4]byte{127, 0, 0, 1})
		} else if r.enableIPv6 {
			listenAddr = netip.IPv6Unspecified()
		} else {
			listenAddr = netip.IPv4Unspecified()
		}
		server := newRedirectServer(r.ctx, r.handler, r.logger, listenAddr)
		if r.useNFTables && r.enableIPv6 && r.tunOptions.DNSModeOrDefault() == DNSModeHijack {
			dnsServers, dnsErr := r.tunOptions.Inet6DNSAddress()
			if dnsErr != nil {
				return dnsErr
			}
			if len(dnsServers) > 0 {
				server.packetHandler = r.handler
				server.dnsServer6 = dnsServers[0]
				server.hijackDNS = len(r.tunOptions.DNSAddress) == 0
			}
		}
		err = runInNetworkNamespace(r.tunOptions.NetNs, server.Start)
		if err != nil {
			return E.Cause(err, "start redirect server")
		}
		r.redirectServer = server
	}
	if r.useNFTables {
		if r.handler != nil {
			var handler *nfqueueHandler
			err = runInNetworkNamespace(r.tunOptions.NetNs, func() error {
				return r.nftablesProbe(nftables.ChainTypeFilter, &expr.Queue{Num: r.effectiveNFQueue(), Flag: expr.QueueFlagBypass})
			})
			if err != nil {
				r.logger.Warn("nfqueue not available, pre-match disabled (missing nft_queue kernel module?): ", err)
			} else if handler, err = newNFQueueHandler(nfqueueOptions{
				Context:    r.ctx,
				Handler:    r.handler,
				Logger:     r.logger,
				Queue:      r.effectiveNFQueue(),
				InputMark:  r.tunOptions.AutoRedirectInputMark,
				OutputMark: r.tunOptions.AutoRedirectOutputMark,
				ResetMark:  r.tunOptions.AutoRedirectResetMark,
				MarkMask:   r.packetMarkMask,
			}); err != nil {
				r.logger.Warn("nfqueue not available, pre-match disabled (missing nfnetlink_queue and nft_queue kernel module?): ", err)
			} else if err = runInNetworkNamespace(r.tunOptions.NetNs, handler.Start); err != nil {
				r.logger.Warn("nfqueue start failed, pre-match disabled (missing nfnetlink_queue and nft_queue kernel module?): ", err)
			} else {
				r.nfqueueHandler = handler
				r.nfqueueEnabled = true
			}
		}
		if r.tunOptions.NetNs != "" {
			var monitor NetworkUpdateMonitor
			monitor, err = NewNetworkUpdateMonitor(r.logger)
			if err != nil {
				return E.Cause(err, "create netns network monitor")
			}
			err = runInNetworkNamespace(r.tunOptions.NetNs, monitor.Start)
			if err != nil {
				return E.Cause(err, "start netns network monitor")
			}
			r.networkMonitor = monitor
			r.ownedNetworkMonitor = true
		}
		err = runInNetworkNamespace(r.tunOptions.NetNs, func() error {
			r.cleanupNFTables()
			setupErr := r.setupNFTables()
			if setupErr != nil {
				return E.Cause(setupErr, "setup nftables")
			}
			if r.tunOptions.AutoRedirectMarkMode {
				setupErr = r.setupRedirectRoutes()
				if setupErr != nil {
					r.cleanupNFTables()
					return E.Cause(setupErr, "setup redirect routes")
				}
			}
			r.enableForwarding()
			return nil
		})
		if err != nil {
			return err
		}
	} else {
		r.cleanupIPTables()
		err = r.setupIPTables()
		if err != nil {
			return E.Cause(err, "setup iptables")
		}
		r.enableForwarding()
	}
	return nil
}

func (r *autoRedirect) Close() error {
	err := common.Close(common.PtrOrNil(r.redirectServer))
	if r.nfqueueHandler != nil {
		r.nfqueueHandler.Close()
	}
	if r.useNFTables {
		_ = runInNetworkNamespace(r.tunOptions.NetNs, func() error {
			r.cleanupNFTables()
			r.cleanupRedirectRoutes()
			r.restoreRPFilter()
			return nil
		})
		if r.ownedNetworkMonitor {
			_ = r.networkMonitor.Close()
		}
	} else {
		r.cleanupIPTables()
		r.restoreRPFilter()
	}
	return err
}

func (r *autoRedirect) UpdateRouteAddressSet() {
	if r.useNFTables {
		err := runInNetworkNamespace(r.tunOptions.NetNs, r.nftablesUpdateRouteAddressSet)
		if err != nil {
			r.logger.Error("update route address set: ", err)
		}
	}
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
	r.useNFTables = true
	return nil
}

func (r *autoRedirect) redirectPort() uint16 {
	if r.customRedirectPort > 0 {
		return uint16(r.customRedirectPort)
	}
	return r.redirectServer.Port()
}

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

func (r *autoRedirect) packetMarkMask(mark uint32) uint32 {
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
	write := func(path string, value string, prepare func()) string {
		content, err := os.ReadFile(path)
		if err != nil {
			r.logger.Debug(E.Cause(err, "read ", path))
			return ""
		}
		previous := strings.TrimSpace(string(content))
		if previous == value {
			return ""
		}
		if prepare != nil {
			prepare()
		}
		err = os.WriteFile(path, []byte(value), 0o644)
		if err != nil {
			r.logger.Warn(E.Cause(err, "write ", path))
			return ""
		}
		return previous
	}
	if r.enableIPv4 {
		write("/proc/sys/net/ipv4/ip_forward", "1", nil)
		disableRPFilter := func(name string) {
			path := "/proc/sys/net/ipv4/conf/" + name + "/rp_filter"
			if previous := write(path, "0", nil); previous != "" {
				r.rpFilterRestore = append(r.rpFilterRestore, rpFilterState{path, previous})
			}
		}
		// devinet_copy_dflt_conf propagates default to interfaces until a per-interface write disables inheritance.
		disableRPFilter("default")
		entries, err := os.ReadDir("/proc/sys/net/ipv4/conf")
		if err != nil {
			r.logger.Debug(E.Cause(err, "read /proc/sys/net/ipv4/conf"))
		}
		for _, entry := range entries {
			if entry.Name() != "default" {
				disableRPFilter(entry.Name())
			}
		}
	}
	if r.enableIPv6 {
		write("/proc/sys/net/ipv6/conf/all/forwarding", "1", r.overruleAcceptRA)
	}
}

func (r *autoRedirect) restoreRPFilter() {
	for _, state := range r.rpFilterRestore {
		content, err := os.ReadFile(state.path)
		if err != nil {
			r.logger.Debug(E.Cause(err, "read ", state.path))
			continue
		}
		if strings.TrimSpace(string(content)) != "0" {
			continue
		}
		err = os.WriteFile(state.path, []byte(state.value), 0o644)
		if err != nil {
			r.logger.Warn(E.Cause(err, "restore ", state.path))
		}
	}
	r.rpFilterRestore = nil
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
