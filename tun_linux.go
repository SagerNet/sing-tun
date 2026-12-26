package tun

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/sagernet/netlink"
	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/rw"
	"github.com/sagernet/sing/common/shell"
	"github.com/sagernet/sing/common/x/list"

	"go4.org/netipx"
	"golang.org/x/sys/unix"
)

const OffloadOffset = virtioNetHdrLen

var _ LinuxTUN = (*NativeTun)(nil)

type NativeTun struct {
	tunFd               int
	tunFile             *os.File
	iovecsOutputDefault []unix.Iovec
	interfaceCallback   *list.Element[DefaultInterfaceUpdateCallback]
	networkCallback     *list.Element[NetworkUpdateCallback]
	routeAccess         sync.Mutex
	options             Options
	skippedRoutes       []netip.Prefix
	readAccess          sync.Mutex
	writeAccess         sync.Mutex
	vnetHdr             bool
	multiQueue          bool
	readBuffer          []byte
	rawConn             syscall.RawConn
	pendingPayload      []byte
	pendingOptions      GSOOptions
	pendingSegment      int
	vnetHdrWriteBuf     []byte
	groWriter           *groWriter
	gro                 groDisablementFlags
	txChecksumOffload   bool
}

func New(options Options) (Tun, error) {
	if options.FileDescriptor == 0 {
		return execInNetworkNamespace(options.NetNs, func() (Tun, error) {
			tunFd, multiQueue, err := open(options.Name, options.GSO, options.MultiQueue)
			if err != nil {
				return nil, E.Cause(err, "open tun")
			}
			tunLink, err := netlink.LinkByName(options.Name)
			if err != nil {
				return nil, E.Errors(err, unix.Close(tunFd))
			}
			nativeTun := &NativeTun{
				tunFd:      tunFd,
				tunFile:    os.NewFile(uintptr(tunFd), "tun"),
				options:    options,
				multiQueue: multiQueue,
			}
			err = nativeTun.configure(tunLink)
			if err != nil {
				return nil, E.Errors(err, unix.Close(tunFd))
			}
			return nativeTun, nil
		})
	}
	vnetHdrEnabled, err := checkVNETHDREnabled(options.FileDescriptor)
	if err != nil {
		return nil, E.Cause(err, "check IFF_VNET_HDR enabled")
	}
	err = unix.SetNonblock(options.FileDescriptor, true)
	if err != nil {
		return nil, E.Cause(err, "set nonblock")
	}
	nativeTun := &NativeTun{
		tunFd:   options.FileDescriptor,
		tunFile: os.NewFile(uintptr(options.FileDescriptor), "tun"),
		options: options,
	}
	if vnetHdrEnabled {
		err = nativeTun.enableGSO()
		if err != nil {
			if options.Logger != nil {
				options.Logger.Warn(err)
			}
		}
	}
	return nativeTun, nil
}

var controlPath string

func init() {
	const defaultTunPath = "/dev/net/tun"
	const androidTunPath = "/dev/tun"
	if rw.IsFile(androidTunPath) {
		controlPath = androidTunPath
	} else {
		controlPath = defaultTunPath
	}
}

// A persistent device created without IFF_MULTI_QUEUE refuses the flag with EINVAL
// (tun_set_iff), so the plain flags are retried and such a device stays single-queue.
func open(name string, vnetHdr bool, multiQueue bool) (int, bool, error) {
	flags := unix.IFF_TUN | unix.IFF_NO_PI
	if vnetHdr {
		flags |= unix.IFF_VNET_HDR
	}
	if multiQueue {
		fd, err := openTun(name, flags|unix.IFF_MULTI_QUEUE)
		if err == nil {
			return fd, true, nil
		}
		if !errors.Is(err, unix.EINVAL) {
			return -1, false, err
		}
	}
	fd, err := openTun(name, flags)
	if err != nil {
		return -1, false, err
	}
	return fd, false, nil
}

func openTun(name string, flags int) (int, error) {
	fd, err := unix.Open(controlPath, unix.O_RDWR, 0)
	if err != nil {
		return -1, E.Cause(err, "open ", controlPath)
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		unix.Close(fd)
		return -1, E.Cause(err, "create ifreq")
	}
	ifr.SetUint16(uint16(flags))
	err = unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr)
	if err != nil {
		unix.Close(fd)
		return -1, E.Cause(err, "TUNSETIFF")
	}
	err = unix.SetNonblock(fd, true)
	if err != nil {
		unix.Close(fd)
		return -1, E.Cause(err, "set nonblock")
	}
	return fd, nil
}

func (t *NativeTun) openQueue() (int, error) {
	if !t.multiQueue {
		return -1, E.New("tun device is not multi-queue")
	}
	flags := unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_MULTI_QUEUE
	if t.options.GSO {
		flags |= unix.IFF_VNET_HDR
	}
	var fd int
	err := runInNetworkNamespace(t.options.NetNs, func() error {
		var openErr error
		fd, openErr = openTun(t.options.Name, flags)
		return openErr
	})
	if err != nil {
		return -1, err
	}
	return fd, nil
}

func (t *NativeTun) configure(tunLink netlink.Link) error {
	err := netlink.LinkSetMTU(tunLink, int(t.options.MTU))
	if errors.Is(err, unix.EPERM) {
		return nil
	} else if err != nil {
		return E.Cause(err, "set mtu")
	}
	if !t.options.EXP_ExternalConfiguration {
		err = updateAddresses(tunLink, nil, slices.Concat(t.options.Inet4Address, t.options.Inet6Address))
		if err != nil {
			return err
		}
	}

	if t.options.GSO {
		vnetHdrEnabled, vnetErr := checkVNETHDREnabled(t.tunFd)
		if vnetErr != nil {
			if t.options.Logger != nil {
				t.options.Logger.Warn(E.Cause(vnetErr, "enable offload: check IFF_VNET_HDR enabled"))
			}
		} else if !vnetHdrEnabled {
			if t.options.Logger != nil {
				t.options.Logger.Warn("enable offload: IFF_VNET_HDR not enabled")
			}
		} else if vnetErr = t.enableGSO(); vnetErr != nil {
			if t.options.Logger != nil {
				t.options.Logger.Warn(vnetErr)
			}
		}
	}

	var rxChecksumOffload bool
	rxChecksumOffload, err = checkChecksumOffload(t.options.Name, unix.ETHTOOL_GRXCSUM)
	if err == nil && !rxChecksumOffload {
		_ = setChecksumOffload(t.options.Name, unix.ETHTOOL_SRXCSUM)
	}

	if t.options._TXChecksumOffload {
		var txChecksumOffload bool
		txChecksumOffload, err = checkChecksumOffload(t.options.Name, unix.ETHTOOL_GTXCSUM)
		if err != nil {
			return E.Cause(err, "check tx checksum offload")
		}
		if !txChecksumOffload {
			err = setChecksumOffload(t.options.Name, unix.ETHTOOL_STXCSUM)
			if err != nil {
				return E.Cause(err, "set tx checksum offload")
			}
		}
		t.txChecksumOffload = true
	}

	return nil
}

func (t *NativeTun) enableGSO() error {
	rawConn, err := t.tunFile.SyscallConn()
	if err != nil {
		return E.Cause(err, "enable offload: get raw conn")
	}
	t.rawConn = rawConn
	t.vnetHdr = true
	t.groWriter = &groWriter{flows: make(map[groFlowKey]*groPacket, idealBatchSize)}
	t.groWriter.writeFunc = t.groWriter.writev
	err = setTCPOffload(t.tunFd)
	if err != nil {
		if !(errors.Is(err, unix.EPERM) && t.options.FileDescriptor != 0) {
			if t.options.Logger != nil {
				t.options.Logger.Warn(E.Cause(err, "enable offload: set tcp offload"))
			}
			t.gro.disableTCPGRO()
			t.gro.disableUDPGRO()
		}
	} else if setUDPOffload(t.tunFd) != nil {
		t.gro.disableUDPGRO()
	}
	return nil
}

func (t *NativeTun) probeTCPGRO() error {
	probeAddr := netip.AddrFrom4([4]byte{127, 0, 0, 1})
	if len(t.options.Inet4Address) > 0 {
		probeAddr = t.options.Inet4Address[0].Addr()
	}
	ipPort := netip.AddrPortFrom(probeAddr, 0)
	fingerprint := []byte("sing-tun-probe-tun-gro")
	segmentSize := len(fingerprint)
	iphLen := 20
	tcphLen := 20
	totalLen := iphLen + tcphLen + segmentSize
	bufs := make([][]byte, 2)
	for i := range bufs {
		bufs[i] = make([]byte, virtioNetHdrLen+totalLen)
		ipv4H := header.IPv4(bufs[i][virtioNetHdrLen:])
		ipv4H.Encode(&header.IPv4Fields{
			SrcAddr:  ipPort.Addr(),
			DstAddr:  ipPort.Addr(),
			Protocol: unix.IPPROTO_TCP,
			// Use a zero value TTL as best effort means to reduce chance of
			// probe packet leaking further than it needs to.
			TTL:         0,
			TotalLength: uint16(totalLen),
		})
		tcpH := header.TCP(bufs[i][virtioNetHdrLen+iphLen:])
		tcpH.Encode(&header.TCPFields{
			SrcPort:    ipPort.Port(),
			DstPort:    ipPort.Port(),
			SeqNum:     1 + uint32(i*segmentSize),
			AckNum:     1,
			DataOffset: 20,
			Flags:      header.TCPFlagAck,
			WindowSize: 3000,
		})
		copy(bufs[i][virtioNetHdrLen+iphLen+tcphLen:], fingerprint)
		ipv4H.SetChecksum(^ipv4H.CalculateChecksum())
		pseudoCsum := header.PseudoHeaderChecksum(unix.IPPROTO_TCP, ipv4H.SourceAddressSlice(), ipv4H.DestinationAddressSlice(), uint16(tcphLen+segmentSize))
		pseudoCsum = checksum.Checksum(bufs[i][virtioNetHdrLen+iphLen+tcphLen:], pseudoCsum)
		tcpH.SetChecksum(^tcpH.CalculateChecksum(pseudoCsum))
	}
	_, err := t.BatchWrite(bufs, virtioNetHdrLen)
	if err != nil {
		return E.Cause(err, "batch write")
	}
	return nil
}

func (t *NativeTun) Name() (string, error) {
	var ifr [unix.IFNAMSIZ + 64]byte
	_, _, errno := unix.Syscall(
		unix.SYS_IOCTL,
		uintptr(t.tunFd),
		uintptr(unix.TUNGETIFF),
		uintptr(unsafe.Pointer(&ifr[0])),
	)
	if errno != 0 {
		return "", os.NewSyscallError("ioctl TUNGETIFF", errno)
	}
	return unix.ByteSliceToString(ifr[:]), nil
}

func (t *NativeTun) Start() error {
	if t.options.FileDescriptor == 0 {
		if !t.options.EXP_ExternalConfiguration && t.options.NetNs == "" {
			t.options.InterfaceMonitor.RegisterMyInterface(t.options.Name)
		}
		err := runInNetworkNamespace(t.options.NetNs, t.start)
		if err != nil {
			return err
		}
	}
	// The kernel rejects writes with EIO while the device is not up (tun_get_user),
	// so the probe must run after LinkSetUp.
	if t.vnetHdr && t.gro.canTCPGRO() {
		err := t.probeTCPGRO()
		if err != nil {
			t.gro.disableTCPGRO()
			t.gro.disableUDPGRO()
			if t.options.Logger != nil {
				t.options.Logger.Warn(E.Cause(err, "disabled TUN TCP & UDP GRO due to GRO probe error"))
			}
		}
	}
	return nil
}

func (t *NativeTun) start() error {
	tunLink, err := netlink.LinkByName(t.options.Name)
	if err != nil {
		return E.Cause(err, "find tun interface")
	}

	err = netlink.LinkSetUp(tunLink)
	if err != nil {
		return E.Cause(err, "set tun up")
	}

	if t.options.EXP_ExternalConfiguration {
		return nil
	}

	// The kernel uses max(all, interface) as the effective rp_filter value, so
	// writing loose mode here relaxes an inherited strict mode but tightens a
	// disabled one, where loose mode still drops replies whose source has no
	// route on any interface.
	rpFilter := 0
	for _, procPath := range []string{
		"/proc/sys/net/ipv4/conf/all/rp_filter",
		"/proc/sys/net/ipv4/conf/" + t.options.Name + "/rp_filter",
	} {
		content, readErr := os.ReadFile(procPath)
		if readErr != nil {
			continue
		}
		value, parseErr := strconv.Atoi(strings.TrimSpace(string(content)))
		if parseErr != nil {
			continue
		}
		rpFilter = max(rpFilter, value)
	}
	if rpFilter == 1 {
		_ = os.WriteFile("/proc/sys/net/ipv4/conf/"+t.options.Name+"/rp_filter", []byte("2"), 0o644)
	}

	if t.options.IPRoute2TableIndex == 0 {
		t.options.IPRoute2TableIndex = chooseRouteTableIndex()
	}

	routes, err := t.options.routes(tunLink)
	if err != nil {
		return E.Cause(err, "build routes")
	}
	err = t.addRoutes(routes)
	if err != nil {
		_ = removeRoutes(routes)
		return E.Cause(err, "set routes")
	}

	err = t.unsetRules()
	if err != nil {
		return E.Cause(err, "cleanup rules")
	}
	err = addRules(t.options.rules())
	if err != nil {
		_ = t.unsetRules()
		return E.Cause(err, "set rules")
	}

	if t.options.DNSModeOrDefault() != DNSModeDisabled && t.options.NetNs == "" {
		err = t.setSearchDomainForSystemdResolved()
		if err != nil {
			return E.Cause(err, "set search domain")
		}
	}

	if t.options.AutoRoute && runtime.GOOS == "android" {
		t.interfaceCallback = t.options.InterfaceMonitor.RegisterCallback(t.routeUpdate)
	}
	if t.options.NetworkMonitor != nil {
		t.networkCallback = t.options.NetworkMonitor.RegisterCallback(t.retrySkippedRoutes)
	}
	return nil
}

func (t *NativeTun) Close() error {
	if t.interfaceCallback != nil {
		t.options.InterfaceMonitor.UnregisterCallback(t.interfaceCallback)
	}
	if t.networkCallback != nil {
		t.options.NetworkMonitor.UnregisterCallback(t.networkCallback)
	}
	t.routeAccess.Lock()
	defer t.routeAccess.Unlock()
	t.skippedRoutes = nil
	if t.options.FileDescriptor != 0 || t.options.EXP_ExternalConfiguration {
		return common.Close(common.PtrOrNil(t.tunFile))
	}
	if t.options.DNSModeOrDefault() != DNSModeDisabled && t.options.NetNs == "" {
		t.unsetSearchDomainForSystemdResolved()
	}
	return E.Errors(runInNetworkNamespace(t.options.NetNs, func() error {
		tunLink, err := netlink.LinkByName(t.options.Name)
		if err != nil {
			return E.Errors(E.Cause(err, "find tun interface"), t.unsetRules())
		}
		routes, err := t.options.routes(tunLink)
		addresses := slices.Concat(t.options.Inet4Address, t.options.Inet6Address)
		return E.Errors(t.unsetRules(), err, removeRoutes(routes), updateAddresses(tunLink, addresses, nil))
	}), common.Close(common.PtrOrNil(t.tunFile)))
}

func (t *NativeTun) Read(p []byte) (n int, err error) {
	if !t.vnetHdr {
		return t.tunFile.Read(p)
	}
	var sizes [1]int
	_, err = t.BatchRead([][]byte{p}, 0, sizes[:])
	return sizes[0], err
}

func parseVirtioRead(in []byte) ([]byte, GSOOptions, error) {
	var hdr virtioNetHdr
	err := hdr.decode(in)
	if err != nil {
		return nil, GSOOptions{}, err
	}
	in = in[virtioNetHdrLen:]

	options, err := hdr.toGSOOptions()
	if err != nil {
		return nil, GSOOptions{}, err
	}

	// Don't trust HdrLen from the kernel as it can be equal to the length
	// of the entire first packet when the kernel is handling it as part of a
	// FORWARD path. Instead, parse the transport header length and add it onto
	// CsumStart, which is synonymous for IP header length.
	if options.GSOType == GSOUDPL4 {
		options.HdrLen = options.CsumStart + 8
	} else if options.GSOType != GSONone {
		if len(in) <= int(options.CsumStart+12) {
			return nil, GSOOptions{}, errors.New("packet is too short")
		}

		tcpHLen := uint16(in[options.CsumStart+12] >> 4 * 4)
		if tcpHLen < 20 || tcpHLen > 60 {
			// A TCP header must be between 20 and 60 bytes in length.
			return nil, GSOOptions{}, fmt.Errorf("tcp header len is invalid: %d", tcpHLen)
		}
		options.HdrLen = options.CsumStart + tcpHLen
	}

	return in, options, nil
}

func (t *NativeTun) Write(p []byte) (n int, err error) {
	if t.vnetHdr {
		_, err = t.BatchWrite([][]byte{p}, virtioNetHdrLen)
		if err != nil {
			return
		}
		n = len(p)
		return
	}
	return t.tunFile.Write(p)
}

func (t *NativeTun) FrontHeadroom() int {
	if t.vnetHdr {
		return virtioNetHdrLen
	}
	return 0
}

func (t *NativeTun) BatchSize() int {
	if !t.vnetHdr {
		return 1
	}
	/* // Not works on some devices: https://github.com/SagerNet/sing-box/issues/1605
	batchSize := int(gsoMaxSize/t.options.MTU) * 2
	if batchSize > idealBatchSize {
		batchSize = idealBatchSize
	}
	return batchSize*/
	return idealBatchSize
}

func (t *NativeTun) BatchRead(buffers [][]byte, offset int, readN []int) (int, error) {
	t.readAccess.Lock()
	defer t.readAccess.Unlock()
	if t.readBuffer == nil {
		t.readBuffer = make([]byte, virtioNetHdrLen+gsoMaxSize)
	}
	var used int
	for used < len(buffers) {
		if t.pendingPayload == nil {
			var (
				readLength int
				err        error
			)
			if used == 0 {
				readLength, err = t.tunFile.Read(t.readBuffer)
				if err != nil {
					return 0, err
				}
			} else {
				readLength, err = t.readNonblocking(t.readBuffer)
				if err != nil || readLength == 0 {
					break
				}
			}
			t.pendingPayload, t.pendingOptions, err = parseVirtioRead(t.readBuffer[:readLength])
			if err != nil {
				continue
			}
			t.pendingSegment = 0
		}
		count, err := GSOSplit(t.pendingPayload, t.pendingOptions, t.pendingSegment, buffers[used:], readN[used:], offset)
		used += count
		if errors.Is(err, ErrTooManySegments) {
			t.pendingSegment += count
			break
		}
		t.pendingPayload = nil
	}
	return used, nil
}

func (t *NativeTun) readNonblocking(buffer []byte) (int, error) {
	var (
		readLength int
		readErr    error
	)
	controlErr := t.rawConn.Read(func(fd uintptr) bool {
		readLength, readErr = syscall.Read(int(fd), buffer)
		return true
	})
	if controlErr != nil {
		return 0, controlErr
	}
	if readErr != nil {
		if readErr == syscall.EAGAIN {
			return 0, nil
		}
		return 0, readErr
	}
	return readLength, nil
}

type groWriter struct {
	flows     map[groFlowKey]*groPacket
	packets   [idealBatchSize]groPacket
	iovecs    [idealBatchSize]unix.Iovec
	writeFunc func(uintptr) bool
	count     int
	written   int
	errno     syscall.Errno
}

func (w *groWriter) writev(fd uintptr) bool {
	for {
		n, _, errno := unix.Syscall(unix.SYS_WRITEV, fd, uintptr(unsafe.Pointer(&w.iovecs[0])), uintptr(w.count))
		if errno == unix.EINTR {
			continue
		}
		w.written, w.errno = int(n), errno
		return errno != unix.EAGAIN
	}
}

func (w *groWriter) writePacket(conn syscall.RawConn, packet *groPacket) (int, error) {
	err := packet.prepareGSO()
	if err != nil {
		return 0, err
	}
	w.count = 0
	for segment := packet; segment != nil; segment = segment.next {
		vector := &w.iovecs[w.count]
		vector.Base = &segment.frame[0]
		vector.SetLen(len(segment.frame))
		w.count++
	}
	err = conn.Write(w.writeFunc)
	clear(w.iovecs[:w.count])
	if err != nil {
		return 0, err
	}
	if w.errno != 0 {
		return 0, os.NewSyscallError("writev", w.errno)
	}
	if w.written != packet.length+virtioNetHdrLen {
		return w.written, io.ErrShortWrite
	}
	return w.written, nil
}

func (t *NativeTun) BatchWrite(buffers [][]byte, offset int) (int, error) {
	t.writeAccess.Lock()
	defer t.writeAccess.Unlock()
	if t.vnetHdr {
		for _, b := range buffers {
			if offset < virtioNetHdrLen || offset >= len(b) {
				return 0, E.New("invalid offset")
			}
		}
		defer clear(t.groWriter.packets[:min(len(buffers), idealBatchSize)])
	}
	var (
		errs  error
		total int
	)
	for batch := range slices.Chunk(buffers, idealBatchSize) {
		if t.vnetHdr {
			t.groWriter.coalesce(batch, offset, t.gro)
		}
		for i, b := range batch {
			var n int
			var err error
			if !t.vnetHdr {
				n, err = t.tunFile.Write(b[offset:])
			} else {
				packet := &t.groWriter.packets[i]
				if packet.length == 0 {
					continue
				}
				if packet.next == nil {
					n, err = t.tunFile.Write(packet.frame)
				} else {
					n, err = t.groWriter.writePacket(t.rawConn, packet)
				}
			}
			if errors.Is(err, syscall.EBADFD) {
				return total, os.ErrClosed
			}
			if err != nil {
				errs = errors.Join(errs, err)
			} else {
				total += n
			}
		}
	}
	return total, errs
}

func (t *NativeTun) TXChecksumOffload() bool {
	return t.txChecksumOffload
}

func (t *NativeTun) rawFileDescriptor() int {
	return t.tunFd
}

// os.NewFile registers a non-blocking descriptor with the runtime poller, which then wakes an
// idle thread for every packet the engine loop is already waiting for on its own epoll.
func (t *NativeTun) detachRuntimePoller() error {
	duplicated, err := unix.FcntlInt(uintptr(t.tunFd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return err
	}
	previous := t.tunFile
	t.tunFd = duplicated
	t.tunFile = newUnpolledFile(duplicated, "tun")
	t.rawConn, err = t.tunFile.SyscallConn()
	return E.Errors(err, previous.Close())
}

func (t *NativeTun) vnetHeaderEnabled() (bool, error) {
	return checkVNETHDREnabled(t.tunFd)
}

func prefixToIPNet(prefix netip.Prefix) *net.IPNet {
	return &net.IPNet{
		IP:   prefix.Addr().AsSlice(),
		Mask: net.CIDRMask(prefix.Bits(), prefix.Addr().BitLen()),
	}
}

func updateAddresses(tunLink netlink.Link, previous, addresses []netip.Prefix) error {
	removed := difference(previous, addresses)
	for _, address := range removed {
		err := netlink.AddrDel(tunLink, &netlink.Addr{IPNet: prefixToIPNet(address)})
		if err != nil && !errors.Is(err, unix.EADDRNOTAVAIL) {
			return E.Cause(err, "delete address ", address)
		}
	}
	if len(removed) > 0 && len(addresses) > 0 {
		// Linux can remove secondary IPv4 addresses together with the primary address of a subnet.
		installed, err := netlink.AddrList(tunLink, netlink.FAMILY_ALL)
		if err != nil {
			return E.Cause(err, "list addresses")
		}
		previous = common.Map(installed, func(it netlink.Addr) netip.Prefix {
			prefix, _ := netipx.FromStdIPNet(it.IPNet)
			return prefix
		})
	}
	for _, address := range difference(addresses, previous) {
		addr := netlink.Addr{IPNet: prefixToIPNet(address)}
		if address.Addr().Is6() {
			// Linux briefly leaves even NOARP TUN addresses tentative and may select a source from another interface.
			addr.Flags = unix.IFA_F_NODAD
		}
		err := netlink.AddrAdd(tunLink, &addr)
		if err != nil && !errors.Is(err, unix.EEXIST) {
			return E.Cause(err, "add address ", address)
		}
	}
	return nil
}

func (t *NativeTun) UpdateOptions(tunOptions Options) error {
	if t.options.FileDescriptor > 0 {
		return nil
	} else if t.options.EXP_ExternalConfiguration {
		t.options = tunOptions
		return nil
	}
	if tunOptions.IPRoute2TableIndex == 0 {
		tunOptions.IPRoute2TableIndex = t.options.IPRoute2TableIndex
	}
	t.routeAccess.Lock()
	defer t.routeAccess.Unlock()
	return runInNetworkNamespace(t.options.NetNs, func() error {
		tunLink, err := netlink.LinkByName(t.options.Name)
		if err != nil {
			return E.Cause(err, "find tun interface")
		}
		oldAddresses := slices.Concat(t.options.Inet4Address, t.options.Inet6Address)
		addresses := slices.Concat(tunOptions.Inet4Address, tunOptions.Inet6Address)
		oldRoutes, err := t.options.routes(tunLink)
		if err != nil {
			return err
		}
		routes, err := tunOptions.routes(tunLink)
		if err != nil {
			return err
		}
		oldRules, rules := t.options.rules(), tunOptions.rules()
		for _, rule := range ruleDifference(oldRules, rules) {
			err = netlink.RuleDel(rule)
			if err != nil {
				return E.Cause(err, "delete rule ", rule)
			}
		}
		err = removeRoutes(difference(oldRoutes, routes))
		if err != nil {
			return err
		}
		refreshRoutes := len(routes) > 0 && len(difference(t.options.Inet4Address, tunOptions.Inet4Address)) > 0
		t.options = tunOptions
		err = updateAddresses(tunLink, oldAddresses, addresses)
		if err != nil {
			return err
		}
		if refreshRoutes {
			// Removing the last IPv4 address also drops the interface's IPv4 routes, including those in policy routing tables.
			oldRoutes, err = installedRoutes(tunLink)
			if err != nil {
				return err
			}
		}
		err = t.addRoutes(slices.Concat(difference(routes, oldRoutes), common.Filter(routes, func(route linuxRoute) bool {
			return route.table == unix.RT_TABLE_MAIN
		})))
		if err != nil {
			return err
		}
		return addRules(ruleDifference(rules, oldRules))
	})
}

type linuxRoute struct {
	destination netip.Prefix
	gateway     netip.Addr
	linkIndex   int
	table       int
	scope       netlink.Scope
}

func (r linuxRoute) netlinkRoute() *netlink.Route {
	return &netlink.Route{
		Dst:       prefixToIPNet(r.destination),
		Gw:        r.gateway.AsSlice(),
		LinkIndex: r.linkIndex,
		Table:     r.table,
		Scope:     r.scope,
	}
}

func installedRoutes(tunLink netlink.Link) ([]linuxRoute, error) {
	filter := &netlink.Route{Table: unix.RT_TABLE_UNSPEC, LinkIndex: tunLink.Attrs().Index}
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_ALL, filter, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_OIF)
	if err != nil {
		return nil, E.Cause(err, "list routes")
	}
	return common.Map(routes, func(it netlink.Route) linuxRoute {
		if it.Dst == nil {
			it.Dst = defaultDestination(it.Family)
		}
		destination, _ := netipx.FromStdIPNet(it.Dst)
		gateway, _ := netipx.FromStdIP(it.Gw)
		return linuxRoute{destination: destination, gateway: gateway, linkIndex: it.LinkIndex, table: it.Table, scope: it.Scope}
	}), nil
}

func (o *Options) routes(tunLink netlink.Link) ([]linuxRoute, error) {
	interfaceRanges, err := o.BuildInterfaceRouteRanges()
	if err != nil {
		return nil, E.Cause(err, "build interface route ranges")
	}
	o = o.autoRouteOptions()
	routeRanges, err := o.BuildAutoRouteRanges(false)
	if err != nil {
		return nil, E.Cause(err, "build auto route ranges")
	}
	if !o.AutoRoute && len(o.Inet6Address) > 0 && len(o.Inet6RouteAddress) == 0 {
		routeRanges = append(routeRanges, netip.PrefixFrom(netip.IPv6Unspecified(), 0))
	}
	if o.AutoRedirectMarkMode && o.DNSModeOrDefault() == DNSModeHijack {
		for _, family := range []struct {
			customized bool
			dnsAddress func() ([]netip.Addr, error)
		}{
			{len(o.Inet4RouteAddress) > 0 || len(o.Inet4RouteExcludeAddress) > 0, o.Inet4DNSAddress},
			{len(o.Inet6RouteAddress) > 0 || len(o.Inet6RouteExcludeAddress) > 0, o.Inet6DNSAddress},
		} {
			if !family.customized {
				continue
			}
			dnsServers, err := family.dnsAddress()
			if err != nil {
				return nil, err
			}
			if len(dnsServers) == 0 || common.Any(routeRanges, func(it netip.Prefix) bool {
				return it.Contains(dnsServers[0])
			}) {
				continue
			}
			routeRanges = append(routeRanges, netip.PrefixFrom(dnsServers[0], dnsServers[0].BitLen()))
		}
	}
	gateway4, gateway6 := o.Inet4GatewayAddr(), o.Inet6GatewayAddr()
	routes := common.Map(routeRanges, func(it netip.Prefix) linuxRoute {
		gateway := gateway4
		if it.Addr().Is6() {
			gateway = gateway6
		}
		if gateway.IsUnspecified() {
			gateway = netip.Addr{}
		}
		return linuxRoute{destination: it, gateway: gateway, linkIndex: tunLink.Attrs().Index, table: o.IPRoute2TableIndex}
	})
	for _, destination := range common.Uniq(interfaceRanges) {
		route := linuxRoute{destination: destination, linkIndex: tunLink.Attrs().Index, table: unix.RT_TABLE_MAIN}
		if destination.Addr().Is4() {
			route.scope = netlink.SCOPE_LINK
		}
		routes = append(routes, route)
	}
	return routes, nil
}

func nextIndex6() int {
	ruleList, err := netlink.RuleList(netlink.FAMILY_V6)
	if err != nil {
		return -1
	}
	var minIndex int
	for _, rule := range ruleList {
		if rule.Priority > redirectRouteRulePriority && (minIndex == 0 || rule.Priority < minIndex) {
			minIndex = rule.Priority
		}
	}
	return max(minIndex-1, redirectRouteRulePriority+1)
}

func (o *Options) rules() []*netlink.Rule {
	if !o.AutoRoute {
		if len(o.Inet6Address) > 0 {
			it := netlink.NewRule()
			it.Table = o.IPRoute2TableIndex
			it.Family = unix.AF_INET6
			it.OifName = o.Name
			return []*netlink.Rule{it}
		}
		return nil
	}

	p4 := len(o.Inet4Address) > 0
	p6 := len(o.Inet6Address) > 0
	if !p4 && !p6 {
		return nil
	}

	var rules []*netlink.Rule
	var it *netlink.Rule

	excludeRanges := o.ExcludedRanges()

	ruleStart := o.IPRoute2RuleIndex
	priority := ruleStart
	priority6 := priority

	if o.AutoRedirectMarkMode {
		inputMark := effectiveMark(o.AutoRedirectInputMark, DefaultAutoRedirectInputMark, DefaultAutoRedirectInputMarkAndroid)
		outputMark := effectiveMark(o.AutoRedirectOutputMark, DefaultAutoRedirectOutputMark, DefaultAutoRedirectOutputMarkAndroid)
		resetMark := effectiveMark(o.AutoRedirectResetMark, DefaultAutoRedirectResetMark, DefaultAutoRedirectResetMarkAndroid)
		var (
			outputMarkMask int
			inputMarkMask  int
		)
		if runtime.GOOS == "android" {
			markMask := int(int32(inputMark | outputMark | resetMark))
			outputMarkMask = markMask
			inputMarkMask = markMask
		} else {
			outputMarkMask = int(int32(autoRedirectOutputMarkMask(inputMark, outputMark, resetMark)))
			inputMarkMask = -1
		}
		if p4 {
			it = netlink.NewRule()
			it.Priority = priority
			it.Mark = outputMark
			it.MarkSet = true
			it.Mask = outputMarkMask
			it.Goto = priority + 2
			it.Family = unix.AF_INET
			rules = append(rules, it)
			priority++

			it = netlink.NewRule()
			it.Priority = priority
			it.Mark = inputMark
			it.MarkSet = true
			it.Mask = inputMarkMask
			it.Table = o.IPRoute2TableIndex
			it.Family = unix.AF_INET
			rules = append(rules, it)
			priority++

			it = netlink.NewRule()
			it.Priority = priority
			it.Family = unix.AF_INET
			rules = append(rules, it)
		}
		if p6 {
			it = netlink.NewRule()
			it.Priority = priority6
			it.Mark = outputMark
			it.MarkSet = true
			it.Mask = outputMarkMask
			it.Goto = priority6 + 2
			it.Family = unix.AF_INET6
			rules = append(rules, it)
			priority6++

			it = netlink.NewRule()
			it.Priority = priority6
			it.Mark = inputMark
			it.MarkSet = true
			it.Mask = inputMarkMask
			it.Table = o.IPRoute2TableIndex
			it.Family = unix.AF_INET6
			rules = append(rules, it)
			priority6++

			it = netlink.NewRule()
			it.Priority = priority6
			it.Family = unix.AF_INET6
			rules = append(rules, it)
		}
		if p4 {
			it = netlink.NewRule()
			it.Priority = o.IPRoute2AutoRedirectFallbackRuleIndex
			it.Mark = outputMark
			it.MarkSet = true
			it.Mask = outputMarkMask
			it.Invert = true
			it.Table = o.IPRoute2TableIndex
			it.Family = unix.AF_INET
			rules = append(rules, it)
		}
		if p6 {
			it = netlink.NewRule()
			it.Priority = o.IPRoute2AutoRedirectFallbackRuleIndex
			it.Mark = outputMark
			it.MarkSet = true
			it.Mask = outputMarkMask
			it.Invert = true
			it.Table = o.IPRoute2TableIndex
			it.Family = unix.AF_INET6
			rules = append(rules, it)
		}
		return rules
	}

	nopPriority := ruleStart + 10
	for _, excludePort := range t.options.ExcludeSrcPort {
		if p4 {
			it = netlink.NewRule()
			it.Priority = priority
			it.Sport = netlink.NewRulePortRange(excludePort.Start, excludePort.End)
			it.Goto = nopPriority
			it.Family = unix.AF_INET
			rules = append(rules, it)
		}
		if p6 {
			it = netlink.NewRule()
			it.Priority = priority6
			it.Sport = netlink.NewRulePortRange(excludePort.Start, excludePort.End)
			it.Goto = nopPriority
			it.Family = unix.AF_INET6
			rules = append(rules, it)
		}
	}
	for _, excludePort := range t.options.ExcludeDstPort {
		if p4 {
			it = netlink.NewRule()
			it.Priority = priority
			it.Dport = netlink.NewRulePortRange(excludePort.Start, excludePort.End)
			it.Goto = nopPriority
			it.Family = unix.AF_INET
			rules = append(rules, it)
		}
		if p6 {
			it = netlink.NewRule()
			it.Priority = priority6
			it.Dport = netlink.NewRulePortRange(excludePort.Start, excludePort.End)
			it.Goto = nopPriority
			it.Family = unix.AF_INET6
			rules = append(rules, it)
		}
	}
	for _, excludeRange := range excludeRanges {
		if p4 {
			it = netlink.NewRule()
			it.Priority = priority
			it.UIDRange = netlink.NewRuleUIDRange(excludeRange.Start, excludeRange.End)
			it.Goto = nopPriority
			it.Family = unix.AF_INET
			rules = append(rules, it)
		}
		if p6 {
			it = netlink.NewRule()
			it.Priority = priority6
			it.UIDRange = netlink.NewRuleUIDRange(excludeRange.Start, excludeRange.End)
			it.Goto = nopPriority
			it.Family = unix.AF_INET6
			rules = append(rules, it)
		}
	}
	if len(t.options.ExcludeSrcPort) > 0 || len(t.options.ExcludeDstPort) > 0 || len(excludeRanges) > 0 {
		if p4 {
			priority++
		}
		if p6 {
			priority6++
		}
	}
	if len(o.IncludeInterface) > 0 {
		matchPriority := priority + 2
		matchPriority6 := priority6 + 2
		for _, includeInterface := range o.IncludeInterface {
			if p4 {
				it = netlink.NewRule()
				it.Priority = priority
				it.IifName = includeInterface
				it.Goto = matchPriority
				it.Family = unix.AF_INET
				rules = append(rules, it)
			}
			if p6 {
				it = netlink.NewRule()
				it.Priority = priority6
				it.IifName = includeInterface
				it.Goto = matchPriority6
				it.Family = unix.AF_INET6
				rules = append(rules, it)
			}
		}
		if p4 {
			priority++
		}
		if p6 {
			priority6++
		}
		if p4 {
			it = netlink.NewRule()
			it.Priority = priority
			it.Family = unix.AF_INET
			it.Goto = nopPriority
			rules = append(rules, it)
			priority++

			it = netlink.NewRule()
			it.Priority = matchPriority
			it.Family = unix.AF_INET
			rules = append(rules, it)
			priority++
		}
		if p6 {
			it = netlink.NewRule()
			it.Priority = priority6
			it.Family = unix.AF_INET6
			it.Goto = nopPriority
			rules = append(rules, it)
			priority6++

			it = netlink.NewRule()
			it.Priority = matchPriority6
			it.Family = unix.AF_INET6
			rules = append(rules, it)
			priority6++
		}
	} else if len(o.ExcludeInterface) > 0 {
		for _, excludeInterface := range o.ExcludeInterface {
			if p4 {
				it = netlink.NewRule()
				it.Priority = priority
				it.IifName = excludeInterface
				it.Goto = nopPriority
				it.Family = unix.AF_INET
				rules = append(rules, it)
			}
			if p6 {
				it = netlink.NewRule()
				it.Priority = priority6
				it.IifName = excludeInterface
				it.Goto = nopPriority
				it.Family = unix.AF_INET6
				rules = append(rules, it)
			}
		}

		if p4 {
			priority++
		}
		if p6 {
			priority6++
		}
	}

	if runtime.GOOS == "android" && o.InterfaceMonitor.AndroidVPNEnabled() {
		const protectedFromVPN = 0x20000
		if p4 {
			it = netlink.NewRule()
			if o.InterfaceMonitor.OverrideAndroidVPN() {
				it.Mark = protectedFromVPN
				it.MarkSet = true
			}
			it.Mask = protectedFromVPN
			it.Priority = priority
			it.Family = unix.AF_INET
			it.Goto = nopPriority
			rules = append(rules, it)
			priority++
		}
		if p6 {
			it = netlink.NewRule()
			if o.InterfaceMonitor.OverrideAndroidVPN() {
				it.Mark = protectedFromVPN
				it.MarkSet = true
			}
			it.Mask = protectedFromVPN
			it.Family = unix.AF_INET6
			it.Priority = priority6
			it.Goto = nopPriority
			rules = append(rules, it)
			priority6++
		}
	}

	if o.StrictRoute {
		if !p4 {
			it = netlink.NewRule()
			it.Priority = priority
			it.Family = unix.AF_INET
			it.Type = unix.FR_ACT_UNREACHABLE
			rules = append(rules, it)
			priority++
		}
		if !p6 {
			it = netlink.NewRule()
			it.Priority = priority6
			it.Family = unix.AF_INET6
			it.Type = unix.FR_ACT_UNREACHABLE
			rules = append(rules, it)
			priority6++
		}
	}

	inet4Prefixes := common.Uniq(common.Map(o.Inet4Address, netip.Prefix.Masked))
	if runtime.GOOS != "android" {
		if p4 {
			for _, prefix := range inet4Prefixes {
				it = netlink.NewRule()
				it.Priority = priority
				it.Dst = prefix
				it.Table = o.IPRoute2TableIndex
				it.Family = unix.AF_INET
				rules = append(rules, it)
			}
			priority++

			it = netlink.NewRule()
			it.Priority = priority
			it.Table = o.IPRoute2TableIndex
			it.SuppressPrefixlen = 0
			it.Family = unix.AF_INET
			rules = append(rules, it)
			priority++
		}
		if p6 {
			it = netlink.NewRule()
			it.Priority = priority6
			it.Table = o.IPRoute2TableIndex
			it.SuppressPrefixlen = 0
			it.Family = unix.AF_INET6
			rules = append(rules, it)
			priority6++
		}
		if p4 {
			it = netlink.NewRule()
			it.Priority = priority
			it.Invert = true
			it.Dport = netlink.NewRulePortRange(53, 53)
			it.Table = unix.RT_TABLE_MAIN
			it.SuppressPrefixlen = 0
			it.Family = unix.AF_INET
			rules = append(rules, it)
		}
		if p6 {
			it = netlink.NewRule()
			it.Priority = priority6
			it.Invert = true
			it.Dport = netlink.NewRulePortRange(53, 53)
			it.Table = unix.RT_TABLE_MAIN
			it.SuppressPrefixlen = 0
			it.Family = unix.AF_INET6
			rules = append(rules, it)
		}
	}
	if p4 {
		it = netlink.NewRule()
		it.Priority = priority
		it.IifName = o.Name
		it.Goto = nopPriority
		it.Family = unix.AF_INET
		rules = append(rules, it)
		priority++

		it = netlink.NewRule()
		it.Priority = priority
		it.Invert = true
		it.IifName = "lo"
		it.Table = o.IPRoute2TableIndex
		it.Family = unix.AF_INET
		rules = append(rules, it)

		it = netlink.NewRule()
		it.Priority = priority
		it.IifName = "lo"
		it.Src = netip.PrefixFrom(netip.IPv4Unspecified(), 32)
		it.Table = o.IPRoute2TableIndex
		it.Family = unix.AF_INET
		rules = append(rules, it)

		for _, prefix := range inet4Prefixes {
			it = netlink.NewRule()
			it.Priority = priority
			it.IifName = "lo"
			it.Src = prefix
			it.Table = o.IPRoute2TableIndex
			it.Family = unix.AF_INET
			rules = append(rules, it)
		}
		// priority++
	}
	if p6 {
		it = netlink.NewRule()
		it.Priority = priority6
		it.IifName = o.Name
		it.Goto = nopPriority
		it.Family = unix.AF_INET6
		rules = append(rules, it)
		priority6++

		for _, prefix := range common.Uniq(common.Map(o.Inet6Address, netip.Prefix.Masked)) {
			it = netlink.NewRule()
			it.Priority = priority6
			it.IifName = "lo"
			it.Src = prefix
			it.Table = o.IPRoute2TableIndex
			it.Family = unix.AF_INET6
			rules = append(rules, it)
		}
		priority6++

		it = netlink.NewRule()
		it.Priority = priority6
		it.IifName = "lo"
		it.Src = netip.PrefixFrom(netip.IPv6Unspecified(), 1)
		it.Goto = nopPriority
		it.Family = unix.AF_INET6
		rules = append(rules, it)

		it = netlink.NewRule()
		it.Priority = priority6
		it.IifName = "lo"
		it.Src = netip.PrefixFrom(netip.AddrFrom16([16]byte{0: 128}), 1)
		it.Goto = nopPriority
		it.Family = unix.AF_INET6
		rules = append(rules, it)
		priority6++

		it = netlink.NewRule()
		it.Priority = priority6
		it.Table = o.IPRoute2TableIndex
		it.Family = unix.AF_INET6
		rules = append(rules, it)
		// priority6++
	}
	if p4 {
		it = netlink.NewRule()
		it.Priority = nopPriority
		it.Family = unix.AF_INET
		rules = append(rules, it)
	}
	if p6 {
		it = netlink.NewRule()
		it.Priority = nopPriority
		it.Family = unix.AF_INET6
		rules = append(rules, it)
	}
	return rules
}

func (t *NativeTun) retrySkippedRoutes() {
	t.routeAccess.Lock()
	defer t.routeAccess.Unlock()
	if len(t.skippedRoutes) == 0 {
		return
	}
	err := runInNetworkNamespace(t.options.NetNs, func() error {
		tunLink, err := netlink.LinkByName(t.options.Name)
		if err != nil {
			return E.Cause(err, "find tun interface")
		}
		routes, err := t.options.routes(tunLink)
		if err != nil {
			return err
		}
		return t.addRoutes(common.Filter(routes, func(route linuxRoute) bool {
			return route.table == unix.RT_TABLE_MAIN
		}))
	})
	if err != nil && t.options.Logger != nil {
		t.options.Logger.Error(E.Cause(err, "retry skipped routes"))
	}
}

func (t *NativeTun) addRoutes(routes []linuxRoute) error {
	var (
		mainRoutes map[netip.Prefix][]int
		skipped    []netip.Prefix
	)
	for _, route := range routes {
		if route.table == unix.RT_TABLE_MAIN {
			if mainRoutes == nil {
				var err error
				mainRoutes, err = listMainRoutes()
				if err != nil {
					return err
				}
			}
			links := mainRoutes[route.destination]
			if slices.Contains(links, route.linkIndex) {
				continue
			}
			if len(links) > 0 {
				if t.options.Logger != nil && !slices.Contains(t.skippedRoutes, route.destination) && !slices.Contains(skipped, route.destination) {
					t.options.Logger.Warn("skip route ", route.destination, ": already routed by another interface")
				}
				skipped = append(skipped, route.destination)
				continue
			}
		}
		err := netlink.RouteAdd(route.netlinkRoute())
		if err != nil {
			return E.Cause(err, "add route ", route.destination)
		}
		if mainRoutes != nil && route.table == unix.RT_TABLE_MAIN {
			mainRoutes[route.destination] = append(mainRoutes[route.destination], route.linkIndex)
		}
	}
	t.skippedRoutes = skipped
	return nil
}

func listMainRoutes() (map[netip.Prefix][]int, error) {
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_ALL, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return nil, E.Cause(err, "list main routes")
	}
	mainRoutes := make(map[netip.Prefix][]int, len(routes))
	for _, route := range routes {
		if route.Dst == nil {
			route.Dst = defaultDestination(route.Family)
		}
		destination, _ := netipx.FromStdIPNet(route.Dst)
		mainRoutes[destination] = append(mainRoutes[destination], route.LinkIndex)
	}
	return mainRoutes, nil
}

func removeRoutes(routes []linuxRoute) error {
	var err error
	for _, route := range routes {
		deleteErr := netlink.RouteDel(route.netlinkRoute())
		if route.table == unix.RT_TABLE_MAIN && errors.Is(deleteErr, unix.ESRCH) {
			continue
		}
		if deleteErr != nil {
			err = E.Errors(err, E.Cause(deleteErr, "delete route ", route.destination))
		}
	}
	return err
}

func ruleDifference(rules, excluded []*netlink.Rule) []*netlink.Rule {
	return common.Filter(rules, func(rule *netlink.Rule) bool {
		return !slices.ContainsFunc(excluded, func(other *netlink.Rule) bool {
			return reflect.DeepEqual(rule, other)
		})
	})
}

func addRules(rules []*netlink.Rule) error {
	var uidRangeChecked bool
	for i, rule := range rules {
		if rule.Priority < 0 {
			rule.Priority = nextIndex6()
		}
		err := netlink.RuleAdd(rule)
		if err != nil {
			if rule.Type == unix.FR_ACT_UNREACHABLE && errors.Is(err, unix.EAFNOSUPPORT) {
				socketFd, socketErr := unix.Socket(rule.Family, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
				if socketErr == nil {
					unix.Close(socketFd)
				} else if errors.Is(socketErr, unix.EAFNOSUPPORT) {
					continue
				}
			}
			return E.Cause(err, "add rule ", i, "/", len(rules))
		}
		if rule.UIDRange != nil && !uidRangeChecked {
			uidRangeChecked = true
			installedRules, listErr := netlink.RuleListFiltered(rule.Family, &netlink.Rule{Priority: rule.Priority}, netlink.RT_FILTER_PRIORITY)
			if listErr == nil && !slices.ContainsFunc(installedRules, func(it netlink.Rule) bool {
				return it.UIDRange != nil
			}) {
				return E.New("uid range rules are not supported by the kernel (Linux 4.10 or later is required)")
			}
		}
	}
	return nil
}

func (t *NativeTun) unsetRules() error {
	if t.options.FileDescriptor > 0 {
		return nil
	}
	if !t.options.AutoRoute && len(t.options.Inet6Address) > 0 && t.options.IPRoute2TableIndex != 0 {
		ruleToDel := netlink.NewRule()
		ruleToDel.Family = unix.AF_INET6
		ruleToDel.OifName = t.options.Name
		ruleToDel.Table = t.options.IPRoute2TableIndex
		err := netlink.RuleDel(ruleToDel)
		if err != nil && !errors.Is(err, unix.ENOENT) {
			return E.Cause(err, "unset rule6")
		}
	}
	if t.options.AutoRoute {
		ruleList, err := netlink.RuleList(netlink.FAMILY_ALL)
		if err != nil {
			return E.Cause(err, "list rules")
		}
		for _, rule := range ruleList {
			ruleStart := t.options.IPRoute2RuleIndex
			ruleEnd := ruleStart + 10
			fallbackRule := t.options.AutoRedirectMarkMode && rule.Priority == t.options.IPRoute2AutoRedirectFallbackRuleIndex &&
				rule.Invert && rule.Table == t.options.IPRoute2TableIndex
			if rule.Priority >= ruleStart && rule.Priority <= ruleEnd || fallbackRule {
				ruleToDel := netlink.NewRule()
				ruleToDel.Family = rule.Family
				ruleToDel.Priority = rule.Priority
				if fallbackRule {
					ruleToDel.Table = rule.Table
				}
				err = netlink.RuleDel(ruleToDel)
				if err != nil {
					return E.Cause(err, "unset rule ", rule.Priority, " for ", rule.Family)
				}
			}
		}
	}
	return nil
}

func (t *NativeTun) resetRules() error {
	t.unsetRules()
	return addRules(t.options.rules())
}

func (t *NativeTun) routeUpdate(_ *control.Interface, flags int) {
	if flags&FlagAndroidVPNUpdate == 0 {
		return
	}
	err := t.resetRules()
	if err != nil {
		if t.options.Logger != nil {
			t.options.Logger.Error(E.Cause(err, "reset route"))
		}
	}
}

func (t *NativeTun) setSearchDomainForSystemdResolved() error {
	ctlPath, err := exec.LookPath("resolvectl")
	if err != nil {
		return nil
	}
	dnsAddress, err := t.options.DNSServerAddress()
	if err != nil {
		return err
	}
	go func() {
		_ = shell.Exec(ctlPath, "dnsovertls", t.options.Name, "no").Run()
		_ = shell.Exec(ctlPath, "domain", t.options.Name, "~.").Run()
		_ = shell.Exec(ctlPath, "default-route", t.options.Name, "true").Run()
		_ = shell.Exec(ctlPath, append([]string{"dns", t.options.Name}, common.Map(dnsAddress, netip.Addr.String)...)...).Run()
	}()
	return nil
}

func (t *NativeTun) FlushDNSCache() {
	if t.options.FileDescriptor != 0 || t.options.EXP_ExternalConfiguration || t.options.DNSModeOrDefault() == DNSModeDisabled || t.options.NetNs != "" {
		return
	}
	ctlPath, err := exec.LookPath("resolvectl")
	if err != nil {
		return
	}
	// systemd-resolved flushes the cache of a link only when the link switches its current DNS server
	// (link_set_dns_server in resolved-link.c), which a network change never causes for the TUN link.
	go shell.Exec(ctlPath, "flush-caches").Run()
}

func (t *NativeTun) unsetSearchDomainForSystemdResolved() {
	ctlPath, err := exec.LookPath("resolvectl")
	if err != nil {
		return
	}
	_ = shell.Exec(ctlPath, "revert", t.options.Name).Run()
}
