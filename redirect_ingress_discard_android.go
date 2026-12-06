package tun

import (
	"encoding/binary"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"unsafe"

	"github.com/sagernet/netlink"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

// ConnectivityService.updateIngressToVpnAddressFiltering keys this map by the
// VPN address (IPv4-mapped) with the tun ifindex in both value slots, and the
// cgroup skb ingress program in netd.c drops packets for app uids to that
// address from any other interface, which includes the de-NATed replies of
// bypassed flows. ConnectivityService updates entries from LinkProperties diffs.
const androidIngressDiscardMapPath = "/sys/fs/bpf/netd_shared/map_netd_ingress_discard_map"

// netd.h keys this map by uid with UidOwnerValue{iif, rule} as the 8-byte
// value. BpfNetMaps.addUidInterfaceRules (TrafficController before Android 13)
// sets IIF_MATCH with the tun ifindex for the uids of a VPN that disallows
// bypass or of the lockdown VPN, and the cgroup skb ingress program in netd.c
// then drops packets for those uids arriving on any interface other than iif,
// unless iif is 0. The map moved to netd_shared with the Connectivity module in
// Android 13, and IIF_MATCH is 1 << 5 before Android 12, 1 << 6 before 13 and
// 1 << 7 since.
var androidUIDOwnerMap = sync.OnceValues(func() (string, uint32) {
	sdkVersion, err := androidSDKVersion()
	if err != nil {
		return "", 0
	}
	switch {
	case sdkVersion >= 33:
		return "/sys/fs/bpf/netd_shared/map_netd_uid_owner_map", 1 << 7
	case sdkVersion >= 31:
		return "/sys/fs/bpf/map_netd_uid_owner_map", 1 << 6
	case sdkVersion >= 29:
		return "/sys/fs/bpf/map_netd_uid_owner_map", 1 << 5
	default:
		return "", 0
	}
})

func androidSDKVersion() (int, error) {
	content, err := os.ReadFile("/system/build.prop")
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(content), "\n") {
		value, found := strings.CutPrefix(strings.TrimSpace(line), "ro.build.version.sdk=")
		if found {
			return strconv.Atoi(value)
		}
	}
	return 0, E.New("missing ro.build.version.sdk")
}

type bpfObjectAttribute struct {
	pathname       uint64
	fileDescriptor uint32
	fileFlags      uint32
}

type bpfMapAttribute struct {
	mapDescriptor uint32
	_             uint32
	key           uint64
	value         uint64
	flags         uint64
}

type bpfObjectInfoAttribute struct {
	fileDescriptor uint32
	length         uint32
	info           uint64
}

func bpfObjectGet(path string, keySize uint32, valueSize uint32) (int, error) {
	pathBytes, err := unix.BytePtrFromString(path)
	if err != nil {
		return 0, err
	}
	var pinner runtime.Pinner
	pinner.Pin(pathBytes)
	defer pinner.Unpin()
	attribute := bpfObjectAttribute{pathname: uint64(uintptr(unsafe.Pointer(pathBytes)))}
	descriptor, _, errno := unix.Syscall(unix.SYS_BPF, unix.BPF_OBJ_GET, uintptr(unsafe.Pointer(&attribute)), unsafe.Sizeof(attribute))
	if errno != 0 {
		return 0, errno
	}
	var info struct {
		mapType   uint32
		id        uint32
		keySize   uint32
		valueSize uint32
	}
	pinner.Pin(&info)
	infoAttribute := bpfObjectInfoAttribute{
		fileDescriptor: uint32(descriptor),
		length:         uint32(unsafe.Sizeof(info)),
		info:           uint64(uintptr(unsafe.Pointer(&info))),
	}
	_, _, errno = unix.Syscall(unix.SYS_BPF, unix.BPF_OBJ_GET_INFO_BY_FD, uintptr(unsafe.Pointer(&infoAttribute)), unsafe.Sizeof(infoAttribute))
	if errno != 0 {
		unix.Close(int(descriptor))
		return 0, errno
	}
	if info.mapType != unix.BPF_MAP_TYPE_HASH || info.keySize != keySize || info.valueSize != valueSize {
		unix.Close(int(descriptor))
		return 0, E.New("unexpected map layout of ", path, ": type ", info.mapType, ", key ", info.keySize, ", value ", info.valueSize)
	}
	return int(descriptor), nil
}

func bpfMapCall(command uintptr, mapDescriptor int, key []byte, value []byte, flags uint64) error {
	var pinner runtime.Pinner
	defer pinner.Unpin()
	attribute := bpfMapAttribute{
		mapDescriptor: uint32(mapDescriptor),
		flags:         flags,
	}
	if key != nil {
		pinner.Pin(&key[0])
		attribute.key = uint64(uintptr(unsafe.Pointer(&key[0])))
	}
	if value != nil {
		pinner.Pin(&value[0])
		attribute.value = uint64(uintptr(unsafe.Pointer(&value[0])))
	}
	_, _, errno := unix.Syscall(unix.SYS_BPF, command, uintptr(unsafe.Pointer(&attribute)), unsafe.Sizeof(attribute))
	if errno != 0 {
		return errno
	}
	return nil
}

func (r *autoRedirect) removeAndroidIngressDiscardRulesLocked() error {
	if !r.enableIPv4 {
		return nil
	}
	_, err := os.Stat(androidIngressDiscardMapPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return E.Cause(err, "stat ingress discard map")
	}
	mapDescriptor, err := bpfObjectGet(androidIngressDiscardMapPath, 16, 8)
	if err != nil {
		if err == unix.ENOENT {
			return nil
		}
		return E.Cause(err, "open ingress discard map")
	}
	defer unix.Close(mapDescriptor)
	tunLink, err := netlink.LinkByName(r.tunOptions.Name)
	if err != nil {
		return E.Cause(err, "find tun interface")
	}
	for _, prefix := range r.tunOptions.Inet4Address {
		address := prefix.Addr()
		key := address.As16()
		var value [8]byte
		err = bpfMapCall(unix.BPF_MAP_LOOKUP_ELEM, mapDescriptor, key[:], value[:], 0)
		if err == unix.ENOENT {
			continue
		}
		if err != nil {
			return E.Cause(err, "read ingress discard rule for ", address)
		}
		if int(binary.NativeEndian.Uint32(value[:4])) != tunLink.Attrs().Index ||
			int(binary.NativeEndian.Uint32(value[4:])) != tunLink.Attrs().Index {
			continue
		}
		err = bpfMapCall(unix.BPF_MAP_DELETE_ELEM, mapDescriptor, key[:], nil, 0)
		if err != nil && err != unix.ENOENT {
			return E.Cause(err, "remove ingress discard rule for ", address)
		}
		if r.androidIngressDiscardValues == nil {
			r.androidIngressDiscardValues = make(map[netip.Addr][8]byte)
		}
		r.androidIngressDiscardValues[address] = value
		r.logger.Debug("removed ingress discard rule for ", address)
	}
	return nil
}

func (r *autoRedirect) restoreAndroidIngressDiscardRulesLocked() {
	values := r.androidIngressDiscardValues
	r.androidIngressDiscardValues = nil
	if len(values) == 0 {
		return
	}
	tunLink, err := netlink.LinkByName(r.tunOptions.Name)
	if err != nil {
		return
	}
	mapDescriptor, err := bpfObjectGet(androidIngressDiscardMapPath, 16, 8)
	if err != nil {
		r.logger.Error("restore ingress discard rules: open map: ", err)
		return
	}
	defer unix.Close(mapDescriptor)
	for address, value := range values {
		if int(binary.NativeEndian.Uint32(value[:4])) != tunLink.Attrs().Index {
			continue
		}
		key := address.As16()
		err = bpfMapCall(unix.BPF_MAP_UPDATE_ELEM, mapDescriptor, key[:], value[:], unix.BPF_NOEXIST)
		if err != nil && err != unix.EEXIST {
			r.logger.Error("restore ingress discard rule for ", address, ": ", err)
		}
	}
}

func (r *autoRedirect) clearAndroidUIDOwnerInterfaceRulesLocked() error {
	mapPath, iifMatch := androidUIDOwnerMap()
	if mapPath == "" {
		return nil
	}
	_, err := os.Stat(mapPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return E.Cause(err, "stat uid owner map")
	}
	mapDescriptor, err := bpfObjectGet(mapPath, 4, 8)
	if err != nil {
		if err == unix.ENOENT {
			return nil
		}
		return E.Cause(err, "open uid owner map")
	}
	defer unix.Close(mapDescriptor)
	tunLink, err := netlink.LinkByName(r.tunOptions.Name)
	if err != nil {
		return E.Cause(err, "find tun interface")
	}
	tunIndex := uint32(tunLink.Attrs().Index)
	var (
		currentKey []byte
		key        [4]byte
		nextKey    [4]byte
		value      [8]byte
		cleared    int
	)
	for {
		err = bpfMapCall(unix.BPF_MAP_GET_NEXT_KEY, mapDescriptor, currentKey, nextKey[:], 0)
		if err == unix.ENOENT {
			break
		}
		if err != nil {
			return E.Cause(err, "iterate uid owner map")
		}
		key = nextKey
		currentKey = key[:]
		err = bpfMapCall(unix.BPF_MAP_LOOKUP_ELEM, mapDescriptor, key[:], value[:], 0)
		if err == unix.ENOENT {
			continue
		}
		if err != nil {
			return E.Cause(err, "read uid owner rule for uid ", binary.NativeEndian.Uint32(key[:]))
		}
		if binary.NativeEndian.Uint32(value[4:])&iifMatch == 0 || binary.NativeEndian.Uint32(value[:4]) != tunIndex {
			continue
		}
		binary.NativeEndian.PutUint32(value[:4], 0)
		err = bpfMapCall(unix.BPF_MAP_UPDATE_ELEM, mapDescriptor, key[:], value[:], unix.BPF_EXIST)
		if err == unix.ENOENT {
			continue
		}
		if err != nil {
			return E.Cause(err, "clear uid owner interface rule for uid ", binary.NativeEndian.Uint32(key[:]))
		}
		if r.androidUIDOwnerInterfaces == nil {
			r.androidUIDOwnerInterfaces = make(map[uint32]uint32)
		}
		r.androidUIDOwnerInterfaces[binary.NativeEndian.Uint32(key[:])] = tunIndex
		cleared++
	}
	if cleared > 0 {
		r.logger.Debug("cleared uid owner interface rules for ", cleared, " uids")
	}
	return nil
}

func (r *autoRedirect) restoreAndroidUIDOwnerInterfaceRulesLocked() {
	interfaces := r.androidUIDOwnerInterfaces
	r.androidUIDOwnerInterfaces = nil
	if len(interfaces) == 0 {
		return
	}
	tunLink, err := netlink.LinkByName(r.tunOptions.Name)
	if err != nil {
		return
	}
	mapPath, iifMatch := androidUIDOwnerMap()
	mapDescriptor, err := bpfObjectGet(mapPath, 4, 8)
	if err != nil {
		r.logger.Error("restore uid owner interface rules: open map: ", err)
		return
	}
	defer unix.Close(mapDescriptor)
	var (
		key   [4]byte
		value [8]byte
	)
	for uid, interfaceIndex := range interfaces {
		if int(interfaceIndex) != tunLink.Attrs().Index {
			continue
		}
		binary.NativeEndian.PutUint32(key[:], uid)
		err = bpfMapCall(unix.BPF_MAP_LOOKUP_ELEM, mapDescriptor, key[:], value[:], 0)
		if err != nil {
			continue
		}
		if binary.NativeEndian.Uint32(value[4:])&iifMatch == 0 || binary.NativeEndian.Uint32(value[:4]) != 0 {
			continue
		}
		binary.NativeEndian.PutUint32(value[:4], interfaceIndex)
		err = bpfMapCall(unix.BPF_MAP_UPDATE_ELEM, mapDescriptor, key[:], value[:], unix.BPF_EXIST)
		if err != nil && err != unix.ENOENT {
			r.logger.Error("restore uid owner interface rule for uid ", uid, ": ", err)
		}
	}
}
