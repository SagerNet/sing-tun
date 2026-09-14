/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2021 WireGuard LLC. All Rights Reserved.
 */

package wintun

import (
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

type Session struct {
	handle   uintptr
	sendRing *sendRing
}

const (
	PacketSizeMax   = 0xffff    // Maximum packet size
	RingCapacityMin = 0x20000   // Minimum ring capacity (128 kiB)
	RingCapacityMax = 0x4000000 // Maximum ring capacity (64 MiB)

	ringAlignment    = 4 // TUN_ALIGNMENT
	packetHeaderSize = 4 // sizeof(TUN_PACKET)
)

// ringHeader is TUN_RING.
type ringHeader struct {
	head      atomic.Uint32
	tail      uint32
	alertable int32
}

// sendRing tracks the ring WintunAllocateSendPacket allocates from. The driver of Wintun 0.14.1 stores
// TUN_RING.Head after releasing its lock (TunReturnNetBufferLists), so the head can move backwards, and
// WintunAllocateSendPacket then takes a full ring for an empty one and overwrites packets still in use.
// Fixed by https://github.com/WireGuard/wintun/commit/dd050927f42081dce7c2ae262be55ffd8210c11a, which no
// signed release contains. While at most half of the ring is in use, such a head falls outside the used part.
type sendRing struct {
	access   sync.Mutex
	header   *ringHeader
	capacity uint32
	head     uint32
	tail     uint32
}

func (r *sendRing) hasSpace(size uint32) bool {
	limit := r.capacity / 2
	if r.tail-r.head+size <= limit {
		return true
	}
	head := r.header.head.Load()
	if head >= r.capacity {
		return true
	}
	released := (head - r.head) & (r.capacity - 1)
	if released <= r.tail-r.head {
		r.head += released
	}
	return r.tail-r.head+size <= limit
}

// Packet with data
type Packet struct {
	Next *Packet              // Pointer to next packet in queue
	Size uint32               // Size of packet (max WINTUN_MAX_IP_PACKET_SIZE)
	Data *[PacketSizeMax]byte // Pointer to layer 3 IPv4 or IPv6 packet
}

var (
	procWintunAllocateSendPacket   = modwintun.NewProc("WintunAllocateSendPacket")
	procWintunEndSession           = modwintun.NewProc("WintunEndSession")
	procWintunGetReadWaitEvent     = modwintun.NewProc("WintunGetReadWaitEvent")
	procWintunReceivePacket        = modwintun.NewProc("WintunReceivePacket")
	procWintunReleaseReceivePacket = modwintun.NewProc("WintunReleaseReceivePacket")
	procWintunSendPacket           = modwintun.NewProc("WintunSendPacket")
	procWintunStartSession         = modwintun.NewProc("WintunStartSession")
)

func (wintun *Adapter) StartSession(capacity uint32) (session Session, err error) {
	r0, _, e1 := syscall.SyscallN(procWintunStartSession.Addr(), uintptr(wintun.handle), uintptr(capacity))
	if r0 == 0 {
		err = e1
	} else {
		session = Session{handle: r0, sendRing: &sendRing{capacity: capacity}}
	}
	return
}

func (session Session) End() {
	syscall.SyscallN(procWintunEndSession.Addr(), session.handle)
}

func (session Session) ReadWaitEvent() (handle windows.Handle) {
	r0, _, _ := syscall.SyscallN(procWintunGetReadWaitEvent.Addr(), session.handle)
	handle = windows.Handle(r0)
	return
}

func (session Session) ReceivePacket() (packet []byte, errno syscall.Errno) {
	var packetSize uint32
	r0, _, e1 := syscall.SyscallN(procWintunReceivePacket.Addr(), session.handle, uintptr(unsafe.Pointer(&packetSize)))
	if r0 == 0 {
		errno = e1
		return
	}
	packet = unsafe.Slice((*byte)(unsafe.Pointer(r0)), packetSize)
	return
}

func (session Session) ReleaseReceivePacket(packet []byte) {
	syscall.SyscallN(procWintunReleaseReceivePacket.Addr(), session.handle, uintptr(unsafe.Pointer(&packet[0])))
}

func (session Session) AllocateSendPacket(packetSize int) (packet []byte, errno syscall.Errno) {
	ring := session.sendRing
	ring.access.Lock()
	defer ring.access.Unlock()
	size := uint32(packetHeaderSize+packetSize+ringAlignment-1) &^ (ringAlignment - 1)
	if !ring.hasSpace(size) {
		errno = windows.ERROR_BUFFER_OVERFLOW
		return
	}
	r0, _, e1 := syscall.SyscallN(procWintunAllocateSendPacket.Addr(), session.handle, uintptr(packetSize))
	if r0 == 0 {
		errno = e1
		return
	}
	if ring.header == nil {
		ring.header = (*ringHeader)(unsafe.Pointer(r0 - packetHeaderSize - unsafe.Sizeof(ringHeader{})))
	}
	ring.tail += size
	packet = unsafe.Slice((*byte)(unsafe.Pointer(r0)), packetSize)
	return
}

func (session Session) SendPacket(packet []byte) {
	syscall.SyscallN(procWintunSendPacket.Addr(), session.handle, uintptr(unsafe.Pointer(&packet[0])))
}
