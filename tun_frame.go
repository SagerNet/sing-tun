package tun

import (
	"net"
	"net/netip"
	"os"
	"sync/atomic"
)

type FrameIO interface {
	ReadFrames(buffer []byte, lengths []uint32) (count int, drained bool, err error)
	WriteFrames(frames []net.Buffers) (written int, err error)
}

type FrameTunOptions struct {
	Name                    string
	IO                      FrameIO
	ReadableEventDescriptor int
	WritableEventDescriptor int
	MTU                     int
	Ethernet                bool
	VirtioNetHeader         bool
	ChecksumOffload         bool
	TCPSegmentationOffload  bool
	UDPSegmentationOffload  bool
	GatewayMAC              net.HardwareAddr
	PeerMAC                 net.HardwareAddr
	Inet6Prefix             []netip.Prefix
	HandleFrame             func(frame []byte) (reply []byte, handled bool)
}

type FrameTun struct {
	goLink
	name                    string
	io                      FrameIO
	readableEventDescriptor int
	writableEventDescriptor int
	handleFrame             func([]byte) ([]byte, bool)
	platformIO              atomic.Pointer[goFrameIO]
	closed                  atomic.Bool
}

func NewFrameTun(options FrameTunOptions) *FrameTun {
	name := options.Name
	if name == "" {
		name = "frame"
	}
	frameTun := &FrameTun{
		name:                    name,
		io:                      options.IO,
		readableEventDescriptor: options.ReadableEventDescriptor,
		writableEventDescriptor: options.WritableEventDescriptor,
		handleFrame:             options.HandleFrame,
	}
	frameTun.initLink(options.MTU, options.Ethernet, options.VirtioNetHeader, options.GatewayMAC, options.PeerMAC, options.Inet6Prefix)
	frameTun.SetOffload(options.ChecksumOffload, options.TCPSegmentationOffload, options.UDPSegmentationOffload)
	return frameTun
}

func (t *FrameTun) Name() (string, error) {
	return t.name, nil
}

func (t *FrameTun) Start() error {
	return nil
}

func (t *FrameTun) UpdateOptions(tunOptions Options) error {
	return nil
}

func (t *FrameTun) Read(p []byte) (int, error) {
	return 0, os.ErrInvalid
}

func (t *FrameTun) Write(p []byte) (int, error) {
	return 0, os.ErrInvalid
}

func (t *FrameTun) NotifyReadable() {
	platformIO := t.platformIO.Load()
	if platformIO != nil {
		platformIO.notifyReadable()
	}
}

func (t *FrameTun) NotifyWritable() {
	platformIO := t.platformIO.Load()
	if platformIO != nil {
		platformIO.notifyWritable()
	}
}

func (t *FrameTun) Close() error {
	if t.closed.Swap(true) {
		return nil
	}
	platformIO := t.platformIO.Load()
	if platformIO != nil {
		platformIO.wake()
	}
	return nil
}
