//go:build darwin || linux

package tun

import (
	"os"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

func (o *goFrameIO) openEvents() error {
	readDescriptor := -1
	if o.device.readableEventDescriptor > 0 {
		readDescriptor = o.device.readableEventDescriptor
	}
	err := o.goMemoryPoller.open(readDescriptor)
	if err != nil {
		return err
	}
	if o.device.writableEventDescriptor > 0 {
		err = o.registerWriteNotifier(o.device.writableEventDescriptor)
		if err != nil {
			return E.Errors(err, o.goMemoryPoller.close())
		}
	}
	return nil
}

func (o *goFrameIO) drainReadableEvent() error {
	if o.device.readableEventDescriptor <= 0 {
		return nil
	}
	return goDrainEventDescriptor(o.device.readableEventDescriptor)
}

func (o *goFrameIO) drainWritableEvent() error {
	if o.device.writableEventDescriptor <= 0 {
		return nil
	}
	return goDrainEventDescriptor(o.device.writableEventDescriptor)
}

func (o *goFrameIO) supportsSockets() bool {
	return true
}

func goDrainEventDescriptor(fd int) error {
	var data [64]byte
	for {
		n, err := unix.Read(fd, data[:])
		if err == unix.EINTR {
			continue
		}
		if err == unix.EAGAIN {
			return nil
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return os.ErrClosed
		}
		if n < len(data) {
			return nil
		}
	}
}
