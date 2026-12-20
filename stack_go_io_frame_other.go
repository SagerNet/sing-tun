//go:build !darwin && !linux

package tun

import E "github.com/sagernet/sing/common/exceptions"

func (o *goFrameIO) openEvents() error {
	if o.device.readableEventDescriptor > 0 || o.device.writableEventDescriptor > 0 {
		return E.New("go: event descriptors are not supported on this platform")
	}
	return o.goMemoryPoller.open(-1)
}

func (o *goFrameIO) drainReadableEvent() error {
	return nil
}

func (o *goFrameIO) drainWritableEvent() error {
	return nil
}

func (o *goFrameIO) supportsSockets() bool {
	return false
}
