package tun

import (
	"runtime"
	"sync"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernelQueryProcessCycleTime = windows.NewLazySystemDLL("kernel32.dll").NewProc("QueryProcessCycleTime")
	kernelQueryThreadCycleTime  = windows.NewLazySystemDLL("kernel32.dll").NewProc("QueryThreadCycleTime")
)

func kernelCycleCount(query *windows.LazyProc, handle windows.Handle) (uint64, error) {
	var cycles uint64
	ok, _, err := query.Call(uintptr(handle), uintptr(unsafe.Pointer(&cycles)))
	if ok == 0 {
		return 0, err
	}
	return cycles, nil
}

// GetProcessTimes charges whole 15.625 ms ticks on Windows, even for a
// sub-millisecond burst. Measure one busy thread in the same units as the process.
var kernelCyclesPerNanosecond = sync.OnceValues(func() (float64, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	first, err := kernelCycleCount(kernelQueryThreadCycleTime, windows.CurrentThread())
	if err != nil {
		return 0, err
	}
	start := time.Now()
	for time.Since(start) < 5*time.Millisecond {
	}
	last, err := kernelCycleCount(kernelQueryThreadCycleTime, windows.CurrentThread())
	if err != nil {
		return 0, err
	}
	return float64(last-first) / float64(time.Since(start)), nil
})

func kernelProcessCPU(t *testing.T) time.Duration {
	t.Helper()
	rate, err := kernelCyclesPerNanosecond()
	if err != nil {
		t.Fatal(err)
	}
	if rate <= 0 {
		t.Fatal("invalid thread cycle rate")
	}
	cycles, err := kernelCycleCount(kernelQueryProcessCycleTime, windows.CurrentProcess())
	if err != nil {
		t.Fatal(err)
	}
	return time.Duration(float64(cycles) / rate)
}
