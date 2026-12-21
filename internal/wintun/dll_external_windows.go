//go:build windows && with_external_wintun

package wintun

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/windows"
)

const dllVersion = "0.14.1"

var dllSHA256 = map[string]string{
	"386":   "d694fa46ab4cfebcb2632d094c7aa97278eef2f8052438621766d863ae98a931",
	"amd64": "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
	"arm":   "daad267411ecdc70a0535e274d2c3e9da3d0084bdac7662cb8424dd4a031b4d9",
	"arm64": "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80",
}

type lazyDLL struct {
	Name   string
	mu     sync.Mutex
	handle atomic.Uintptr
}

func (d *lazyDLL) Load() error {
	if d.handle.Load() != 0 {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.handle.Load() != 0 {
		return nil
	}
	executablePath, err := os.Executable()
	if err != nil {
		return E.Cause(err, "wintun: locate executable")
	}
	dllPath := filepath.Join(filepath.Dir(executablePath), d.Name)
	content, err := os.ReadFile(dllPath)
	if err != nil {
		return E.Cause(err, "wintun: read ", dllPath)
	}
	digest := sha256.Sum256(content)
	if hex.EncodeToString(digest[:]) != dllSHA256[runtime.GOARCH] {
		return E.New("wintun: ", dllPath, " does not match the Wintun ", dllVersion, " digest")
	}
	handle, err := windows.LoadLibraryEx(dllPath, 0, windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
	if err != nil {
		return E.Cause(err, "wintun: load ", dllPath)
	}
	d.handle.Store(uintptr(handle))
	return nil
}

func (p *lazyProc) nameToAddr() (uintptr, error) {
	return windows.GetProcAddress(windows.Handle(p.dll.handle.Load()), p.Name)
}
