/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2021 WireGuard LLC. All Rights Reserved.
 */

package wintun

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/windows"
)

const dllVersion = "0.14.1"

var dllSHA256 = map[string]string{
	"386":   "d694fa46ab4cfebcb2632d094c7aa97278eef2f8052438621766d863ae98a931",
	"amd64": "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
	"arm64": "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80",
}

var (
	dllAccess sync.Mutex
	modwintun = &windows.LazyDLL{System: true}
)

func loadDLL() error {
	dllAccess.Lock()
	defer dllAccess.Unlock()
	if modwintun.Name != "" {
		return nil
	}
	executablePath, err := os.Executable()
	if err != nil {
		return E.Cause(err, "wintun: locate executable")
	}
	dllPath := filepath.Join(filepath.Dir(executablePath), "wintun.dll")
	content, err := os.ReadFile(dllPath)
	if err != nil {
		if os.IsNotExist(err) {
			return E.Cause(err, "wintun: place wintun.dll next to ", executablePath)
		}
		return E.Cause(err, "wintun: read DLL")
	}
	digest := sha256.Sum256(content)
	if hex.EncodeToString(digest[:]) != dllSHA256[runtime.GOARCH] {
		return E.New("wintun: ", dllPath, " does not match the Wintun ", dllVersion, " digest for ", runtime.GOARCH)
	}
	modwintun.Name = dllPath
	err = modwintun.Load()
	if err != nil {
		modwintun.Name = ""
		return E.Cause(err, "wintun: load ", dllPath)
	}
	return nil
}
