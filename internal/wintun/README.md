# wintun

DLL version: 0.14.1

Builds with the `with_external_wintun` tag load `wintun.dll` from the executable
directory instead of embedding it, verified against the digests in
`dll_external_windows.go`; update them after replacing the DLL files.
