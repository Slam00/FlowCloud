//go:build !cgo

package main

import (
	"net"
	"syscall"
)

// Host builds without a C compiler (e.g. `go test ./...` on Windows) cannot call
// android_setsocknetwork; sockets simply follow the system default network.

func physicalDialer() *net.Dialer {
	return &net.Dialer{}
}

func physicalUDPListenConfig(ipv6 bool) *net.ListenConfig {
	return &net.ListenConfig{
		Control: func(_, _ string, raw syscall.RawConn) error {
			_ = raw.Control(func(fd uintptr) {
				tuneUDPSocketFd(int(fd), ipv6)
			})
			return nil
		},
	}
}

func bindWireGuardSockets(_ interface{}) {}
