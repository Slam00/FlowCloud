//go:build linux || android

package main

import "golang.org/x/sys/unix"

// udpTargetBufferBytes matches usque-app's 2 MiB UDP socket buffer target for
// Android/Linux QUIC/MASQUE throughput without ever shrinking larger defaults.
const udpTargetBufferBytes = 2 * 1024 * 1024

func tuneUDPSocketFd(fd int, ipv6 bool) {
	raiseSocketBuffer(fd, unix.SO_RCVBUF, udpTargetBufferBytes)
	raiseSocketBuffer(fd, unix.SO_SNDBUF, udpTargetBufferBytes)
	if ipv6 {
		_ = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_PROBE)
		_ = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_DONTFRAG, 1)
	} else {
		_ = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_PROBE)
	}
}

func raiseSocketBuffer(fd int, opt int, target int) {
	current, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, opt)
	// Linux/Android returns 2x the requested buffer on getsockopt.
	if err == nil && current/2 >= target {
		return
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, opt, target)
}
