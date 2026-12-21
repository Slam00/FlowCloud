//go:build !linux && !android

package main

func tuneUDPSocketFd(_ int, _ bool) {}
