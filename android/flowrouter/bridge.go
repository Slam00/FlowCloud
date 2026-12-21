package main

/*
#cgo android LDFLAGS: -llog
#include <stdlib.h>
#include <stdio.h>
#ifdef __ANDROID__
#include <android/log.h>
static inline void flow_router_log(const char *message) {
	__android_log_write(ANDROID_LOG_INFO, "FlowRouter", message);
}
#else
static inline void flow_router_log(const char *message) {
	fprintf(stderr, "FlowRouter: %s\n", message);
}
#endif
*/
import "C"

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sync"
	"unsafe"
)

var bridgeState struct {
	sync.Mutex
	router   *flowRouter
	starting bool
	err      string
	options  routerOptions
}

func recordBridgePanic(where string, recovered any) {
	message := sanitizeJNIUTF8(fmt.Sprintf("%s panic: %v", where, recovered))
	flowRouterLogf("%s", message)
	bridgeState.Lock()
	bridgeState.err = message
	bridgeState.Unlock()
}

func goStringSafe(value *C.char) string {
	if value == nil {
		return ""
	}
	return C.GoString(value)
}

func init() {
	flowRouterLogSink = func(text string) {
		message := C.CString(sanitizeJNIUTF8(text))
		defer C.free(unsafe.Pointer(message))
		C.flow_router_log(message)
	}
}

//export FlowRouterStart
func FlowRouterStart(listenAddress, byeDPIAddress, dnsRelayAddress, warpRulesText, byeDPIRulesText, warpJSON *C.char) (code C.int) {
	defer func() {
		if r := recover(); r != nil {
			recordBridgePanic("FlowRouterStart", r)
			code = -99
		}
	}()
	bridgeState.Lock()
	if bridgeState.router != nil || bridgeState.starting {
		bridgeState.err = "router is already running"
		bridgeState.Unlock()
		return -1
	}
	options := bridgeState.options
	router, err := newFlowRouter(
		goStringSafe(listenAddress),
		goStringSafe(byeDPIAddress),
		goStringSafe(dnsRelayAddress),
		goStringSafe(warpRulesText),
		goStringSafe(byeDPIRulesText),
		goStringSafe(warpJSON),
		options,
	)
	if err != nil {
		bridgeState.err = sanitizeJNIUTF8(err.Error())
		bridgeState.Unlock()
		return -2
	}
	// Publish router before running the potentially multi-second WARP preflight
	// so FlowRouterStop can cancel startup immediately without blocking on bridgeState.
	bridgeState.router = router
	bridgeState.starting = true
	bridgeState.err = ""
	bridgeState.Unlock()

	err = router.start()

	bridgeState.Lock()
	bridgeState.starting = false
	stillCurrent := bridgeState.router == router
	if err != nil {
		if stillCurrent {
			bridgeState.router = nil
		}
		bridgeState.err = sanitizeJNIUTF8(err.Error())
		bridgeState.Unlock()
		router.close()
		return -3
	}
	if !stillCurrent {
		bridgeState.err = "router stopped during startup"
		bridgeState.Unlock()
		router.close()
		return -4
	}
	bridgeState.err = ""
	bridgeState.Unlock()
	return 0
}

// setFlowRouterOptions stores options for the next FlowRouterStart. It keeps
// FlowRouterStart's C signature unchanged for the existing JNI glue.
func setFlowRouterOptions(optionsJSON string) int {
	options, err := parseRouterOptions(optionsJSON)
	bridgeState.Lock()
	defer bridgeState.Unlock()
	if err != nil {
		bridgeState.err = sanitizeJNIUTF8(err.Error())
		return -1
	}
	bridgeState.options = options
	return 0
}

//export FlowRouterSetOptions
func FlowRouterSetOptions(optionsJSON *C.char) (code C.int) {
	defer func() {
		if r := recover(); r != nil {
			recordBridgePanic("FlowRouterSetOptions", r)
			code = -99
		}
	}()
	return C.int(setFlowRouterOptions(goStringSafe(optionsJSON)))
}

//export FlowRouterStop
func FlowRouterStop() {
	defer func() {
		if r := recover(); r != nil {
			recordBridgePanic("FlowRouterStop", r)
		}
	}()
	bridgeState.Lock()
	router := bridgeState.router
	bridgeState.router = nil
	bridgeState.Unlock()
	if router != nil {
		router.close()
	}
}

//export FlowRouterLastError
func FlowRouterLastError() (out *C.char) {
	defer func() {
		if r := recover(); r != nil {
			recordBridgePanic("FlowRouterLastError", r)
			out = C.CString("internal error")
		}
	}()
	bridgeState.Lock()
	defer bridgeState.Unlock()
	if bridgeState.err == "" {
		return C.CString("")
	}
	return C.CString(sanitizeJNIUTF8(bridgeState.err))
}

//export FlowRouterDrainDiagnostics
func FlowRouterDrainDiagnostics() (out *C.char) {
	defer func() {
		if r := recover(); r != nil {
			recordBridgePanic("FlowRouterDrainDiagnostics", r)
			out = C.CString("")
		}
	}()
	return C.CString(drainFlowRouterDiagnostics())
}

// flowRouterWarpState reports how the running router's WARP route ended up:
// "ok" (a tunnel passed the data probe), "failed" (the last round found no
// working endpoint), "idle" (not tried yet) or "unavailable" (no router or no
// WARP profile).
func flowRouterWarpState() string {
	bridgeState.Lock()
	router := bridgeState.router
	bridgeState.Unlock()
	if router == nil {
		return "unavailable"
	}
	return router.warpState()
}

//export FlowRouterWarpState
func FlowRouterWarpState() (out *C.char) {
	defer func() {
		if r := recover(); r != nil {
			recordBridgePanic("FlowRouterWarpState", r)
			out = C.CString("unavailable")
		}
	}()
	return C.CString(sanitizeJNIUTF8(flowRouterWarpState()))
}

// flowRouterWarpInfo returns warpInfo as JSON. With measurePing it blocks for
// up to a few seconds while it measures the round trip through the tunnel.
func flowRouterWarpInfo(measurePing bool) string {
	bridgeState.Lock()
	router := bridgeState.router
	bridgeState.Unlock()
	info := warpInfo{State: "unavailable", PingMs: -1}
	if router != nil {
		info = router.warpInfo(measurePing)
	}
	payload, err := json.Marshal(info)
	if err != nil {
		return `{"state":"unavailable","ping_ms":-1}`
	}
	return sanitizeJNIUTF8(string(payload))
}

//export FlowRouterGenerateKeyPair
func FlowRouterGenerateKeyPair() (out *C.char) {
	defer func() {
		if r := recover(); r != nil {
			recordBridgePanic("FlowRouterGenerateKeyPair", r)
			out = C.CString("")
		}
	}()
	privateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		bridgeState.Lock()
		bridgeState.err = sanitizeJNIUTF8(fmt.Sprintf("generate WireGuard key: %v", err))
		bridgeState.Unlock()
		return C.CString("")
	}
	payload, err := json.Marshal(map[string]string{
		"private_key": base64.StdEncoding.EncodeToString(privateKey.Bytes()),
		"public_key":  base64.StdEncoding.EncodeToString(privateKey.PublicKey().Bytes()),
	})
	if err != nil {
		bridgeState.Lock()
		bridgeState.err = sanitizeJNIUTF8(fmt.Sprintf("encode WireGuard key: %v", err))
		bridgeState.Unlock()
		return C.CString("")
	}
	return C.CString(string(payload))
}

//export FlowRouterFree
func FlowRouterFree(value *C.char) {
	C.free(unsafe.Pointer(value))
}

func main() {}
