package main

import (
	"fmt"
	"log"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

var flowRouterLogSink = func(message string) {
	log.Printf("FlowRouter: %s", message)
}

var flowRouterDiagnostics struct {
	sync.Mutex
	entries []string
}

const flowRouterDiagnosticsLimit = 1024

// sanitizeJNIUTF8 ensures strings passed across JNI NewStringUTF contain only
// valid BMP UTF-8 without NUL bytes or 4-byte supplementary codepoints that can
// trigger Android ART Modified-UTF-8 aborts.
func sanitizeJNIUTF8(value string) string {
	if value == "" {
		return ""
	}
	var out strings.Builder
	out.Grow(len(value))
	for i := 0; i < len(value); {
		r, size := utf8.DecodeRuneInString(value[i:])
		if r == utf8.RuneError && size == 1 {
			out.WriteByte('?')
			i++
			continue
		}
		if r == 0 || r > 0xFFFF || (r < 0x20 && r != '\n' && r != '\t') {
			out.WriteByte(' ')
		} else {
			out.WriteRune(r)
		}
		i += size
	}
	return out.String()
}

func flowRouterLogf(format string, args ...any) {
	message := sanitizeJNIUTF8(fmt.Sprintf(format, args...))
	entry := fmt.Sprintf("%s FlowRouter: %s", time.Now().Format("2006-01-02 15:04:05.000"), message)
	flowRouterDiagnostics.Lock()
	flowRouterDiagnostics.entries = append(flowRouterDiagnostics.entries, entry)
	if overflow := len(flowRouterDiagnostics.entries) - flowRouterDiagnosticsLimit; overflow > 0 {
		copy(flowRouterDiagnostics.entries, flowRouterDiagnostics.entries[overflow:])
		flowRouterDiagnostics.entries = flowRouterDiagnostics.entries[:flowRouterDiagnosticsLimit]
	}
	flowRouterDiagnostics.Unlock()
	flowRouterLogSink(message)
}

func drainFlowRouterDiagnostics() string {
	flowRouterDiagnostics.Lock()
	defer flowRouterDiagnostics.Unlock()
	if len(flowRouterDiagnostics.entries) == 0 {
		return ""
	}
	result := strings.Join(flowRouterDiagnostics.entries, "\n") + "\n"
	flowRouterDiagnostics.entries = flowRouterDiagnostics.entries[:0]
	return sanitizeJNIUTF8(result)
}
