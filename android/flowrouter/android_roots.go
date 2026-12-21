package main

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

// androidCertDirs lists every CA directory used across Android 7–16.
// Go 1.26's crypto/x509/root_linux.go only scans /system/etc/security/cacerts
// and /data/misc/keychain/certs-added, missing /apex/com.android.conscrypt/cacerts
// where Android 14+ (API 34+) stores system root certificates.
var androidCertDirs = []string{
	"/apex/com.android.conscrypt/cacerts",
	"/system/etc/security/cacerts",
	"/data/misc/keychain/certs-added",
}

func init() {
	if runtime.GOOS == "android" && os.Getenv("SSL_CERT_DIR") == "" {
		_ = os.Setenv("SSL_CERT_DIR", strings.Join(androidCertDirs, ":"))
	}
}

var (
	probeRootsOnce sync.Once
	probeRootsPool *x509.CertPool
	probeRootsOK   bool
)

func loadCertPoolFromDirs(dirs []string) (*x509.CertPool, int) {
	pool := x509.NewCertPool()
	loaded := 0
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			data, readErr := os.ReadFile(filepath.Join(dir, entry.Name()))
			if readErr != nil || len(data) == 0 {
				continue
			}
			if pool.AppendCertsFromPEM(data) {
				loaded++
				continue
			}
			if cert, parseErr := x509.ParseCertificate(data); parseErr == nil {
				pool.AddCert(cert)
				loaded++
			}
		}
	}
	return pool, loaded
}

func resolveProbeRoots() (*x509.CertPool, bool) {
	probeRootsOnce.Do(func() {
		if runtime.GOOS != "android" {
			// Non-Android platforms use the OS/system cert pool directly.
			probeRootsPool = nil
			probeRootsOK = true
			return
		}
		pool, count := loadCertPoolFromDirs(androidCertDirs)
		if count > 0 {
			probeRootsPool = pool
			probeRootsOK = true
			flowRouterLogf("Loaded %d Android CA certificate files for TLS probes", count)
			return
		}
		flowRouterLogf("Warning: no Android CA certificates found in system/APEX stores; TLS probes will skip CA verification")
		probeRootsPool = nil
		probeRootsOK = false
	})
	return probeRootsPool, probeRootsOK
}

// probeTLSConfig returns a TLS client config for WARP connectivity probes that
// verifies server certificates against Android's Conscrypt APEX and legacy CA
// stores (falling back safely only if a device exposes zero CA certificates).
func probeTLSConfig(serverName string) *tls.Config {
	pool, ok := resolveProbeRoots()
	cfg := &tls.Config{
		ServerName: serverName,
		MinVersion: tls.VersionTLS12,
	}
	if ok {
		cfg.RootCAs = pool
	} else {
		cfg.InsecureSkipVerify = true
	}
	return cfg
}
