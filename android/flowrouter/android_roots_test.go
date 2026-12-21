package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func generateTestCA(t *testing.T, cn string) (*x509.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	return cert, der
}

func TestLoadCertPoolFromDirsLoadsPEMAndDER(t *testing.T) {
	dir1 := t.TempDir()
	dir2 := t.TempDir()
	missing := filepath.Join(t.TempDir(), "does-not-exist")

	pemCert, pemDER := generateTestCA(t, "Test Android APEX Root")
	derCert, rawDER := generateTestCA(t, "Test DER Root")

	// Android cacerts files often include OpenSSL text metadata after the PEM block.
	pemBytes := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pemDER}),
		[]byte("\nCertificate:\n    Data:\n        Subject: CN=Test Android APEX Root\n")...,
	)
	if err := os.WriteFile(filepath.Join(dir1, "9a5ba575.0"), pemBytes, 0o600); err != nil {
		t.Fatalf("write pem: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir1, "not-a-cert.txt"), []byte("garbage"), 0o600); err != nil {
		t.Fatalf("write garbage: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir2, "der.crt"), rawDER, 0o600); err != nil {
		t.Fatalf("write der: %v", err)
	}

	pool, count := loadCertPoolFromDirs([]string{missing, dir1, dir2})
	if count != 2 {
		t.Fatalf("loaded %d certs, want 2", count)
	}
	for _, cert := range []*x509.Certificate{pemCert, derCert} {
		if _, err := cert.Verify(x509.VerifyOptions{Roots: pool}); err != nil {
			t.Fatalf("cert %q failed verification against loaded pool: %v", cert.Subject.CommonName, err)
		}
	}
}

func TestIsExpectedHTTPStatus(t *testing.T) {
	accepted := []string{
		"HTTP/1.1 200 OK\r\n",
		"HTTP/1.1 204 No Content\r\n",
		"HTTP/1.1 301 Moved Permanently\r\n",
		"HTTP/1.1 302 Found\r\n",
		"HTTP/1.1 429 Too Many Requests\r\n",
	}
	for _, line := range accepted {
		if !isExpectedHTTPStatus(line) {
			t.Errorf("expected %q to be accepted", line)
		}
	}
	rejected := []string{
		"",
		"GARBAGE",
		"HTTP/1.1 403 Forbidden\r\n",
		"HTTP/1.1 451 Unavailable For Legal Reasons\r\n",
		"HTTP/1.1 502 Bad Gateway\r\n",
		"HTTP/1.1 503 Service Unavailable\r\n",
	}
	for _, line := range rejected {
		if isExpectedHTTPStatus(line) {
			t.Errorf("expected %q to be rejected", line)
		}
	}
}

func TestHandleConnectRejectsIPv6WarpBeforeProvisionalSuccess(t *testing.T) {
	router, err := newFlowRouter(
		"127.0.0.1:0",
		"127.0.0.1:1080",
		"",
		"2001:67c:4e8::/48",
		"",
		"",
		routerOptions{AutoFallback: true},
	)
	if err != nil {
		t.Fatalf("newFlowRouter: %v", err)
	}
	defer router.close()

	client, server := net.Pipe()
	defer client.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		router.handle(server)
	}()

	// SOCKS5 greeting: ver=5, nmethods=1, no-auth=0
	if _, err := client.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("write greeting: %v", err)
	}
	greetResp := make([]byte, 2)
	if _, err := io.ReadFull(client, greetResp); err != nil {
		t.Fatalf("read greeting reply: %v", err)
	}
	if greetResp[0] != 0x05 || greetResp[1] != 0x00 {
		t.Fatalf("unexpected greeting reply: %x", greetResp)
	}

	// SOCKS5 CONNECT to Telegram IPv6 DC 2001:67c:4e8::1:443
	ip6 := net.ParseIP("2001:67c:4e8::1").To16()
	req := make([]byte, 0, 4+16+2)
	req = append(req, 0x05, 0x01, 0x00, 0x04)
	req = append(req, ip6...)
	req = binary.BigEndian.AppendUint16(req, 443)
	if _, err := client.Write(req); err != nil {
		t.Fatalf("write connect: %v", err)
	}

	reply := make([]byte, 10)
	if _, err := io.ReadFull(client, reply); err != nil {
		t.Fatalf("read connect reply: %v", err)
	}
	if reply[0] != 0x05 || reply[1] != 0x04 {
		t.Fatalf("expected SOCKS5 Host Unreachable (rep=4), got rep=%d (%x)", reply[1], reply)
	}

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("router.handle did not exit after rejecting IPv6 WARP target")
	}
}

func TestParseTraceColoHandlesRedirectCFRayAndTraceBody(t *testing.T) {
	redirect := "HTTP/1.1 301 Moved Permanently\r\n" +
		"Server: cloudflare\r\n" +
		"Location: https://1.1.1.1/cdn-cgi/trace\r\n" +
		"CF-RAY: a6d8f3a10fbbe492-DME\r\n\r\n" +
		"<html>301</html>"
	if got := parseTraceColo(redirect); got != "DME" {
		t.Fatalf("parseTraceColo(301 CF-RAY) = %q, want DME", got)
	}

	traceBody := "HTTP/1.1 200 OK\r\nCF-RAY: 1234abcd-LED\r\n\r\nfl=123\nh=1.1.1.1\ncolo=ARN\nloc=SE\n"
	if got := parseTraceColo(traceBody); got != "ARN" {
		t.Fatalf("parseTraceColo(body+CF-RAY) = %q, want ARN (body colo takes precedence)", got)
	}

	lowerHeader := "HTTP/1.1 301 Moved Permanently\r\ncf-ray: 99ff00-hel\r\n\r\n"
	if got := parseTraceColo(lowerHeader); got != "HEL" {
		t.Fatalf("parseTraceColo(lowercase cf-ray) = %q, want HEL", got)
	}

	if got := parseTraceColo("HTTP/1.1 200 OK\r\n\r\nno colo here"); got != "" {
		t.Fatalf("parseTraceColo(empty) = %q, want empty", got)
	}
}

func TestEndpointCacheNoteColoUpdatesMatchingEntries(t *testing.T) {
	cache := newEndpointCache("")
	candidate := warpCandidate{endpoint: "8.47.69.236:2408", transport: transportAWG}
	cache.rememberEvaluated("wifi", candidate, 30*time.Millisecond, "", true)
	cache.noteColo("wifi", "8.47.69.10:2408", "DME")

	snap := cache.snapshot()
	if len(snap) != 1 || snap[0].Colo != "DME" {
		t.Fatalf("expected cached entry colo to update to DME, got %+v", snap)
	}
	if got := cache.poolColo("wifi", "8.47.69.236:2408"); got != "DME" {
		t.Fatalf("poolColo = %q, want DME", got)
	}
}

type fakeHalfCloseConn struct {
	net.Conn
	closeWriteCalled bool
	closeCalled      bool
}

func (f *fakeHalfCloseConn) CloseWrite() error {
	f.closeWriteCalled = true
	return nil
}

func (f *fakeHalfCloseConn) Close() error {
	f.closeCalled = true
	return nil
}

func TestTrackedConnForwardsCloseWrite(t *testing.T) {
	var tracker trackedConns
	base := &fakeHalfCloseConn{}
	wrapped := tracker.wrap(base)
	counted := &countingConn{Conn: wrapped, stats: newConnStats(time.Now())}

	closeWrite(counted)
	if !base.closeWriteCalled {
		t.Fatal("expected CloseWrite to be forwarded through countingConn + trackedConn")
	}
	if base.closeCalled {
		t.Fatal("expected Close NOT to be called when underlying conn supports CloseWrite")
	}
}
