package main

// MASQUE (CONNECT-IP over HTTP/3 or HTTP/2) transport with owned socket
// lifecycle, Android physical-network binding, 2 MiB UDP buffers + PMTUD,
// uTLS Chrome fingerprinting on HTTP/2, ICMP PTB feedback, batched TUN pumping,
// atomic traffic counters, and safe gVisor teardown.

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	mrand "math/rand"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	utls "github.com/refraction-networking/utls"
	"github.com/yosida95/uritemplate/v3"
	"golang.org/x/net/http2"
)

const (
	masqueConnectURI = "https://cloudflareaccess.com"
	// Default SNI adopted from usque-app: blends into Cloudflare speedtest traffic
	// rather than advertising consumer-masque.cloudflareclient.com to DPI.
	// The peer is always pinned by its enrolled ECDSA public key.
	masqueDefaultSNI  = "speed.cloudflare.com"
	masqueSNI         = masqueDefaultSNI
	masqueKeepalive   = 25 * time.Second
	masqueIdleTimeout = 90 * time.Second
	masqueDialTimeout = 5 * time.Second
	masqueMTU         = 1280
	// 4 KiB avoids silently truncating incoming IP packets over HTTP/2 where
	// QUIC datagram size limits do not apply.
	masqueReadBuffer = 4096
	masqueBatchSize  = 8
	// Cloudflare never checks the client certificate itself, only the enrolled
	// key it carries.
	masqueCertLifetime = 24 * time.Hour

	// masqueStartDelay gives AmneziaWG a head start: MASQUE only joins the
	// round when WireGuard is slow or has already failed everywhere.
	masqueStartDelay  = 3 * time.Second
	masqueRoundH3     = 8
	masqueRoundH2     = 4
	masqueCachedLimit = 2
)

// Free Consumer accounts can reach QUIC MASQUE on both 162.159.198.{1,2} and
// 162.159.199.{1,2}. On HTTP/2 (TCP), .1 addresses serve ordinary HTTPS
// certificates instead of the enrolled MASQUE SPKI key and must be excluded.
var (
	masqueH3Hosts = []string{"162.159.198.1", "162.159.198.2", "162.159.199.1", "162.159.199.2"}
	masqueH2Pools = []netip.Prefix{
		netip.MustParsePrefix("162.159.198.0/24"),
		netip.MustParsePrefix("162.159.199.0/24"),
	}
	masquePorts = []int{443, 500, 1701, 4500, 4443, 8443, 8095}

	masqueSNIOverride atomic.Pointer[string]
)

func setMasqueSNI(sni string) {
	cleaned := strings.TrimSpace(sni)
	if cleaned == "" {
		masqueSNIOverride.Store(nil)
		return
	}
	masqueSNIOverride.Store(&cleaned)
}

func effectiveMasqueSNI() string {
	if stored := masqueSNIOverride.Load(); stored != nil && *stored != "" {
		return *stored
	}
	return masqueDefaultSNI
}

type warpTransport string

const (
	transportAWG      warpTransport = ""
	transportMasqueH3 warpTransport = "masque-h3"
	transportMasqueH2 warpTransport = "masque-h2"
)

func (t warpTransport) isMasque() bool {
	return t == transportMasqueH3 || t == transportMasqueH2
}

func (t warpTransport) String() string {
	if t == transportAWG {
		return "awg"
	}
	return string(t)
}

// masqueTrafficStats records packet/byte counters for MASQUE tunnels so the
// shared stallDetector in warphealth.go watches MASQUE just like AmneziaWG.
type masqueTrafficStats struct {
	rx   atomic.Uint64
	tx   atomic.Uint64
	sent atomic.Uint64
}

// masqueConfig is the MASQUE device registered next to the WireGuard one.
type masqueConfig struct {
	// PrivateKey is a base64 P-256 key, PKCS#8 (Android) or SEC 1 DER.
	PrivateKey    string `json:"private_key"`
	PeerPublicKey string `json:"peer_public_key"`
	AddressV4     string `json:"address_v4"`
	AddressV6     string `json:"address_v6"`
}

func (m *masqueConfig) available() bool {
	return m != nil && strings.TrimSpace(m.PrivateKey) != "" &&
		strings.TrimSpace(m.PeerPublicKey) != "" &&
		strings.TrimSpace(m.AddressV4) != ""
}

func parseMasquePrivateKey(value string) (*ecdsa.PrivateKey, error) {
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
	if err != nil {
		return nil, fmt.Errorf("MASQUE private key: %w", err)
	}
	if key, sec1Err := x509.ParseECPrivateKey(der); sec1Err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("MASQUE private key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("MASQUE private key is not ECDSA")
	}
	return key, nil
}

func parseMasquePeerKey(value string) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(value))
	if block == nil {
		return nil, errors.New("MASQUE peer public key is not PEM")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("MASQUE peer public key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("MASQUE peer public key is not ECDSA")
	}
	return key, nil
}

func verifyMasquePeerCert(peerKey *ecdsa.PublicKey) func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("MASQUE server presented no certificate")
		}
		cert, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return err
		}
		ecdsaPub, ok := cert.PublicKey.(*ecdsa.PublicKey)
		if !ok {
			return x509.ErrUnsupportedAlgorithm
		}
		if !ecdsaPub.Equal(peerKey) {
			return x509.CertificateInvalidError{
				Cert:   cert,
				Reason: x509.IncompatibleUsage,
				Detail: "MASQUE server public key mismatch",
			}
		}
		return nil
	}
}

func (m *masqueConfig) clientCertAndKeys() (*ecdsa.PrivateKey, *ecdsa.PublicKey, [][]byte, error) {
	privateKey, err := parseMasquePrivateKey(m.PrivateKey)
	if err != nil {
		return nil, nil, nil, err
	}
	peerKey, err := parseMasquePeerKey(m.PeerPublicKey)
	if err != nil {
		return nil, nil, nil, err
	}
	certificate, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(0),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(masqueCertLifetime),
	}, &x509.Certificate{}, &privateKey.PublicKey, privateKey)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("MASQUE client certificate: %w", err)
	}
	return privateKey, peerKey, [][]byte{certificate}, nil
}

func (m *masqueConfig) tlsConfig() (*tls.Config, error) {
	return m.tlsConfigForSNI(effectiveMasqueSNI(), []string{http3.NextProtoH3})
}

func (m *masqueConfig) tlsConfigForSNI(sni string, nextProtos []string) (*tls.Config, error) {
	privateKey, peerKey, cert, err := m.clientCertAndKeys()
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{
			{
				Certificate: cert,
				PrivateKey:  privateKey,
			},
		},
		ServerName:            sni,
		NextProtos:            nextProtos,
		InsecureSkipVerify:    true, // Mandatory SPKI pin checked below; SNI never matches IP.
		VerifyPeerCertificate: verifyMasquePeerCert(peerKey),
	}, nil
}

// dialUTLSChromeH2 dials a TLS connection over physicalDialer with a Chrome
// ClientHello fingerprint (uTLS) while keeping ALPN pinned to "h2", client
// certificate auth, and mandatory server SPKI pinning.
func (m *masqueConfig) dialUTLSChromeH2(ctx context.Context, rawConn net.Conn, sni string) (net.Conn, error) {
	privateKey, peerKey, cert, err := m.clientCertAndKeys()
	if err != nil {
		return nil, err
	}
	uConfig := &utls.Config{
		Certificates: []utls.Certificate{
			{
				Certificate: cert,
				PrivateKey:  privateKey,
			},
		},
		ServerName:            sni,
		NextProtos:            []string{"h2"},
		InsecureSkipVerify:    true, // Mandatory SPKI pin checked below.
		VerifyPeerCertificate: verifyMasquePeerCert(peerKey),
	}
	spec, specErr := utls.UTLSIdToSpec(utls.HelloChrome_Auto)
	if specErr != nil {
		uConn := utls.UClient(rawConn, uConfig, utls.HelloChrome_Auto)
		if err := uConn.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		return uConn, nil
	}
	// Pin ALPN to h2 inside the Chrome ClientHello spec so Cloudflare always
	// negotiates HTTP/2 for CONNECT-IP.
	for _, ext := range spec.Extensions {
		if alpn, ok := ext.(*utls.ALPNExtension); ok {
			alpn.AlpnProtocols = []string{"h2"}
		}
	}
	uConn := utls.UClient(rawConn, uConfig, utls.HelloCustom)
	if err := uConn.ApplyPreset(&spec); err != nil {
		return nil, err
	}
	if err := uConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return uConn, nil
}

// localAddresses returns the IPv4 interface address only, like the AmneziaWG
// path: the outer Android VPN is IPv4-only on mobile data.
func (m *masqueConfig) localAddresses() ([]netip.Addr, error) {
	value := strings.TrimSpace(m.AddressV4)
	if before, _, found := strings.Cut(value, "/"); found {
		value = before
	}
	address, err := netip.ParseAddr(value)
	if err != nil || !address.Is4() {
		return nil, errors.New("MASQUE device has no IPv4 interface address")
	}
	return []netip.Addr{address}, nil
}

// quic-go and connect-ip-go write to the standard logger; mute only on Android
// (where logcat is driven through flowRouterLogf).
var muteLibraryLog sync.Once

func muteMasqueLibraryLog() {
	muteLibraryLog.Do(func() { log.SetOutput(io.Discard) })
}

type masqueHandles struct {
	ipConn      *connectip.Conn
	http3Tr     *http3.Transport
	quicConn    *quic.Conn
	quicTr      *quic.Transport
	udpConn     *net.UDPConn
	http2Tr     *http2.Transport
}

func (h *masqueHandles) close() {
	if h == nil {
		return
	}
	if h.ipConn != nil {
		_ = h.ipConn.Close()
	}
	if h.http3Tr != nil {
		_ = h.http3Tr.Close()
	}
	if h.quicConn != nil {
		_ = h.quicConn.CloseWithError(0, "closed")
	}
	if h.quicTr != nil {
		_ = h.quicTr.Close()
	}
	if h.udpConn != nil {
		_ = h.udpConn.Close()
	}
	if h.http2Tr != nil {
		h.http2Tr.CloseIdleConnections()
	}
}

func dialMasqueH3(
	ctx context.Context,
	config *masqueConfig,
	endpoint *net.UDPAddr,
) (*masqueHandles, error) {
	tlsConfig, err := config.tlsConfig()
	if err != nil {
		return nil, err
	}
	template := uritemplate.MustNew(masqueConnectURI)
	headers := http.Header{"User-Agent": []string{""}}
	quicConfig := &quic.Config{
		EnableDatagrams:      true,
		KeepAlivePeriod:      masqueKeepalive,
		HandshakeIdleTimeout: masqueDialTimeout,
		MaxIdleTimeout:       masqueIdleTimeout,
		InitialPacketSize:    masqueMTU,
	}

	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		handles, err := dialMasqueH3Once(ctx, tlsConfig, quicConfig, template, headers, endpoint)
		if err == nil {
			return handles, nil
		}
		lastErr = err
		msg := err.Error()
		if !strings.Contains(msg, "failed to read response") || !strings.Contains(msg, "PROTOCOL_VIOLATION") {
			break
		}
	}
	return nil, lastErr
}

func dialMasqueH3Once(
	ctx context.Context,
	tlsConfig *tls.Config,
	quicConfig *quic.Config,
	template *uritemplate.Template,
	headers http.Header,
	endpoint *net.UDPAddr,
) (*masqueHandles, error) {
	ipv6 := endpoint.IP.To4() == nil
	listenAddr := "0.0.0.0:0"
	network := "udp4"
	if ipv6 {
		listenAddr = "[::]:0"
		network = "udp6"
	}
	pc, err := physicalUDPListenConfig(ipv6).ListenPacket(ctx, network, listenAddr)
	if err != nil {
		return nil, err
	}
	udpConn, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, errors.New("unexpected non-UDP packet conn")
	}

	qtr := &quic.Transport{Conn: udpConn, ConnectionIDLength: 20}
	qconn, err := qtr.Dial(ctx, endpoint, tlsConfig, quicConfig)
	if err != nil {
		_ = qtr.Close()
		_ = udpConn.Close()
		return nil, err
	}

	tr := &http3.Transport{
		EnableDatagrams: true,
		AdditionalSettings: map[uint64]uint64{
			0x276: 1, // SETTINGS_H3_DATAGRAM_00 required by Cloudflare edge
		},
		DisableCompression: true,
	}
	hconn := tr.NewClientConn(qconn)
	ipConn, _, err := connectip.Dial(ctx, hconn, template, "cf-connect-ip", headers, true)
	if err != nil {
		_ = tr.Close()
		_ = qconn.CloseWithError(0, "connect-ip dial failed")
		_ = qtr.Close()
		_ = udpConn.Close()
		return nil, err
	}
	return &masqueHandles{
		ipConn:   ipConn,
		http3Tr:  tr,
		quicConn: qconn,
		quicTr:   qtr,
		udpConn:  udpConn,
	}, nil
}

func dialMasqueH2(
	ctx context.Context,
	config *masqueConfig,
	endpoint *net.TCPAddr,
) (*masqueHandles, error) {
	template := uritemplate.MustNew(masqueConnectURI)
	headers := http.Header{
		"User-Agent":       []string{""},
		"cf-connect-proto": []string{"cf-connect-ip"},
		"pq-enabled":       []string{"false"},
	}
	sni := effectiveMasqueSNI()
	h2Tr := &http2.Transport{
		AllowHTTP:        false,
		ReadIdleTimeout:  5 * time.Second, // Active H2 PING liveness (usque-app pattern)
		PingTimeout:      5 * time.Second,
		MaxReadFrameSize: 1 << 20,
		DialTLSContext: func(dialCtx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
			rawConn, err := physicalDialer().DialContext(dialCtx, network, endpoint.String())
			if err != nil {
				return nil, err
			}
			tlsConn, err := config.dialUTLSChromeH2(dialCtx, rawConn, sni)
			if err != nil {
				_ = rawConn.Close()
				return nil, err
			}
			return tlsConn, nil
		},
	}
	h2Client := &http.Client{Transport: h2Tr}
	ipConn, _, err := connectip.DialH2(ctx, h2Client, template, headers)
	if err != nil {
		h2Tr.CloseIdleConnections()
		return nil, err
	}
	return &masqueHandles{
		ipConn:  ipConn,
		http2Tr: h2Tr,
	}, nil
}

func openMasque(
	ctx context.Context,
	config *masqueConfig,
	endpoint string,
	transport warpTransport,
	resolver func(context.Context, string) ([]netip.Addr, error),
	onFatal func(),
) (*warpTunnel, error) {
	muteMasqueLibraryLog()
	if !config.available() {
		return nil, errors.New("MASQUE device is not registered")
	}
	addresses, err := config.localAddresses()
	if err != nil {
		return nil, err
	}

	// Over HTTP/2 the CONNECT-IP stream is one long request bound to this
	// context, so it must outlive the dial; only the dial itself is bounded.
	dialContext, cancelDial := context.WithCancel(context.Background())
	dialDeadline := time.AfterFunc(masqueDialTimeout, cancelDial)
	stopParent := context.AfterFunc(ctx, cancelDial)

	var handles *masqueHandles
	if transport == transportMasqueH2 {
		var remote *net.TCPAddr
		remote, err = net.ResolveTCPAddr("tcp", endpoint)
		if err == nil {
			handles, err = dialMasqueH2(dialContext, config, remote)
		}
	} else {
		var remote *net.UDPAddr
		remote, err = net.ResolveUDPAddr("udp", endpoint)
		if err == nil {
			handles, err = dialMasqueH3(dialContext, config, remote)
		}
	}
	dialInTime := dialDeadline.Stop()
	parentAlive := stopParent()
	if err != nil || !dialInTime || !parentAlive {
		cancelDial()
		handles.close()
		if err == nil {
			err = errors.New("MASQUE dial timed out")
		}
		return nil, fmt.Errorf("MASQUE %s dial: %w", transport, err)
	}

	tunDevice, tunnelNet, err := netstack.CreateNetTUN(
		addresses,
		[]netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("1.0.0.1")},
		masqueMTU,
	)
	if err != nil {
		cancelDial()
		handles.close()
		return nil, err
	}

	stats := &masqueTrafficStats{}
	var fatalOnce sync.Once
	var fatalCallback atomic.Pointer[func()]
	if onFatal != nil {
		cb := onFatal
		fatalCallback.Store(&cb)
	}
	notifyFatal := func() {
		fatalOnce.Do(func() {
			if cb := fatalCallback.Load(); cb != nil && *cb != nil {
				(*cb)()
			}
		})
	}

	pumpContext, cancelPump := context.WithCancel(context.Background())
	outboundDone := make(chan struct{})

	// Outbound pump: userspace netstack -> MASQUE (batched, with ICMP PTB injection).
	// Keeps reading until tunDevice.Close() terminates Read() so gVisor's
	// unbuffered incomingPacket channel can never deadlock on shutdown.
	go func() {
		defer close(outboundDone)
		buffers := make([][]byte, masqueBatchSize)
		for i := range buffers {
			buffers[i] = make([]byte, masqueReadBuffer)
		}
		sizes := make([]int, masqueBatchSize)
		ipConn := handles.ipConn
		for {
			n, readErr := tunDevice.Read(buffers, sizes, 0)
			if readErr != nil {
				return
			}
			if pumpContext.Err() != nil {
				continue
			}
			for i := 0; i < n; i++ {
				pkt := buffers[i][:sizes[i]]
				if len(pkt) == 0 {
					continue
				}
				icmp, writeErr := ipConn.WritePacket(pkt)
				if len(icmp) > 0 {
					// Inject ICMP Packet Too Big back into gVisor so inner TCP lowers MSS.
					_, _ = tunDevice.Write([][]byte{icmp}, 0)
				}
				if writeErr != nil {
					if pumpContext.Err() == nil {
						var closeErr *connectip.CloseError
						if errors.As(writeErr, &closeErr) {
							notifyFatal()
						}
					}
					continue
				}
				stats.tx.Add(uint64(len(pkt)))
				stats.sent.Add(1)
			}
		}
	}()

	// Inbound pump: MASQUE -> userspace netstack.
	go func() {
		buffer := make([]byte, masqueReadBuffer)
		ipConn := handles.ipConn
		for pumpContext.Err() == nil {
			count, readErr := ipConn.ReadPacket(buffer, true)
			if readErr != nil {
				if pumpContext.Err() == nil {
					notifyFatal()
				}
				return
			}
			if count > 0 {
				stats.rx.Add(uint64(count))
				if _, writeErr := tunDevice.Write([][]byte{buffer[:count]}, 0); writeErr != nil {
					return
				}
			}
		}
	}()

	var closeOnce sync.Once
	var l4 *masqueL4Client
	closer := func() {
		closeOnce.Do(func() {
			fatalCallback.Store(nil)
			// Close tunDevice FIRST while outbound pump drains incomingPacket
			// until tunDevice.Read returns os.ErrClosed (fixes gVisor deadlock).
			_ = tunDevice.Close()
			cancelPump()
			cancelDial()
			handles.close()
			if l4 != nil {
				l4.close()
			}
			select {
			case <-outboundDone:
			case <-time.After(250 * time.Millisecond):
			}
		})
	}
	tunnel := &warpTunnel{
		net:           tunnelNet,
		resolver:      resolver,
		closer:        closer,
		masqueStats:   stats,
		setFatalHook:  func(fn func()) { fatalCallback.Store(&fn) },
		attachL4Close: func(client *masqueL4Client) { l4 = client },
	}
	return tunnel, nil
}

// buildMasqueCandidates returns the MASQUE part of a round: cached MASQUE
// winners, then QUIC endpoints, then a few HTTP/2 ones for networks that block
// UDP entirely.
func buildMasqueCandidates(cached []cachedEndpoint, networkKey string, rng *mrand.Rand) []warpCandidate {
	result := make([]warpCandidate, 0, masqueCachedLimit+masqueRoundH3+masqueRoundH2)
	seen := make(map[string]struct{})
	add := func(candidate warpCandidate) bool {
		key := candidate.transport.String() + "|" + candidate.endpoint
		if _, exists := seen[key]; exists {
			return false
		}
		seen[key] = struct{}{}
		result = append(result, candidate)
		return true
	}
	cachedAdded := 0
	for _, entry := range cached {
		if cachedAdded >= masqueCachedLimit || !entry.Transport.isMasque() || entry.Network != networkKey {
			continue
		}
		if add(warpCandidate{endpoint: entry.Endpoint, transport: entry.Transport, source: sourceCached}) {
			cachedAdded++
		}
	}

	h3 := make([]string, 0, len(masqueH3Hosts)*len(masquePorts))
	for _, host := range masqueH3Hosts {
		for _, port := range masquePorts {
			h3 = append(h3, net.JoinHostPort(host, strconv.Itoa(port)))
		}
	}
	rng.Shuffle(len(h3), func(i, j int) { h3[i], h3[j] = h3[j], h3[i] })
	added := 0
	for _, endpoint := range h3 {
		if added >= masqueRoundH3 {
			break
		}
		if add(warpCandidate{endpoint: endpoint, transport: transportMasqueH3, source: sourcePool}) {
			added++
		}
	}

	added = 0
	for attempts := 0; added < masqueRoundH2 && attempts < masqueRoundH2*8; attempts++ {
		prefix := masqueH2Pools[rng.Intn(len(masqueH2Pools))]
		base := prefix.Masked().Addr().As4()
		// Exclude .1: Cloudflare serves standard HTTPS certs (not MASQUE SPKI) on .1 TCP.
		base[3] = byte(randRange(rng, 2, 254))
		port := 443
		if rng.Intn(3) == 0 {
			port = masquePorts[rng.Intn(len(masquePorts))]
		}
		endpoint := net.JoinHostPort(netip.AddrFrom4(base).String(), strconv.Itoa(port))
		if add(warpCandidate{endpoint: endpoint, transport: transportMasqueH2, source: sourcePool}) {
			added++
		}
	}
	return result
}
