package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

type flowRouter struct {
	listenAddress string
	byeDPIAddress string
	dnsRelay      *net.UDPAddr
	warpRules     domainRules
	byeDPIRules   domainRules
	dns           *dnsCache
	warpConfig    warpConfig
	options       routerOptions
	routes        *routeCache
	endpoints     *endpointCache
	timings       autoTimings
	dial          routeDialer

	context context.Context
	cancel  context.CancelFunc
	listen  net.Listener

	warpMutex           sync.Mutex
	warp                *warpTunnel
	warpErr             error
	warpTried           time.Time
	warpProbeTarget     string
	warpProbeResolvedAt time.Time
	// Health watching and background replacement (warphealth.go).
	warpReselecting  bool
	warpDialFailures int
	// warpReconnects counts WARP flows revived from a new source port.
	warpReconnects int
	// warpUpgradeTried is the last background search for a better pair
	// than a non-ideal tunnel.
	warpUpgradeTried time.Time
	// warpUpgradeWait is the current pause between upgrade searches (0:
	// warpUpgradeEvery); it grows while searches find nothing better.
	warpUpgradeWait time.Duration
	// warpSwapped: an upgrade moved traffic to the probe identity, so the
	// main one probes now (activeWarpConfig).
	warpSwapped bool
	// warpDraining is the tunnel an upgrade replaced: its connections finish
	// there while new ones use the new tunnel.
	warpDraining *warpTunnel
	// warpSwitching: a backup is replacing the cut tunnel, which takes a
	// few seconds; WARP-pinned dials wait for it (dialWarpNetwork).
	warpSwitching bool
	// Backups of the live tunnel and their upkeep (warpbackup.go).
	warpBackups        []warpEvaluation
	warpLastCut        time.Time
	warpNeededRecovery time.Time
	warpBackupChecked  time.Time
	warpBackupRefilled time.Time
	// youtubeWarpUntil: a YouTube video stalled over TCP through ByeDPI on
	// this network, so YouTube goes through WARP until then.
	youtubeWarpUntil time.Time
	warpCheck        chan struct{}
	health           warpHealthSettings
	pingWarp         func(context.Context, *warpTunnel) error
	openWarpRoute    func(context.Context) (*warpTunnel, error)
	// openWarpPair opens one known pair (backups); tests replace it.
	openWarpPair func(ctx context.Context, config warpConfig, candidate warpCandidate, probeTarget string, timeout time.Duration) (*warpTunnel, error)
	activeConns  trackedConns
	dnsSem       chan struct{}
	closeOnce    sync.Once
	wait         sync.WaitGroup
}

const (
	warpRetryInterval    = 30 * time.Second
	warpUDPIdleTimeout   = 90 * time.Second
	dnsMaxConcurrent     = 64
	droppedQUICMaxBudget = 1024
)

var udpBufferPool = sync.Pool{
	New: func() any {
		buf := make([]byte, 65535)
		return &buf
	},
}

func newFlowRouter(listenAddress, byeDPIAddress, dnsRelayAddress, warpRulesText, byeDPIRulesText, warpJSON string, options routerOptions) (*flowRouter, error) {
	if _, err := net.ResolveTCPAddr("tcp", listenAddress); err != nil {
		return nil, fmt.Errorf("invalid router address: %w", err)
	}
	if _, err := net.ResolveTCPAddr("tcp", byeDPIAddress); err != nil {
		return nil, fmt.Errorf("invalid ByeDPI address: %w", err)
	}
	var dnsRelay *net.UDPAddr
	if dnsRelayAddress != "" {
		var err error
		dnsRelay, err = net.ResolveUDPAddr("udp4", dnsRelayAddress)
		if err != nil {
			return nil, fmt.Errorf("invalid DNS relay address: %w", err)
		}
	}
	config, err := parseWarpConfig(warpJSON)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	var routes *routeCache
	if options.AutoFallback {
		routes = newRouteCache(options.StateFile, time.Duration(options.LearnTTLSeconds)*time.Second)
	}
	if options.AvoidColos != nil {
		setWarpAvoidColos(*options.AvoidColos)
	} else {
		setWarpAvoidColos(nil)
	}
	setMasqueSNI(options.MasqueSNI)
	router := &flowRouter{
		listenAddress: listenAddress,
		byeDPIAddress: byeDPIAddress,
		dnsRelay:      dnsRelay,
		warpRules:     parseDomainRules(warpRulesText),
		byeDPIRules:   parseDomainRules(byeDPIRulesText),
		dns:           newDNSCache(),
		warpConfig:    config,
		options:       options,
		routes:        routes,
		endpoints:     newEndpointCache(options.EndpointCacheFile),
		timings:       defaultAutoTimings,
		context:       ctx,
		cancel:        cancel,
		dnsSem:        make(chan struct{}, dnsMaxConcurrent),
	}
	router.dial = router.dialRouteDefault
	router.warpCheck = make(chan struct{}, 1)
	router.health = defaultWarpHealth
	router.pingWarp = router.defaultPingWarp
	router.openWarpRoute = router.defaultOpenWarpRoute
	router.openWarpPair = func(ctx context.Context, config warpConfig, candidate warpCandidate, probeTarget string, timeout time.Duration) (*warpTunnel, error) {
		return openWarpPair(ctx, config, candidate, router.resolveWarpHost, probeTarget, timeout)
	}
	return router, nil
}

func (r *flowRouter) exchangeDNSViaRelay(query []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(r.context, 9*time.Second)
	defer cancel()
	return r.exchangeDNSViaRelayContext(ctx, query)
}

func (r *flowRouter) exchangeDNSViaRelayContext(ctx context.Context, query []byte) ([]byte, error) {
	if r.dnsRelay == nil {
		return nil, errors.New("DNS relay is unavailable")
	}
	if len(query) < 12 {
		return nil, errors.New("DNS query is too short")
	}
	connection, err := net.DialUDP("udp4", nil, r.dnsRelay)
	if err != nil {
		return nil, err
	}
	defer connection.Close()
	stopCancel := context.AfterFunc(ctx, func() {
		_ = connection.Close()
	})
	defer stopCancel()
	deadline := time.Now().Add(9 * time.Second)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	_ = connection.SetDeadline(deadline)
	if _, err = connection.Write(query); err != nil {
		return nil, err
	}
	bufPtr := udpBufferPool.Get().(*[]byte)
	response := *bufPtr
	count, err := connection.Read(response)
	if err != nil {
		udpBufferPool.Put(bufPtr)
		return nil, err
	}
	if count < 12 || response[0] != query[0] || response[1] != query[1] || response[2]&0x80 == 0 {
		udpBufferPool.Put(bufPtr)
		return nil, errors.New("invalid response from DNS relay")
	}
	result := append([]byte(nil), response[:count]...)
	udpBufferPool.Put(bufPtr)
	return result, nil
}

func (r *flowRouter) resolveWarpHost(ctx context.Context, host string) ([]netip.Addr, error) {
	query, ok := buildDNSQuery(host)
	if !ok {
		return nil, fmt.Errorf("invalid DNS name %q", host)
	}
	response, err := r.exchangeDNSViaRelayContext(ctx, query)
	if err != nil {
		return nil, err
	}
	message, ok := parseDNSMessage(response)
	if !ok || !message.response {
		return nil, errors.New("invalid DNS relay response")
	}
	addresses := make([]netip.Addr, 0, len(message.addresses))
	for _, value := range message.addresses {
		address, parseErr := netip.ParseAddr(value)
		if parseErr == nil && address.Is4() {
			addresses = append(addresses, address)
		}
	}
	if len(addresses) == 0 {
		return nil, fmt.Errorf("DNS relay returned no IPv4 address for %s", host)
	}
	return addresses, nil
}

func (r *flowRouter) start() error {
	listener, err := net.Listen("tcp4", r.listenAddress)
	if err != nil {
		return fmt.Errorf("listen for tun2socks: %w", err)
	}
	r.listen = listener
	flowRouterLogf(
		"Router started: WARP domains=%d, WARP networks=%d, ByeDPI domains=%d, ByeDPI networks=%d",
		len(r.warpRules.rules), len(r.warpRules.prefixes), len(r.byeDPIRules.rules), len(r.byeDPIRules.prefixes),
	)
	if r.routes != nil {
		flowRouterLogf("Auto fallback enabled: learned routes=%d, ttl=%s", r.routes.size(), r.routes.ttl)
	}
	if r.warpRules.all && !r.warpConfig.available() {
		_ = listener.Close()
		return errors.New("WARP mode requires a registered WARP profile")
	}
	if r.warpConfig.available() {
		probeContext, cancelProbe := context.WithTimeout(r.context, 15*time.Second)
		probeAddresses, resolveErr := r.resolveWarpHost(probeContext, "www.youtube.com")
		r.warpMutex.Lock()
		r.warpTried = time.Now()
		if resolveErr != nil {
			r.warpErr = fmt.Errorf("resolve WARP data probe through encrypted DNS: %w", resolveErr)
		} else {
			r.warpProbeTarget = net.JoinHostPort(probeAddresses[0].String(), "443")
			r.warpProbeResolvedAt = time.Now()
			flowRouterLogf("WARP data probe resolved through encrypted DNS: %s", r.warpProbeTarget)
			r.warp, r.warpErr = openWorkingWarp(
				probeContext,
				r.warpConfig,
				r.warpProbeTarget,
				r.resolveWarpHost,
				r.warpSelection(),
			)
			if r.warp != nil {
				r.warpBackups = r.warp.backups
			}
		}
		r.warpMutex.Unlock()
		cancelProbe()
		if r.warpErr != nil {
			flowRouterLogf("WARP preflight failed: %v", r.warpErr)
			if r.warpRules.all {
				// WARP mode starts anyway and keeps searching in the
				// background; connections wait for the tunnel meanwhile.
				flowRouterLogf("WARP mode: starting without a tunnel, searching in the background")
				r.wait.Add(1)
				go func() {
					defer r.wait.Done()
					r.reselectWarp(nil, "preflight found no pair in time")
				}()
			}
		}
		r.wait.Add(1)
		go func() {
			defer r.wait.Done()
			r.watchWarp()
		}()
	}
	r.wait.Add(1)
	go func() {
		defer r.wait.Done()
		for {
			connection, err := listener.Accept()
			if err != nil {
				if r.context.Err() != nil {
					return
				}
				continue
			}
			r.wait.Add(1)
			go func() {
				defer r.wait.Done()
				r.handle(connection)
			}()
		}
	}()
	return nil
}

func (r *flowRouter) close() {
	r.closeOnce.Do(func() {
		r.cancel()
		if r.listen != nil {
			_ = r.listen.Close()
		}
		r.activeConns.closeAll()
		warpClosed := make(chan struct{})
		go func() {
			r.warpMutex.Lock()
			if r.warp != nil {
				r.warp.close()
				r.warp = nil
			}
			if r.warpDraining != nil {
				r.warpDraining.close()
				r.warpDraining = nil
			}
			r.warpMutex.Unlock()
			close(warpClosed)
		}()
		select {
		case <-warpClosed:
		case <-time.After(2 * time.Second):
		}
		if r.routes != nil {
			r.routes.close()
		}
	})
	finished := make(chan struct{})
	go func() {
		r.wait.Wait()
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
	}
}

func (r *flowRouter) handle(connection net.Conn) {
	connection = r.activeConns.wrap(connection)
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(30 * time.Second))
	command, target, err := negotiateSocks(connection)
	if err != nil {
		return
	}
	_ = connection.SetDeadline(time.Time{})
	switch command {
	case socksConnect:
		r.handleConnect(connection, target)
	case socksUDP:
		r.handleUDP(connection)
	default:
		_ = writeSocksReply(connection, 7, nil)
	}
}

func (r *flowRouter) handleConnect(client net.Conn, target socksTarget) {
	targetWarp := r.warpRules.matches(target.host)
	targetByeDPI := r.byeDPIRules.matches(target.host)
	// Reject IPv6 literals that would go exclusively through the IPv4-only WARP
	// tunnel BEFORE sending a provisional SOCKS5 success, so tun2socks issues an
	// immediate TCP RST and dual-stack apps (Telegram, Instagram) switch to IPv4.
	if ip := net.ParseIP(target.host); ip != nil && ip.To4() == nil {
		if r.warpRules.all || targetWarp || r.autoWithoutByeDPI() {
			_ = writeSocksReply(client, 4, nil)
			return
		}
	}
	// tun2socks only releases application data after a successful SOCKS reply.
	// A provisional success lets us inspect TLS SNI/HTTP Host before choosing
	// ByeDPI or WARP inside this single Android VPN service.
	if writeSocksReply(client, 0, nil) != nil {
		return
	}
	// Telegram and other IP/CIDR rules can be selected immediately. Waiting for
	// an SNI that will never exist delays native protocols and can make clients
	// abandon an otherwise healthy connection.
	var initial []byte
	var host string
	if !targetWarp && !targetByeDPI {
		initial = readInitialPayload(client)
		host = sniffHost(initial)
	}
	if host == "" {
		host = r.dns.lookup(target.host)
	}
	if host == "" && net.ParseIP(target.host) == nil {
		host = target.host
	}

	useWarp := r.warpRules.matches(host) || targetWarp
	useByeDPI := r.byeDPIRules.matches(host) || targetByeDPI
	if (useByeDPI || isYouTubeHost(host)) && r.autoWithoutByeDPI() {
		// Auto without ByeDPI: its lists, and YouTube, go through WARP.
		useWarp, useByeDPI = true, false
	}
	autoFallback := r.routes != nil && !r.warpRules.all
	// Pinned: the WARP rules (Telegram and the user's lists) name it, so the
	// ByeDPI fallback is a stopgap for one connection, not a route to learn.
	pinned := autoFallback && useWarp
	base := orderRoutes(baseRouteOrder(useWarp, useByeDPI, autoFallback), 0, false, r.routeAvailable)
	if !autoFallback {
		// Keep the fixed routes even if WARP is unavailable; dialing it fails
		// with a clear error and falls back like before.
		base = baseRouteOrder(useWarp, useByeDPI, false)
	}
	key := routeKey(host, target)
	if autoFallback && isYouTubeHost(host) && !useByeDPI && r.youtubeViaWarp() && r.routeAvailable(routeWarp) {
		if existing, ok := r.routes.lookup(key); !ok || existing != routeWarp {
			r.routes.remember(key, routeWarp)
		}
	}
	var learned routeKind
	hasLearned := false
	if autoFallback {
		learned, hasLearned = r.routes.lookup(key)
	}
	if pinned && hasLearned && learned != routeWarp && r.warpState() == "ok" {
		// Learned during a WARP outage (or by an older version, which kept
		// a fallback through any hiccup for hours): WARP works now.
		r.routes.forget(key)
		hasLearned = false
		flowRouterLogf("Auto route forgotten: host=%s WARP is up again", key)
	}
	order := orderRoutes(base, learned, hasLearned, nil)
	ctx := r.context
	if pinned && len(order) > 0 && order[0] == routeWarp {
		// A cut flow fails the first dial; by the next one the tunnel has
		// usually reconnected or moved to a backup.
		order = append([]routeKind{routeWarp}, order...)
		ctx = context.WithValue(ctx, waitForWarpSwitchKey{}, true)
	}
	if hasLearned && learned != base[0] {
		flowRouterLogf("TCP route learned %s: host=%s target=%s", learned, key, target.address())
	} else if order[0] == routeWarp {
		flowRouterLogf("TCP route WARP: host=%s target=%s", host, target.address())
	} else if order[0] == routeByeDPI && !autoFallback {
		flowRouterLogf("TCP route ByeDPI: host=%s target=%s", host, target.address())
	}

	timings := r.timings
	if !autoFallback {
		timings = legacyTimings(r.warpRules.all)
	}
	result, err := r.connectWithFallbackContext(ctx, target, initial, order, autoFallback, timings, r.dial)
	if !autoFallback {
		for _, attempt := range result.attempts {
			flowRouterLogf("TCP route %s failed: host=%s target=%s: %v", attempt.route, host, target.address(), attempt.err)
		}
	} else {
		r.learnFromResult(key, base, learned, hasLearned, pinned, result, err)
	}
	if err != nil {
		return
	}
	upstream := r.activeConns.wrap(result.upstream)
	defer upstream.Close()
	if result.route == routeWarp {
		flowRouterLogf("TCP route WARP connected: host=%s target=%s", host, target.address())
	}
	if len(result.response) > 0 {
		if _, err = client.Write(result.response); err != nil {
			return
		}
	}
	stats := newConnStats(time.Now())
	stats.sent(len(initial), stats.started)
	stats.received(len(result.response), stats.started)
	if result.initialSent {
		initial = nil
	}
	defer func() {
		if line := stats.report(result.route, host, target.address(), time.Now()); line != "" {
			flowRouterLogf("%s", line)
		}
	}()
	countedClient := &countingConn{Conn: client, stats: stats}
	countedUpstream := &countingConn{Conn: upstream, stats: stats, upstream: true}
	if autoFallback && result.route != routeWarp && isVideoHost(host) && !useByeDPI && r.routeAvailable(routeWarp) {
		watched := newStallWatchedConn(countedUpstream)
		stop := watched.watch(videoStallSilence, func() {
			r.markYouTubeViaWarp(host, result.route)
			_ = client.Close()
			_ = upstream.Close()
		})
		defer stop()
		relayTCP(countedClient, watched, initial)
		return
	}
	relayTCP(countedClient, countedUpstream, initial)
}

// legacyTimings reproduces the fixed-route timeouts used outside Auto fallback.
func legacyTimings(warpOnly bool) autoTimings {
	warpTimeout := 4 * time.Second
	if warpOnly {
		warpTimeout = 8 * time.Second
	}
	return autoTimings{
		attempt: map[routeKind]time.Duration{
			routeWarp: warpTimeout, routeByeDPI: 15 * time.Second, routeDirect: 10 * time.Second,
		},
		probeBudget: time.Hour,
		lastDial: map[routeKind]time.Duration{
			routeWarp: warpTimeout, routeByeDPI: 15 * time.Second, routeDirect: 10 * time.Second,
		},
	}
}

func (r *flowRouter) warpState() string {
	r.warpMutex.Lock()
	defer r.warpMutex.Unlock()
	switch {
	case !r.warpConfig.available():
		return "unavailable"
	case r.warpReselecting:
		return "searching"
	case r.warp != nil:
		return "ok"
	case r.warpErr != nil:
		return "failed"
	default:
		return "idle"
	}
}

// warpInfo is what the main screen shows about the WARP route.
type warpInfo struct {
	State     string `json:"state"`
	Endpoint  string `json:"endpoint,omitempty"`
	Transport string `json:"transport,omitempty"`
	// PingMs is the TCP handshake time through the tunnel; -1 when not measured
	// or failed.
	PingMs int64 `json:"ping_ms"`
	// Colo is the Cloudflare location WARP exits from; Reconnects counts
	// flows revived from a new source port.
	Colo       string `json:"colo,omitempty"`
	Reconnects int    `json:"reconnects,omitempty"`
}

func (r *flowRouter) warpInfo(measurePing bool) warpInfo {
	info := warpInfo{State: r.warpState(), PingMs: -1}
	r.warpMutex.Lock()
	tunnel := r.warp
	r.warpMutex.Unlock()
	if tunnel == nil {
		return info
	}
	info.Endpoint = tunnel.endpoint
	info.Transport = tunnel.transport
	info.Colo = tunnel.colo
	r.warpMutex.Lock()
	info.Reconnects = r.warpReconnects
	r.warpMutex.Unlock()
	if measurePing {
		ctx, cancel := context.WithTimeout(r.context, 4*time.Second)
		defer cancel()
		if rtt, err := tunnel.ping(ctx, 3); err == nil {
			info.PingMs = rtt.Milliseconds()
			if info.PingMs == 0 {
				info.PingMs = 1
			}
		}
	}
	return info
}

func (r *flowRouter) warpSelection() warpSelection {
	return warpSelection{
		cache:      r.endpoints,
		networkKey: r.options.NetworkKey,
		masqueL4:   r.options.MasqueL4,
		onFatal:    r.requestWarpCheck,
	}
}

func (r *flowRouter) dialWarp(ctx context.Context, target string) (net.Conn, error) {
	return r.dialWarpNetwork(ctx, "tcp", target)
}

func (r *flowRouter) dialWarpNetwork(ctx context.Context, network, target string) (net.Conn, error) {
	r.warpMutex.Lock()
	if !r.warpConfig.available() {
		r.warpMutex.Unlock()
		return nil, errors.New("WARP configuration is unavailable")
	}
	tunnel := r.warp
	if tunnel == nil {
		// Selection runs in the background only (it needs more time than
		// one dial has). Auto mode fails fast and falls back to ByeDPI; WARP
		// mode waits for the tunnel within the dial's own deadline.
		startSearch := !r.warpReselecting && time.Since(r.warpTried) >= warpRetryInterval
		// A destination pinned to WARP also waits while a backup takes over:
		// seconds, against a fallback that is throttled for it.
		waitForTunnel := r.warpRules.all || (r.warpSwitching && waitsForWarpSwitch(ctx))
		err := r.warpErr
		if err == nil || r.warpReselecting {
			err = errWarpReselecting
		}
		r.warpMutex.Unlock()
		if startSearch {
			r.wait.Add(1)
			go func() {
				defer r.wait.Done()
				r.reselectWarp(nil, "a connection needs WARP")
			}()
		}
		if !waitForTunnel {
			return nil, err
		}
		for tunnel == nil {
			select {
			case <-ctx.Done():
				return nil, fmt.Errorf("WARP is still searching for an endpoint: %w", ctx.Err())
			case <-r.context.Done():
				return nil, r.context.Err()
			case <-time.After(250 * time.Millisecond):
			}
			r.warpMutex.Lock()
			tunnel = r.warp
			r.warpMutex.Unlock()
		}
	} else {
		r.warpMutex.Unlock()
	}
	// The dial runs without the lock so WARP connections do not queue behind
	// each other or behind a slow dial through a dying tunnel.
	connection, err := tunnel.dialNetworkContext(ctx, network, target)
	r.noteWarpDial(tunnel, err)
	return connection, err
}

func (r *flowRouter) exchangeDNSOverWarp(target socksTarget, query []byte) ([]byte, error) {
	if len(query) < 12 {
		return nil, errors.New("DNS query is too short")
	}
	ctx, cancel := context.WithTimeout(r.context, 6*time.Second)
	defer cancel()
	connection, err := r.dialWarpNetwork(ctx, "tcp", target.address())
	if err != nil {
		return nil, err
	}
	defer connection.Close()
	stopCancel := context.AfterFunc(ctx, func() {
		_ = connection.Close()
	})
	defer stopCancel()
	_ = connection.SetDeadline(time.Now().Add(6 * time.Second))
	packet := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(packet[:2], uint16(len(query)))
	copy(packet[2:], query)
	if _, err = connection.Write(packet); err != nil {
		return nil, err
	}
	header := make([]byte, 2)
	if _, err = io.ReadFull(connection, header); err != nil {
		return nil, err
	}
	length := int(binary.BigEndian.Uint16(header))
	if length < 12 || length > 65535 {
		return nil, errors.New("invalid DNS-over-TCP response size")
	}
	response := make([]byte, length)
	if _, err = io.ReadFull(connection, response); err != nil {
		return nil, err
	}
	return response, nil
}

func (r *flowRouter) handleUDP(control net.Conn) {
	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		_ = writeSocksReply(control, 1, nil)
		return
	}
	defer local.Close()
	if writeSocksReply(control, 0, local.LocalAddr()) != nil {
		return
	}
	// In WARP-only mode or Auto without ByeDPI, UDP does not need ByeDPI at all
	// (and must not break if ByeDPI is unavailable).
	needByeDPIUDP := !r.warpRules.all && !r.autoWithoutByeDPI()
	var upstream *upstreamUDP
	if needByeDPIUDP {
		upstream, err = openUpstreamUDP(r.byeDPIAddress)
		if err != nil {
			return
		}
		defer upstream.close()
	}

	clientState := &udpClientState{}
	type pendingWarpPacket struct {
		payload  []byte
		original []byte
	}
	type warpUDPState struct {
		connection net.Conn
		opening    bool
		pending    []pendingWarpPacket
		allowFallback bool
	}
	warpConnections := make(map[string]*warpUDPState)
	var warpConnectionsMutex sync.Mutex
	// Auto mode: YouTube's QUIC is dropped so apps use TCP through ByeDPI, and
	// other QUIC through ByeDPI is watched for stalls (quicstall.go).
	autoMode := r.routes != nil && !r.warpRules.all
	autoQUIC := autoMode && r.warpConfig.available()
	stalls := newQuicStallTracker()
	droppedQUIC := map[string]bool{}
	udpClosed := false
	sendViaByeDPI := func(packet []byte) {
		if upstream != nil {
			_, _ = upstream.socket.WriteToUDP(packet, upstream.target)
		}
	}
	defer func() {
		warpConnectionsMutex.Lock()
		udpClosed = true
		for _, state := range warpConnections {
			if state.connection != nil {
				_ = state.connection.Close()
			}
		}
		warpConnections = make(map[string]*warpUDPState)
		warpConnectionsMutex.Unlock()
	}()
	done := make(chan struct{})
	if upstream != nil {
		r.wait.Add(1)
		go func() {
			defer r.wait.Done()
			bufPtr := udpBufferPool.Get().(*[]byte)
			defer udpBufferPool.Put(bufPtr)
			buffer := *bufPtr
			for {
				count, _, err := upstream.socket.ReadFromUDP(buffer)
				if err != nil {
					close(done)
					return
				}
				packet := append([]byte(nil), buffer[:count]...)
				if frame, parseErr := parseUDPFrame(packet); parseErr == nil && frame.target.port == 53 {
					if message, ok := parseDNSMessage(frame.payload); ok && message.response {
						r.dns.rememberAnswers(message.id, message.addresses, message.ttl)
					}
				} else if parseErr == nil && frame.target.port == 443 && autoQUIC {
					stalls.down(frame.target.address())
				}
				clientState.mutex.Lock()
				clientAddress := clientState.address
				clientState.mutex.Unlock()
				if clientAddress != nil {
					_, _ = local.WriteToUDP(packet, clientAddress)
				}
			}
		}()
	}

	stopUDPOnRouterClose := context.AfterFunc(r.context, func() {
		_ = local.Close()
		if upstream != nil {
			upstream.close()
		}
	})
	defer stopUDPOnRouterClose()

	r.wait.Add(1)
	go func() {
		defer r.wait.Done()
		_, _ = io.Copy(io.Discard, control)
		_ = local.Close()
		if upstream != nil {
			_ = upstream.socket.Close()
		}
	}()

	bufPtr := udpBufferPool.Get().(*[]byte)
	defer udpBufferPool.Put(bufPtr)
	buffer := *bufPtr
	for {
		count, clientAddress, err := local.ReadFromUDP(buffer)
		if err != nil {
			return
		}
		clientState.mutex.Lock()
		clientState.address = clientAddress
		clientState.mutex.Unlock()
		packet := append([]byte(nil), buffer[:count]...)
		frame, parseErr := parseUDPFrame(packet)
		if parseErr == nil {
			if frame.target.port == 53 {
				if len(frame.payload) < 12 {
					continue
				}
				message, validQuery := parseDNSMessage(frame.payload)
				question := message.question
				queryID := message.id
				query := append([]byte(nil), frame.payload...)
				originalPacket := append([]byte(nil), packet...)
				target := frame.target
				clientCopy := *clientAddress
				select {
				case r.dnsSem <- struct{}{}:
				default:
					// Bound DNS goroutines under query storms.
					continue
				}
				r.wait.Add(1)
				go func() {
					defer r.wait.Done()
					defer func() { <-r.dnsSem }()
					response, dnsErr := r.exchangeDNSViaRelay(query)
					if dnsErr != nil {
						response, dnsErr = r.exchangeDNSOverWarp(target, query)
					}
					if dnsErr != nil {
						// Never leak plaintext UDP/53 to ISP via ByeDPI in WARP-only
						// or Auto-without-ByeDPI mode.
						if upstream != nil && !r.warpRules.all && !r.autoWithoutByeDPI() {
							if validQuery && !message.response {
								r.dns.rememberQuery(queryID, question)
							}
							_, _ = upstream.socket.WriteToUDP(originalPacket, upstream.target)
						}
						return
					}
					if answer, ok := parseDNSMessage(response); ok && answer.response {
						r.dns.rememberResolved(question, answer.addresses, answer.ttl)
					}
					responsePacket := []byte{0, 0, 0}
					responsePacket = append(responsePacket, target.raw...)
					responsePacket = append(responsePacket, response...)
					_, _ = local.WriteToUDP(responsePacket, &clientCopy)
				}()
				continue
			}
			host := r.dns.lookup(frame.target.host)
			// The DNS cache lets IP-based QUIC packets follow the same WARP rules as
			// TCP. Unknown UDP/443 must not be forced through WARP: doing that stalls
			// ordinary sites on mobile providers that impair WireGuard UDP.
			if autoMode && frame.target.port == 443 && !r.byeDPIRules.matches(host) &&
				!r.warpRules.matches(host) && !r.warpRules.matches(frame.target.host) &&
				!r.learnedWarp(host, frame.target.host) {
				key := routeKey(host, frame.target)
				switch {
				case isYouTubeHost(host) && autoQUIC && r.autoWithoutByeDPI():
					// No ByeDPI to carry its TCP: QUIC goes through WARP too.
					r.routes.remember(key, routeWarp)
				case isYouTubeHost(host) && autoQUIC && r.youtubeViaWarp():
					// TCP through ByeDPI stalled on this network: YouTube uses WARP.
					r.routes.remember(key, routeWarp)
				case isYouTubeHost(host):
					// ByeDPI cannot help QUIC, and direct QUIC to YouTube is cut after
					// the first megabytes. Without an answer the app switches to TCP,
					// which goes through ByeDPI at full speed.
					if !droppedQUIC[key] {
						if len(droppedQUIC) >= droppedQUICMaxBudget {
							clear(droppedQUIC)
						}
						droppedQUIC[key] = true
						flowRouterLogf("QUIC to YouTube dropped: host=%s target=%s; the app uses TCP through ByeDPI", key, frame.target.address())
					}
					continue
				case autoQUIC && stalls.up(frame.target.address()):
					r.routes.remember(key, routeWarp)
					flowRouterLogf("QUIC stalled through ByeDPI: host=%s target=%s; WARP from now on (ttl=%s)",
						key, frame.target.address(), r.routes.ttl)
				}
			}
			pinnedWarp := r.warpRules.all || r.warpRules.matches(host) || r.warpRules.matches(frame.target.host) ||
				(r.autoWithoutByeDPI() && (r.byeDPIRules.matches(host) || r.byeDPIRules.matches(frame.target.host)))
			if pinnedWarp || (!r.warpRules.all && r.learnedWarp(host, frame.target.host)) {
				// Never leak WARP-only, split-tunnel WARP, or Auto-without-ByeDPI UDP
				// packets directly out via ByeDPI.
				allowFallback := !pinnedWarp && !r.autoWithoutByeDPI() && upstream != nil
				key := frame.target.address()
				queued := pendingWarpPacket{
					payload:  append([]byte(nil), frame.payload...),
					original: append([]byte(nil), packet...),
				}
				warpConnectionsMutex.Lock()
				state := warpConnections[key]
				if state == nil {
					state = &warpUDPState{opening: true, pending: []pendingWarpPacket{queued}, allowFallback: allowFallback}
					warpConnections[key] = state
					target := frame.target
					warpTimeout := 4 * time.Second
					if r.warpRules.all {
						warpTimeout = 8 * time.Second
					}
					r.wait.Add(1)
					go func() {
						defer r.wait.Done()
						ctx, cancel := context.WithTimeout(r.context, warpTimeout)
						connection, dialErr := r.dialWarpNetwork(ctx, "udp", key)
						cancel()
						if dialErr != nil {
							warpConnectionsMutex.Lock()
							if warpConnections[key] != state {
								warpConnectionsMutex.Unlock()
								return
							}
							delete(warpConnections, key)
							pending := state.pending
							fallback := state.allowFallback
							warpConnectionsMutex.Unlock()
							if fallback {
								for _, queuedPacket := range pending {
									sendViaByeDPI(queuedPacket.original)
								}
							}
							return
						}

						// Packets can arrive while WARP is connecting. Drain the queue
						// before exposing the connection so writes stay ordered.
						for {
							warpConnectionsMutex.Lock()
							if udpClosed || warpConnections[key] != state {
								warpConnectionsMutex.Unlock()
								_ = connection.Close()
								return
							}
							pending := state.pending
							state.pending = nil
							if len(pending) == 0 {
								state.connection = connection
								state.opening = false
								warpConnectionsMutex.Unlock()
								break
							}
							warpConnectionsMutex.Unlock()

							for index, queuedPacket := range pending {
								_ = connection.SetReadDeadline(time.Now().Add(warpUDPIdleTimeout))
								if _, writeErr := connection.Write(queuedPacket.payload); writeErr != nil {
									warpConnectionsMutex.Lock()
									if warpConnections[key] == state {
										delete(warpConnections, key)
									}
									remainder := append([]pendingWarpPacket(nil), pending[index:]...)
									remainder = append(remainder, state.pending...)
									state.pending = nil
									fallback := state.allowFallback
									warpConnectionsMutex.Unlock()
									_ = connection.Close()
									if fallback {
										for _, fallbackPacket := range remainder {
											sendViaByeDPI(fallbackPacket.original)
										}
									}
									return
								}
							}
						}

						relayWarpUDP(connection, target, local, clientState)
						warpConnectionsMutex.Lock()
						if warpConnections[key] == state {
							delete(warpConnections, key)
						}
						warpConnectionsMutex.Unlock()
						_ = connection.Close()
					}()
					warpConnectionsMutex.Unlock()
					continue
				}

				if state.opening {
					if len(state.pending) < 64 {
						state.pending = append(state.pending, queued)
						warpConnectionsMutex.Unlock()
						continue
					}
					fallback := state.allowFallback
					warpConnectionsMutex.Unlock()
					if fallback {
						sendViaByeDPI(packet)
					}
					continue
				}

				connection := state.connection
				fallback := state.allowFallback
				warpConnectionsMutex.Unlock()
				if connection != nil {
					_ = connection.SetReadDeadline(time.Now().Add(warpUDPIdleTimeout))
					if _, writeErr := connection.Write(frame.payload); writeErr == nil {
						continue
					}
					warpConnectionsMutex.Lock()
					if warpConnections[key] == state {
						delete(warpConnections, key)
					}
					warpConnectionsMutex.Unlock()
					_ = connection.Close()
				}
				if fallback {
					sendViaByeDPI(packet)
				}
				continue
			}
		}
		if upstream == nil {
			continue
		}
		if _, err = upstream.socket.WriteToUDP(packet, upstream.target); err != nil {
			return
		}
		select {
		case <-done:
			return
		default:
		}
	}
}

func relayWarpUDP(connection net.Conn, target socksTarget, local *net.UDPConn, client *udpClientState) {
	bufPtr := udpBufferPool.Get().(*[]byte)
	defer udpBufferPool.Put(bufPtr)
	buffer := *bufPtr
	for {
		_ = connection.SetReadDeadline(time.Now().Add(warpUDPIdleTimeout))
		count, err := connection.Read(buffer)
		if err != nil {
			return
		}
		packet := []byte{0, 0, 0}
		packet = append(packet, target.raw...)
		packet = append(packet, buffer[:count]...)
		client.mutex.Lock()
		address := client.address
		client.mutex.Unlock()
		if address != nil {
			_, _ = local.WriteToUDP(packet, address)
		}
	}
}
