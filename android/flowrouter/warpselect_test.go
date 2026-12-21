package main

import (
	"path/filepath"
	"testing"
	"time"
)

func TestWarpEvaluationRanking(t *testing.T) {
	moscow := warpEvaluation{colo: "DME", sitesOK: 2, sites: 2, latency: 300 * time.Millisecond}
	stockholm := warpEvaluation{colo: "ARN", sitesOK: 2, sites: 2, latency: 500 * time.Millisecond}
	stockholmHalf := warpEvaluation{colo: "ARN", sitesOK: 1, sites: 2, latency: 100 * time.Millisecond}
	if !stockholm.perfect() || moscow.perfect() || stockholmHalf.perfect() {
		t.Fatal("perfect means every site outside the avoided locations")
	}
	if !stockholm.better(moscow) {
		t.Fatal("an exit outside the avoided locations wins when both open every site")
	}
	if !moscow.better(stockholmHalf) {
		t.Fatal("opening more sites outranks the location")
	}
	if best := bestEvaluation([]warpEvaluation{stockholmHalf, moscow, stockholm}); best.colo != "ARN" || best.sitesOK != 2 {
		t.Fatalf("best = %+v", best)
	}
	untested := warpEvaluation{colo: "", sitesOK: 0, sites: 0}
	if untested.perfect() {
		t.Fatal("an untested pair (sites=0) must never be considered perfect")
	}
}

func TestStallDetectorDozeGrace(t *testing.T) {
	var detector stallDetector
	tunnel := &warpTunnel{}
	start := time.Unix(2000, 0)
	detector.add(tunnel, start, 500, 1000, 10, 4*time.Second)
	// Simulating Android Doze: 15s pause between ticks must reset baseline.
	if detector.add(tunnel, start.Add(15*time.Second), 500, 1800, 16, 4*time.Second) {
		t.Fatal("waking from a Doze scheduling gap must not trigger a false stall")
	}
	// Normal 4s stall after wake still triggers.
	if !detector.add(tunnel, start.Add(19*time.Second), 500, 2600, 22, 4*time.Second) {
		t.Fatal("real stall after Doze grace should trigger")
	}
}

func TestStallDetector(t *testing.T) {
	var detector stallDetector
	tunnel := &warpTunnel{}
	start := time.Unix(1000, 0)
	if detector.add(tunnel, start, 500, 1000, 10, 4*time.Second) {
		t.Fatal("one sample is no stall")
	}
	if detector.add(tunnel, start.Add(2*time.Second), 500, 1400, 13, 4*time.Second) {
		t.Fatal("half a window is no stall")
	}
	if !detector.add(tunnel, start.Add(4*time.Second), 500, 1800, 16, 4*time.Second) {
		t.Fatal("sending for a whole window with nothing received is a stall")
	}
	detector.reset()
	detector.add(tunnel, start, 500, 1000, 10, 4*time.Second)
	if detector.add(tunnel, start.Add(4*time.Second), 520, 1800, 16, 4*time.Second) {
		t.Fatal("anything received means the flow is alive")
	}
	detector.reset()
	detector.add(tunnel, start, 500, 1000, 10, 4*time.Second)
	if detector.add(tunnel, start.Add(4*time.Second), 500, 1032, 11, 4*time.Second) {
		t.Fatal("a lone keepalive is no stall")
	}
}

func TestEndpointCacheKeepsLocations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "endpoints.json")
	cache := newEndpointCache(path)
	candidate := warpCandidate{endpoint: "8.39.125.105:1701", profile: defaultAWGProfile(), source: sourcePool, transport: transportAWG}
	cache.rememberEvaluated("wifi:home", candidate, 40*time.Millisecond, "ARN", true)
	cache.noteColo("wifi:home", "8.35.211.176:1701", "DME")

	reloaded := newEndpointCache(path)
	entries := reloaded.snapshot()
	if len(entries) != 1 || entries[0].Colo != "ARN" || !entries[0].Sites {
		t.Fatalf("entries = %+v", entries)
	}
	if reloaded.poolColo("wifi:home", "8.35.211.9:2408") != "DME" || reloaded.poolColo("wifi:home", "8.39.125.1:500") != "ARN" {
		t.Fatal("pool locations must survive a reload")
	}
	if reloaded.poolColo("mobile:x", "8.39.125.1:500") != "" {
		t.Fatal("pool locations are per network")
	}
	reloaded.sitesFailed("wifi:home", candidate)
	if reloaded.snapshot()[0].Sites {
		t.Fatal("a pair that failed with the main key must lose its site flag")
	}
}

func TestParseWarpConfigProbe(t *testing.T) {
	key := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	config, err := parseWarpConfig(`{"private_key":"` + key + `","peer_public_key":"` + key + `","endpoint":"162.159.192.1:2408","address_v4":"172.16.0.2",` +
		`"probe":{"private_key":"` + key + `","peer_public_key":"` + key + `","endpoint":"162.159.192.1:2408","address_v4":"172.16.0.2"}}`)
	if err != nil || config.Probe == nil || config.Probe.PersistentKA != 25 {
		t.Fatalf("config = %+v, %v", config, err)
	}
	config, err = parseWarpConfig(`{"private_key":"` + key + `","peer_public_key":"` + key + `","endpoint":"162.159.192.1:2408","address_v4":"172.16.0.2",` +
		`"probe":{"private_key":"bad"}}`)
	if err != nil || config.Probe != nil {
		t.Fatal("a broken probe device must be ignored, not fail the profile")
	}
}

func TestYouTubeHosts(t *testing.T) {
	for _, host := range []string{"rr1---sn-gvnuxaxjvh-axq6.googlevideo.com", "www.youtube.com", "i.ytimg.com", "YT3.GGPHT.COM.", "youtubei.googleapis.com"} {
		if !isYouTubeHost(host) {
			t.Errorf("%s is a YouTube host", host)
		}
	}
	for _, host := range []string{"", "notyoutube.com", "www.google.com", "googleapis.com"} {
		if isYouTubeHost(host) {
			t.Errorf("%s is not a YouTube host", host)
		}
	}
	if !isVideoHost("rr4---sn-abc.googlevideo.com") || isVideoHost("www.youtube.com") {
		t.Fatal("only googlevideo serves video")
	}
}

func TestStallWatchedConn(t *testing.T) {
	watched := &stallWatchedConn{}
	base := time.Unix(1000, 0)
	watched.lastDown.Store(base.UnixNano())
	if watched.stalled(base.Add(time.Minute), videoStallSilence) {
		t.Fatal("silence with no request pending (a paused player) is no stall")
	}
	watched.lastUp.Store(base.Add(time.Second).UnixNano())
	if watched.stalled(base.Add(5*time.Second), videoStallSilence) {
		t.Fatal("five seconds is no stall yet")
	}
	if !watched.stalled(base.Add(9*time.Second), videoStallSilence) {
		t.Fatal("a pending request with the server silent for 8 s is a stall")
	}
	watched.lastDown.Store(base.Add(8 * time.Second).UnixNano())
	watched.pendingSince.Store(0)
	if watched.stalled(base.Add(9*time.Second), videoStallSilence) {
		t.Fatal("new data ends the stall")
	}
	// Paused for 20s on an idle keep-alive connection, then resumes with a request:
	// silence must be measured from the new request, not from lastDown.
	watched.lastUp.Store(base.Add(28 * time.Second).UnixNano())
	watched.pendingSince.Store(base.Add(28 * time.Second).UnixNano())
	if watched.stalled(base.Add(29*time.Second), videoStallSilence) {
		t.Fatal("resuming after a long pause must not immediately stall")
	}
	if !watched.stalled(base.Add(36*time.Second), videoStallSilence) {
		t.Fatal("silence for 8s after resuming should stall")
	}
}

func TestQuicStallTracker(t *testing.T) {
	now := time.Unix(1000, 0)
	tracker := newQuicStallTracker()
	tracker.now = func() time.Time { return now }
	target := "142.251.1.1:443"
	for index := 0; index < 20; index++ {
		if tracker.up(target) {
			t.Fatal("a flow that never received anything is not a stall (blocked QUIC falls back on its own)")
		}
	}
	tracker.down(target)
	now = now.Add(time.Second)
	for index := 0; index < quicStallPackets; index++ {
		if tracker.up(target) {
			t.Fatal("a second of silence is no stall")
		}
	}
	now = now.Add(quicStallSilence)
	if !tracker.up(target) {
		t.Fatal("silence with the client still sending is a stall")
	}
	if tracker.up(target) {
		t.Fatal("a stall is reported once")
	}
	tracker.down(target)
	// Pausing for 10s then sending a quick burst must NOT immediately flag a stall.
	now = now.Add(10 * time.Second)
	for index := 0; index < quicStallPackets; index++ {
		if tracker.up(target) {
			t.Fatal("sending a burst right after an idle pause must not be treated as a stall")
		}
	}
	// Continuing to send with no reply for quicStallSilence DOES report a stall.
	now = now.Add(quicStallSilence)
	if !tracker.up(target) {
		t.Fatal("after new data a later sustained silence is reported again")
	}
}

func TestAWG3LinesAreAcceptedByDevice(t *testing.T) {
	key := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	config, err := parseWarpConfig(`{"private_key":"` + key + `","peer_public_key":"` + key + `","endpoint":"127.0.0.1:9","address_v4":"172.16.0.2"}`)
	if err != nil {
		t.Fatal(err)
	}
	tunnel, err := openWarp(config, "127.0.0.1:9", defaultAWGProfile(), nil)
	if err != nil {
		t.Fatalf("AWG 3 lines rejected: %v", err)
	}
	if err := tunnel.reconnect(); err != nil {
		t.Fatalf("reconnect with a keepalive range: %v", err)
	}
	tunnel.close()
}

func TestWarpAvoidColosFromOptions(t *testing.T) {
	defer setWarpAvoidColos(nil)
	options, err := parseRouterOptions(`{"avoid_colos":["dme"]}`)
	if err != nil || options.AvoidColos == nil {
		t.Fatalf("options = %+v, %v", options, err)
	}
	setWarpAvoidColos(*options.AvoidColos)
	if !warpAvoided("DME") || warpAvoided("LED") {
		t.Fatal("only the chosen location is avoided")
	}
	setWarpAvoidColos([]string{})
	if warpAvoided("DME") {
		t.Fatal("an empty list avoids nothing")
	}
	setWarpAvoidColos(nil)
	if !warpAvoided("DME") || !warpAvoided("LED") {
		t.Fatal("absent means Moscow and Saint Petersburg")
	}
}
