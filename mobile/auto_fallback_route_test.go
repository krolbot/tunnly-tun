// SPDX-License-Identifier: Apache-2.0
package mobile

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/krolbot/tunnly-tun/internal/engine"
	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"
)

// The ten rules and two balancers retain the anonymized historical #600 order.
const historicalAutoRouting = `{"domainStrategy":"IPIfNonMatch","rules":[
{"type":"field","network":"tcp,udp","inboundTag":["cdn-fallback"],"balancerTag":"Tunnly_CDN_Balancer"},
{"type":"field","inboundTag":["dns_inbound"],"balancerTag":"Tunnly_Normal_Balancer"},
{"type":"field","protocol":["bittorrent"],"outboundTag":"block"},
{"type":"field","port":443,"network":"udp","outboundTag":"block"},
{"type":"field","ip":["0.0.0.0/8","10.0.0.0/8","100.64.0.0/10","127.0.0.0/8","169.254.0.0/16","172.16.0.0/12","192.0.0.0/24","192.0.2.0/24","192.168.0.0/16","198.18.0.0/15","198.51.100.0/24","203.0.113.0/24","224.0.0.0/4","240.0.0.0/4","::1/128","fc00::/7","fe80::/10"],"domain":[],"outboundTag":"direct"},
{"type":"field","domain":["geosite:win-spy","geosite:torrent","geosite:category-ads"],"outboundTag":"block"},
{"type":"field","domain":["geosite:google-play","geosite:github","geosite:twitch-ads","geosite:youtube","geosite:telegram"],"balancerTag":"Tunnly_Normal_Balancer"},
{"type":"field","domain":["geosite:private","geosite:category-ru","geosite:whitelist","geosite:microsoft","geosite:apple","geosite:epicgames","geosite:riot","geosite:escapefromtarkov","geosite:steam","geosite:twitch","geosite:pinterest","geosite:faceit"],"outboundTag":"direct"},
{"type":"field","ip":["geoip:private","geoip:direct"],"outboundTag":"direct"},
{"type":"field","network":"tcp,udp","balancerTag":"Tunnly_Normal_Balancer"}],
"balancers":[{"tag":"Tunnly_Normal_Balancer","selector":["normal"],"strategy":{"type":"leastLoad","settings":{"maxRTT":"1s","expected":1,"tolerance":0.01}},"fallbackTag":"fallback-to-cdn"},
{"tag":"Tunnly_CDN_Balancer","selector":["cdn"],"strategy":{"type":"leastLoad","settings":{"maxRTT":"1s","expected":1,"tolerance":0.01}},"fallbackTag":"direct"}]}`

func historicalAutoProfile(t *testing.T, raw string) (string, string) {
	t.Helper()
	assets := t.TempDir()
	geoSites := &geodata.GeoSiteList{}
	for _, code := range []string{"win-spy", "torrent", "category-ads", "google-play", "github", "twitch-ads", "youtube", "telegram", "private", "category-ru", "whitelist", "microsoft", "apple", "epicgames", "riot", "escapefromtarkov", "steam", "twitch", "pinterest", "faceit"} {
		domain := "unmatched.invalid"
		if code == "steam" {
			domain = "direct.invalid"
		}
		if code == "github" {
			domain = "normal.invalid"
		}
		geoSites.Entry = append(geoSites.Entry, &geodata.GeoSite{Code: strings.ToUpper(code), Domain: []*geodata.Domain{{Type: geodata.Domain_Full, Value: domain}}})
	}
	geoIPs := &geodata.GeoIPList{Entry: []*geodata.GeoIP{
		{Code: "PRIVATE", Cidr: []*geodata.CIDR{{Ip: net.ParseIP("127.0.0.0").To4(), Prefix: 8}}},
		{Code: "DIRECT", Cidr: []*geodata.CIDR{{Ip: net.ParseIP("203.0.113.0").To4(), Prefix: 24}}},
	}}
	for name, data := range map[string]proto.Message{"geosite.dat": geoSites, "geoip.dat": geoIPs} {
		b, err := proto.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(assets, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatal(err)
	}
	outbounds := string(doc["outbounds"])
	outbounds = strings.Replace(outbounds, `"tag":"fail-closed"`, `"tag":"block"`, 1)
	outbounds = strings.Replace(outbounds, `"tag":"redispatch"`, `"tag":"fallback-to-cdn"`, 1)
	doc["outbounds"] = []byte(outbounds)
	doc["routing"] = json.RawMessage(historicalAutoRouting)
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return string(b), assets
}

func TestAutoLoopbackCDNRoute(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local Linux trust store fixture")
	}
	const child = "TUNNLY_TEST_AUTO_FALLBACK_CHILD"
	if os.Getenv(child) != "1" {
		ctx, cancel := context.WithTimeout(t.Context(), 65*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestAutoLoopbackCDNRoute$", "-test.timeout=62s")
		cmd.Env = append(os.Environ(), child+"=1")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("isolated Xray fixture: %v\n%s", err, output)
		}
		return
	}
	ca, certificate := managedAutoCertificate(t)
	t.Setenv("SSL_CERT_FILE", ca)
	var aStatus, bStatus, cdnStatus atomic.Int32
	aStatus.Store(204)
	bStatus.Store(503)
	cdnStatus.Store(204)
	gate := &managedAutoGate{release: make(chan struct{})}
	bothSilent := &managedAutoGate{release: make(chan struct{})}
	defer close(bothSilent.release)
	aBackend, aRequests, aFlows, closeA := historicalAutoHTTPS(t, certificate, &aStatus, gate, bothSilent)
	bBackend, bRequests, bFlows, closeB := historicalAutoHTTPS(t, certificate, &bStatus, bothSilent)
	cdnBackend, cdnRequests, cdnFlows, _ := historicalAutoHTTPS(t, certificate, &cdnStatus)
	cert, key := managedGatewayCertificate(t)
	aPort, stopA := managedAutoPeer(t, "xhttp", `{"host":"gateway.invalid","path":"/edge","mode":"auto"}`, aBackend.String(), cert, key)
	bPort, stopB := managedAutoPeer(t, "grpc", `{"serviceName":"/edge/pipe|batch","authority":"gateway.invalid"}`, bBackend.String(), cert, key)
	cdnPort, _ := managedAutoPeer(t, "grpc", `{"serviceName":"/edge/pipe|batch","authority":"gateway.invalid"}`, cdnBackend.String(), cert, key)
	raw := managedProfile([]managedAutoOutbound{{tag: "normal-a", port: aPort, network: "xhttp", settings: `{"host":"gateway.invalid","path":"/edge","mode":"auto"}`}, {tag: "normal-b", port: bPort, network: "grpc", settings: `{"serviceName":"/edge/pipe|batch","authority":"gateway.invalid"}`}, {tag: "cdn-proxy", port: cdnPort, network: "grpc", settings: `{"serviceName":"/edge/pipe|batch","authority":"gateway.invalid"}`}}, cert, true)
	raw = strings.Replace(raw, `],"routing":`, `,{"protocol":"loopback","tag":"redispatch","settings":{"inboundTag":"cdn-fallback"}},{"protocol":"freedom","tag":"direct","settings":{"redirect":"127.0.0.1:1"}}],"burstObservatory":{"subjectSelector":["normal-","cdn"],"pingConfig":{"destination":"https://gateway.invalid/probe","timeout":"1s","interval":"1s","sampling":1}},"routing":`, 1)
	raw = strings.Replace(raw, `"tag":"cdn-proxy"`, `"tag":"cdn"`, 1)
	raw = strings.Replace(raw, `"tag":"tun","settings":{"gateway":["10.0.0.1"]}`, `"tag":"tun","settings":{"gateway":["10.0.0.1"]},"sniffing":{"enabled":true,"routeOnly":true,"destOverride":["http","tls","quic"]}`, 1)
	raw, assets := historicalAutoProfile(t, raw)
	profile, err := Prepare("xray", raw, assets)
	if err != nil {
		t.Fatal(err)
	}
	link := &managedAutoLink{allow: true}
	pipe, err := NewPacketPipe(1500)
	if err != nil {
		t.Fatal(err)
	}
	defer pipe.Close()
	session, err := Start(profile, pipe, link)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Stop(1000)
	waitState(t, session, "running")
	if err := session.StartAuto("Tunnly_Normal_Balancer", "https://127.0.0.1:1/probe", http.StatusNoContent); !errors.Is(err, engine.ErrUnsupported) {
		t.Fatalf("private direct route admitted: %v", err)
	}
	const target = "https://gateway.invalid/probe"
	if err := session.StartAuto("Tunnly_Normal_Balancer", target, http.StatusNoContent); err != nil {
		t.Fatal(err)
	}
	autoNativeFlow(t, pipe, 43001, "gateway.invalid")
	first := waitManagedAutoSelected(t, session, "normal-a", 5*time.Second, &link.calls, aRequests)
	// The allocated six seconds must reach B while A's native request is still silent.
	gate.block.Store(true)
	released := false
	defer func() {
		if !released {
			close(gate.release)
		}
	}()
	bStatus.Store(204)
	started := time.Now()
	result, err := session.SignalAuto(first.Epoch, 6000)
	if err != nil || result.Outcome != autoSelected || result.SelectedOutbound != "normal-b" || time.Since(started) >= 6*time.Second {
		t.Fatalf("A silent, B up in 6000ms: %+v %v elapsed=%s", result, err, time.Since(started))
	}
	gate.block.Store(false)
	close(gate.release)
	released = true
	time.Sleep(100 * time.Millisecond)
	if got := session.State(); !strings.Contains(got, `"selectedOutbound":"normal-b"`) {
		t.Fatalf("late A displaced B: %s", got)
	}
	beforeA := aFlows.Load()
	autoNativeFlow(t, pipe, 43002, "flow.invalid")
	waitAutoFlow(t, bFlows, 1)
	if aFlows.Load() != beforeA || cdnFlows.Load() != 0 {
		t.Fatalf("native flow bypassed pinned B: A=%d B=%d CDN=%d", aFlows.Load(), bFlows.Load(), cdnFlows.Load())
	}
	aStatus.Store(503)
	if aRequests.Load() == 0 || bRequests.Load() == 0 {
		t.Fatalf("normal probes missing A=%d B=%d", aRequests.Load(), bRequests.Load())
	}
	bStatus.Store(503)
	started = time.Now()
	result, err = session.SignalAuto(first.Epoch, 6000)
	if err != nil || result.Outcome != autoExhausted || !result.PinReleased || result.SelectedOutbound != "" || time.Since(started) >= 6*time.Second {
		t.Fatalf("A/B completed 503 in 6000ms without pin release: %+v %v elapsed=%s", result, err, time.Since(started))
	}
	if strings.Contains(session.State(), `"selectedOutbound"`) {
		t.Fatalf("old pin remains: %s", session.State())
	}
	// HTTP 503 releases the SDK pin, but Xray's observatory still sees a live
	// transport. This is not a CDN handoff or a working TUN health check.
	beforeB := bFlows.Load()
	autoNativeFlow(t, pipe, 43003, "flow.invalid")
	waitAutoFlow(t, bFlows, beforeB+1)
	if cdnFlows.Load() != 0 {
		t.Fatalf("HTTP 503 alone unexpectedly moved traffic to CDN: B=%d CDN=%d", bFlows.Load(), cdnFlows.Load())
	}

	// Re-pin B in the same Session to exercise the distinct silent-A/B case.
	bStatus.Store(204)
	result, err = session.SignalAuto(first.Epoch, 6000)
	if err != nil || result.Outcome != autoSelected || result.SelectedOutbound != "normal-b" {
		t.Fatalf("failed to restore B pin before silent case: %+v %v", result, err)
	}
	bStatus.Store(503)
	beforeSilentA, beforeSilentB := aRequests.Load(), bRequests.Load()
	bothSilent.block.Store(true)
	started = time.Now()
	result, err = session.SignalAuto(first.Epoch, 6000)
	if err != nil || result.Outcome != autoTimeoutWithUntried || time.Since(started) < 3*time.Second || time.Since(started) >= 7*time.Second {
		t.Fatalf("silent A/B must remain untried in allocated window: %+v %v elapsed=%s", result, err, time.Since(started))
	}
	if aRequests.Load() <= beforeSilentA || bRequests.Load() <= beforeSilentB {
		t.Fatalf("silent signal skipped a peer: A=%d→%d B=%d→%d", beforeSilentA, aRequests.Load(), beforeSilentB, bRequests.Load())
	}
	if err := session.StopAutoForSelection(first.Epoch, first.Engine, result.SelectionGeneration-1); !errors.Is(err, engine.ErrCancelled) {
		t.Fatalf("stale stop changed selection: %v", err)
	}
	// A timeout need not release a pin; the generation-fenced stop must do so.
	if err := session.StopAutoForSelection(result.NetworkEpoch, result.EngineGeneration, result.SelectionGeneration); err != nil {
		t.Fatalf("cannot confirm stop after silent A/B: pinReleased=%t err=%v", result.PinReleased, err)
	}
	if strings.Contains(session.State(), `"selectedOutbound"`) {
		t.Fatalf("pin survived confirmed stop: %s", session.State())
	}

	// Separately fail the transports, not just their HTTP status. Observe a
	// fresh, unforced packet stream reaching CDN within a bounded wait.
	transportFailedAt := time.Now()
	stopA()
	stopB()
	closeA()
	closeB()
	deadline := time.Now().Add(25 * time.Second)
	for port := uint16(43004); time.Now().Before(deadline) && cdnFlows.Load() == 0; port++ {
		autoNativeFlow(t, pipe, port, "flow.invalid")
		time.Sleep(250 * time.Millisecond)
		if cdnFlows.Load() == 0 {
			time.Sleep(750 * time.Millisecond)
		}
	}
	if cdnFlows.Load() == 0 {
		t.Fatalf("no native CDN flow after transport failure: A=%d B=%d CDN=%d, probes=%d/%d/%d state=%s", aFlows.Load(), bFlows.Load(), cdnFlows.Load(), aRequests.Load(), bRequests.Load(), cdnRequests.Load(), session.State())
	}
	if cdnRequests.Load() == 0 {
		t.Fatal("CDN reserve did not answer the native observatory")
	}
	t.Logf("native CDN flow observed %s after transport failure (separate from 6000ms signal)", time.Since(transportFailedAt))
}

func historicalAutoHTTPS(t *testing.T, certificate tls.Certificate, status *atomic.Int32, gates ...*managedAutoGate) (net.Addr, *atomic.Int32, *atomic.Int32, func()) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	flows := &atomic.Int32{}
	requests := &atomic.Int32{}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/probe" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		requests.Add(1)
		for _, gate := range gates {
			if gate.block.Load() {
				<-gate.release
			}
		}
		w.WriteHeader(int(status.Load()))
	})}
	go func() {
		_ = server.Serve(tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{certificate}, GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if hello.ServerName == "flow.invalid" {
				flows.Add(1)
			}
			return nil, nil
		}}))
	}()
	stop := func() { _ = server.Close(); _ = listener.Close() }
	t.Cleanup(stop)
	return listener.Addr(), requests, flows, stop
}

// A fresh TCP stream goes through the actual packet adapter and Xray router.
// A distinct SNI identifies it at the local backend, separate from SDK probes.
func autoNativeFlow(t *testing.T, pipe *PacketPipe, port uint16, serverName string) {
	t.Helper()
	source := netip.MustParseAddr("10.0.0.2")
	destination := netip.MustParseAddr("198.20.0.1")
	clientPort := port
	sequence := uint32(100)
	send := func(ack uint32, flags byte, payload []byte) {
		t.Helper()
		segment := make([]byte, 20+len(payload))
		binary.BigEndian.PutUint16(segment[0:2], clientPort)
		binary.BigEndian.PutUint16(segment[2:4], 443)
		binary.BigEndian.PutUint32(segment[4:8], sequence)
		binary.BigEndian.PutUint32(segment[8:12], ack)
		segment[12], segment[13] = 0x50, flags
		binary.BigEndian.PutUint16(segment[14:16], 65535)
		copy(segment[20:], payload)
		pseudo := make([]byte, 12+len(segment))
		copy(pseudo[0:4], source.AsSlice())
		copy(pseudo[4:8], destination.AsSlice())
		pseudo[9] = 6
		binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(segment)))
		copy(pseudo[12:], segment)
		binary.BigEndian.PutUint16(segment[16:18], autoChecksum(pseudo))
		packet := make([]byte, 20+len(segment))
		packet[0], packet[8], packet[9] = 0x45, 64, 6
		binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
		copy(packet[12:16], source.AsSlice())
		copy(packet[16:20], destination.AsSlice())
		binary.BigEndian.PutUint16(packet[10:12], autoChecksum(packet[:20]))
		copy(packet[20:], segment)
		if !pipe.Submit(packet) {
			t.Fatalf("TUN-like packet rejected: length=%d generation=%d", len(packet), pipe.Generation())
		}
	}
	send(0, 0x02, nil)
	response := make(chan []byte, 1)
	go func() {
		for {
			packet := pipe.Receive()
			if packet == nil || len(packet) >= 40 && packet[9] == 6 && binary.BigEndian.Uint16(packet[22:24]) == clientPort && packet[33]&0x12 == 0x12 {
				response <- packet
				return
			}
		}
	}()
	var packet []byte
	select {
	case packet = <-response:
	case <-time.After(2 * time.Second):
		t.Fatal("no TCP SYN-ACK from native packet stack")
	}
	if len(packet) < 40 || packet[9] != 6 || packet[33]&0x12 != 0x12 {
		t.Fatalf("not a TCP SYN-ACK: %x", packet)
	}
	ack := binary.BigEndian.Uint32(packet[24:28]) + 1
	sequence++
	send(ack, 0x10, nil)
	// The native router observes the real TLS ClientHello and its SNI.
	client, server := net.Pipe()
	defer server.Close()
	go func() {
		_ = tls.Client(client, &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.X25519}}).Handshake()
		_ = client.Close()
	}()
	header := make([]byte, 5)
	if _, err := io.ReadFull(server, header); err != nil {
		t.Fatal(err)
	}
	payload := append([]byte{}, header...)
	body := make([]byte, int(binary.BigEndian.Uint16(header[3:5])))
	if _, err := io.ReadFull(server, body); err != nil {
		t.Fatal(err)
	}
	payload = append(payload, body...)
	send(ack, 0x18, payload)
}

func waitAutoFlow(t *testing.T, counter *atomic.Int32, want int32) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for counter.Load() < want {
		if time.Now().After(deadline) {
			t.Fatalf("native backend flow: got %d want %d", counter.Load(), want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func autoChecksum(data []byte) uint16 {
	var sum uint32
	for len(data) > 1 {
		sum += uint32(binary.BigEndian.Uint16(data[:2]))
		data = data[2:]
	}
	if len(data) == 1 {
		sum += uint32(data[0]) << 8
	}
	for sum>>16 != 0 {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}
