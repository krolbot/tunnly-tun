// SPDX-License-Identifier: Apache-2.0
package xray

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/krolbot/tunnly-tun/internal/engine"
	"github.com/xtls/xray-core/common/geodata"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/extension"
	"github.com/xtls/xray-core/features/routing"
	routingsession "github.com/xtls/xray-core/features/routing/session"
	"google.golang.org/protobuf/proto"
)

func fallbackRouteProfile(secondaryRule, secondaryBalancer string) string {
	return fmt.Sprintf(`{"dns":{"servers":["192.0.2.53"]},"inbounds":[{"protocol":"tun","tag":"tun","settings":{"gateway":["10.0.0.1"]}}],"outbounds":[{"protocol":"blackhole","tag":"blocked"},{"protocol":"freedom","tag":"direct"},{"protocol":"vless","tag":"normal-a","settings":{"address":"127.0.0.1","port":1,"id":"d4580bbc-fbce-480f-a5e2-d4401b7ed9f1","encryption":"none"}},{"protocol":"vless","tag":"normal-b","settings":{"address":"127.0.0.1","port":2,"id":"d4580bbc-fbce-480f-a5e2-d4401b7ed9f1","encryption":"none"}},{"protocol":"vless","tag":"cdn","settings":{"address":"127.0.0.1","port":3,"id":"d4580bbc-fbce-480f-a5e2-d4401b7ed9f1","encryption":"none"}},{"protocol":"loopback","tag":"redispatch","settings":{"inboundTag":"cdn-fallback"}}],"routing":{"balancers":[{"tag":"normal","selector":["normal-"],"fallbackTag":"redispatch"},%s],"rules":[{"type":"field","inboundTag":["cdn-fallback"],%s},{"type":"field","inboundTag":["tun"],"network":"tcp,udp","balancerTag":"normal"}]}}`, secondaryBalancer, secondaryRule)
}

// This rule order and the two leastLoad groups mirror the anonymized
// build_xray/template snapshot; only outbound transports and geo entries are local.
const historicalRouting = `{"domainStrategy":"IPIfNonMatch","rules":[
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

func historicalLocalRoute(t *testing.T, raw string) (string, string) {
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
	var document map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &document); err != nil {
		t.Fatal(err)
	}
	document["outbounds"] = []byte(strings.Replace(string(document["outbounds"]), `"tag":"redispatch"`, `"tag":"fallback-to-cdn"`, 1))
	document["outbounds"] = []byte(strings.Replace(string(document["outbounds"]), `"tag":"blocked"`, `"tag":"block"`, 1))
	document["routing"] = json.RawMessage(historicalRouting)
	b, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return string(b), assets
}

func TestAutoFallbackRouteProof(t *testing.T) {
	good := fallbackRouteProfile(`"balancerTag":"reserve"`, `{"tag":"reserve","selector":["cdn"]}`)
	for _, tc := range []struct {
		name, raw string
		managed   bool
	}{
		{"proxy-only secondary group", good, true},
		{"direct secondary rule", fallbackRouteProfile(`"outboundTag":"direct"`, `{"tag":"reserve","selector":["cdn"]}`), false},
		{"secondary group includes direct", fallbackRouteProfile(`"balancerTag":"reserve"`, `{"tag":"reserve","selector":["cdn","direct"]}`), false},
		{"secondary fallback direct", fallbackRouteProfile(`"balancerTag":"reserve"`, `{"tag":"reserve","selector":["cdn"],"fallbackTag":"direct"}`), true},
		{"secondary fallback cycles into primary", fallbackRouteProfile(`"balancerTag":"reserve"`, `{"tag":"reserve","selector":["cdn"],"fallbackTag":"normal-a"}`), false},
		{"secondary overlaps primary", fallbackRouteProfile(`"balancerTag":"reserve"`, `{"tag":"reserve","selector":["normal-","cdn"],"fallbackTag":"direct"}`), false},
		{"secondary selects loopback", fallbackRouteProfile(`"balancerTag":"reserve"`, `{"tag":"reserve","selector":["redispatch","cdn"]}`), false},
		{"cycle", fallbackRouteProfile(`"outboundTag":"redispatch"`, `{"tag":"reserve","selector":["cdn"]}`), false},
		{"ambiguous conditional", fallbackRouteProfile(`"domain":["example.invalid"],"balancerTag":"reserve"`, `{"tag":"reserve","selector":["cdn"]}`), false},
		{"same inbound redispatch", strings.Replace(good, `"inboundTag":"cdn-fallback"`, `"inboundTag":"tun"`, 1), false},
		{"generated private rule before tail", strings.Replace(good, `{"type":"field","inboundTag":["tun"],"network":"tcp,udp","balancerTag":"normal"}`, `{"type":"field","ip":["127.0.0.0/8"],"outboundTag":"direct"},{"type":"field","network":"tcp,udp","balancerTag":"normal"}`, 1), true},
		{"early direct for TUN", strings.Replace(good, `{"type":"field","inboundTag":["tun"],"network":"tcp,udp","balancerTag":"normal"}`, `{"type":"field","inboundTag":["tun"],"outboundTag":"direct"},{"type":"field","inboundTag":["tun"],"network":"tcp,udp","balancerTag":"normal"}`, 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Prepare(tc.raw, "")
			if err != nil {
				t.Fatal(err)
			}
			if got := p.managed == "normal"; got != tc.managed {
				t.Fatalf("managed=%q want %t", p.managed, tc.managed)
			}
		})
	}
}

// The client is the pinned native Xray core. Disposable local SOCKS5 peers
// report which actual outbound receives each unforced TUN-tagged request.
func TestAutoFallbackNativeXrayPath(t *testing.T) {
	var bCount, cdnCount, bAccepted, cdnAccepted atomic.Int32
	peer := func(counter, accepted *atomic.Int32) (int, net.Listener) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				accepted.Add(1)
				go func() {
					defer conn.Close()
					_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
					var greeting [2]byte
					if _, err := io.ReadFull(conn, greeting[:]); err != nil || greeting[0] != 5 {
						return
					}
					if _, err := io.CopyN(io.Discard, conn, int64(greeting[1])); err != nil {
						return
					}
					if _, err := conn.Write([]byte{5, 0}); err != nil {
						return
					}
					var request [4]byte
					if _, err := io.ReadFull(conn, request[:]); err != nil || request[0] != 5 || request[1] != 1 {
						return
					}
					length := int64(4)
					switch request[3] {
					case 1:
					case 4:
						length = 16
					case 3:
						var n [1]byte
						if _, err := io.ReadFull(conn, n[:]); err != nil {
							return
						}
						length = int64(n[0])
					default:
						return
					}
					if _, err := io.CopyN(io.Discard, conn, length+2); err != nil {
						return
					}
					if _, err := conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 1}); err != nil {
						return
					}
					reader := bufio.NewReader(conn)
					firstLine := ""
					for {
						line, err := reader.ReadString('\n')
						if err != nil {
							return
						}
						if firstLine == "" {
							firstLine = line
						}
						if line == "\r\n" {
							break
						}
					}
					if strings.Contains(firstLine, "/route") {
						counter.Add(1)
					}
					_, _ = io.WriteString(conn, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
				}()
			}
		}()
		return listener.Addr().(*net.TCPAddr).Port, listener
	}
	bPort, bPeer := peer(&bCount, &bAccepted)
	cdnPort, cdnPeer := peer(&cdnCount, &cdnAccepted)
	raw := fallbackRouteProfile(`"balancerTag":"reserve"`, `{"tag":"reserve","selector":["cdn"],"strategy":{"type":"leastLoad","settings":{"expected":1}},"fallbackTag":"direct"}`)
	raw = strings.Replace(raw, `"tag":"tun","settings":{"gateway":["10.0.0.1"]}`, `"tag":"tun","settings":{"gateway":["10.0.0.1"]},"sniffing":{"enabled":true,"routeOnly":true,"destOverride":["http","tls","quic"]}`, 1)
	raw = strings.Replace(raw, `{"type":"field","inboundTag":["tun"],"network":"tcp,udp","balancerTag":"normal"}`, `{"type":"field","ip":["127.0.0.0/8","192.0.2.0/24","198.18.0.0/15","203.0.113.0/24"],"outboundTag":"direct"},{"type":"field","protocol":["bittorrent"],"outboundTag":"blocked"},{"type":"field","network":"tcp,udp","balancerTag":"normal"}`, 1)
	raw = strings.Replace(raw, `"selector":["normal-"],"fallbackTag":"redispatch"`, `"selector":["normal-"],"strategy":{"type":"leastLoad","settings":{"expected":1}},"fallbackTag":"redispatch"`, 1)
	direct, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer direct.Close()
	var directCount atomic.Int32
	go func() {
		for {
			conn, err := direct.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				reader := bufio.NewReader(conn)
				for {
					line, err := reader.ReadString('\n')
					if err != nil {
						return
					}
					if line == "\r\n" {
						break
					}
				}
				directCount.Add(1)
				_, _ = io.WriteString(conn, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			}()
		}
	}()
	raw = strings.Replace(raw, `{"protocol":"freedom","tag":"direct"}`, fmt.Sprintf(`{"protocol":"freedom","tag":"direct","settings":{"redirect":%q}}`, direct.Addr().String()), 1)
	for tag, port := range map[string]int{"normal-b": bPort, "cdn": cdnPort} {
		oldPort := 2
		if tag == "cdn" {
			oldPort = 3
		}
		old := fmt.Sprintf(`{"protocol":"vless","tag":%q,"settings":{"address":"127.0.0.1","port":%d,"id":"d4580bbc-fbce-480f-a5e2-d4401b7ed9f1","encryption":"none"}}`, tag, oldPort)
		proxy := fmt.Sprintf(`{"protocol":"socks","tag":%q,"settings":{"servers":[{"address":"127.0.0.1","port":%d}]}}`, tag, port)
		if !strings.Contains(raw, old) {
			t.Fatal("missing proxy fixture", tag)
		}
		raw = strings.Replace(raw, old, proxy, 1)
	}
	raw = strings.Replace(raw, `"routing":`, `"burstObservatory":{"subjectSelector":["normal-","cdn"],"pingConfig":{"destination":"http://198.20.0.1:8080/health","timeout":"1s","interval":"10s","sampling":1}},"routing":`, 1)
	raw, assets := historicalLocalRoute(t, raw)
	profile, err := Prepare(raw, assets)
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := profile.Start(t.Context(), newPacketTestPort(), &testUnderlay{}, 1500)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close() })
	if _, err := runtime.ManagedCandidatesFor("Tunnly_Normal_Balancer", "https://198.20.0.1:8080/route"); err != nil {
		t.Fatalf("unmanaged public TCP target: %v", err)
	}
	if _, err := runtime.ManagedCandidatesFor("Tunnly_Normal_Balancer", "https://127.0.0.1:1/route"); err == nil {
		t.Fatal("private target escaped the direct rule")
	}
	if _, err := runtime.ManagedCandidatesFor("Tunnly_Normal_Balancer", "https://direct.invalid/route"); err == nil {
		t.Fatal("geosite direct target escaped the direct rule")
	}
	if _, err := runtime.ManagedCandidatesFor("Tunnly_Normal_Balancer", "https://normal.invalid/route"); !errors.Is(err, engine.ErrUnsupported) {
		t.Fatalf("domain target should be unmanageable without original IP: %v", err)
	}
	if _, err := runtime.ManagedCandidatesFor("Tunnly_Normal_Balancer", "https://cp.cloudflare.com/generate_204"); !errors.Is(err, engine.ErrUnsupported) {
		t.Fatalf("actual host target should be unmanageable without original IP: %v", err)
	}
	// The logical target is public and the proxy peers remain on loopback.
	target, err := xnet.ParseDestination("tcp:198.20.0.1:8080")
	if err != nil {
		t.Fatal(err)
	}
	request := func(wantOK bool) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		conn, err := core.Dial(session.ContextWithInbound(ctx, &session.Inbound{Tag: "tun"}), runtime.instance, target)
		if err != nil {
			t.Fatalf("dial route: %v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, err = io.WriteString(conn, "GET /route HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
		var line string
		if err == nil {
			line, err = bufio.NewReader(conn).ReadString('\n')
		}
		if wantOK && (err != nil || !strings.Contains(line, "204 No Content")) {
			t.Fatalf("routed request: %v / %q", err, line)
		}
		if !wantOK && err == nil {
			t.Fatalf("unprotected or dead route returned %q", line)
		}
	}
	if err := runtime.Override("Tunnly_Normal_Balancer", "normal-b"); err != nil {
		t.Fatal(err)
	}
	request(true)
	if bCount.Load() != 1 || cdnCount.Load() != 0 || directCount.Load() != 0 {
		t.Fatalf("B path: B=%d CDN=%d direct=%d accepted B=%d CDN=%d", bCount.Load(), cdnCount.Load(), directCount.Load(), bAccepted.Load(), cdnAccepted.Load())
	}
	if err := bPeer.Close(); err != nil {
		t.Fatal(err)
	}
	observer := runtime.instance.GetFeature(extension.ObservatoryType()).(interface{ Check([]string) })
	observer.Check([]string{"normal-a", "normal-b", "cdn"})
	if err := runtime.Override("Tunnly_Normal_Balancer", ""); err != nil {
		t.Fatal(err)
	}
	router := runtime.instance.GetFeature(routing.RouterType()).(routing.Router)
	deadline := time.Now().Add(5 * time.Second)
	for {
		route, err := router.PickRoute(&routingsession.Context{Inbound: &session.Inbound{Tag: "tun"}, Outbound: &session.Outbound{Target: target}})
		reserve, reserveErr := router.PickRoute(&routingsession.Context{Inbound: &session.Inbound{Tag: "cdn-fallback"}, Outbound: &session.Outbound{Target: target}})
		if err == nil && reserveErr == nil && route.GetOutboundTag() == "fallback-to-cdn" && reserve.GetOutboundTag() == "cdn" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("leastLoad did not reach CDN: normal=%v/%v reserve=%v/%v", route, err, reserve, reserveErr)
		}
		time.Sleep(50 * time.Millisecond)
	}
	request(true)
	if bCount.Load() != 1 || cdnCount.Load() != 1 || directCount.Load() != 0 {
		t.Fatalf("unforced CDN path: B=%d CDN=%d direct=%d", bCount.Load(), cdnCount.Load(), directCount.Load())
	}
	if err := cdnPeer.Close(); err != nil {
		t.Fatal(err)
	}
	observer.Check([]string{"cdn"})
	deadline = time.Now().Add(5 * time.Second)
	for {
		route, err := router.PickRoute(&routingsession.Context{Inbound: &session.Inbound{Tag: "cdn-fallback"}, Outbound: &session.Outbound{Target: target}})
		if err == nil && route.GetOutboundTag() == "direct" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("CDN fallback did not reach isolated direct: route=%v err=%v", route, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	request(true) // A direct 204 is not evidence that CDN or SDK selection succeeded.
	if directCount.Load() != 1 || cdnCount.Load() != 1 {
		t.Fatalf("isolated direct control: direct=%d CDN=%d", directCount.Load(), cdnCount.Load())
	}
}

// A router result is not proof of Normal ownership when the probe lacks
// source, sniffed protocol or the original target IP, or an earlier rule
// names the same fallback.
func TestAutoFallbackNativeRouteBypass(t *testing.T) {
	for _, tc := range []struct {
		name, rule, target, actual string
		source                     xnet.Destination
		routeTarget                xnet.Destination
		content                    *session.Content
		urlHost                    string
	}{
		{name: "source direct", rule: `{"type":"field","sourceIP":["10.0.0.0/8"],"outboundTag":"direct"}`, target: "198.20.0.1", actual: "direct", source: xnet.TCPDestination(xnet.ParseAddress("10.0.0.2"), 50000)},
		{name: "early loopback", rule: `{"type":"field","domain":["full:special.invalid"],"outboundTag":"fallback-to-cdn"}`, target: "special.invalid", actual: "fallback-to-cdn"},
		{name: "sniffed TLS direct", rule: `{"type":"field","protocol":["tls"],"outboundTag":"direct"}`, target: "198.20.0.1", actual: "direct", content: &session.Content{Protocol: "tls"}},
		{name: "sniffed domain with private original IP", rule: `{"type":"field","domain":["full:unrelated.invalid"],"outboundTag":"block"}`, target: "127.0.0.1", urlHost: "public.invalid", actual: "direct", routeTarget: xnet.TCPDestination(xnet.ParseAddress("public.invalid"), 8080)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := fallbackRouteProfile(`"balancerTag":"reserve"`, `{"tag":"reserve","selector":["cdn"],"strategy":{"type":"leastLoad","settings":{"expected":1}},"fallbackTag":"direct"}`)
			raw = strings.Replace(raw, `"tag":"tun","settings":{"gateway":["10.0.0.1"]}`, `"tag":"tun","settings":{"gateway":["10.0.0.1"]},"sniffing":{"enabled":true,"routeOnly":true,"destOverride":["tls"]}`, 1)
			raw = strings.Replace(raw, `"routing":`, `"burstObservatory":{"subjectSelector":["normal-","cdn"],"pingConfig":{"destination":"http://198.20.0.1:8080/health","timeout":"1s","interval":"10s","sampling":1}},"routing":`, 1)
			raw, assets := historicalLocalRoute(t, raw)
			raw = strings.Replace(raw, `{"type":"field","network":"tcp,udp","balancerTag":"Tunnly_Normal_Balancer"}`, tc.rule+`,{"type":"field","network":"tcp,udp","balancerTag":"Tunnly_Normal_Balancer"}`, 1)
			profile, err := Prepare(raw, assets)
			if err != nil {
				t.Fatal(err)
			}
			runtime, err := profile.Start(t.Context(), newPacketTestPort(), &testUnderlay{}, 1500)
			if err != nil {
				t.Fatal(err)
			}
			defer runtime.Close()
			address := xnet.TCPDestination(xnet.ParseAddress(tc.target), 8080)
			router := runtime.instance.GetFeature(routing.RouterType()).(routing.Router)
			route, err := router.PickRoute(&routingsession.Context{Inbound: &session.Inbound{Tag: "tun", Source: tc.source}, Outbound: &session.Outbound{Target: address, RouteTarget: tc.routeTarget}, Content: tc.content})
			if err != nil || route.GetOutboundTag() != tc.actual {
				t.Fatalf("native route=%v err=%v want %s", route, err, tc.actual)
			}
			host := tc.target
			if tc.urlHost != "" {
				host = tc.urlHost
			}
			if _, err := runtime.ManagedCandidatesFor("Tunnly_Normal_Balancer", "https://"+host+":8080/route"); !errors.Is(err, engine.ErrUnsupported) {
				t.Fatalf("AUTO must not pin bypassed route: %v", err)
			}
		})
	}
}
