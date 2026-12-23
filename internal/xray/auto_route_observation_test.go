// SPDX-License-Identifier: Apache-2.0
package xray

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/krolbot/tunnly-tun/internal/engine"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/extension"
	"github.com/xtls/xray-core/features/routing"
	routingsession "github.com/xtls/xray-core/features/routing/session"
)

// A foreign balancer can return the same outbound as Normal without owning it.
func TestAutoRouteObservationOtherBalancer(t *testing.T) {
	const balancer = "Tunnly_Normal_Balancer"
	const targetURL = "https://cp.cloudflare.com:8080/generate_204"
	raw := fallbackRouteProfile(`"balancerTag":"reserve"`, `{"tag":"reserve","selector":["cdn"],"strategy":{"type":"leastLoad","settings":{"expected":1}},"fallbackTag":"direct"}`)
	raw = strings.Replace(raw, `"tag":"tun","settings":{"gateway":["10.0.0.1"]}`, `"tag":"tun","settings":{"gateway":["10.0.0.1"]},"sniffing":{"enabled":true,"routeOnly":true,"destOverride":["http","tls","quic"]}`, 1)
	raw = strings.Replace(raw, `"selector":["normal-"],"fallbackTag":"redispatch"`, `"selector":["normal-"],"strategy":{"type":"leastLoad","settings":{"expected":1}},"fallbackTag":"redispatch"`, 1)
	raw = strings.Replace(raw, `"routing":`, `"burstObservatory":{"subjectSelector":["normal-","cdn"],"pingConfig":{"destination":"http://198.20.0.1:8080/health","timeout":"1s","interval":"10s","sampling":1}},"routing":`, 1)
	raw = strings.Replace(raw, `{"protocol":"freedom","tag":"direct"}`, `{"protocol":"freedom","tag":"direct","settings":{"redirect":"127.0.0.1:1"}}`, 1)
	raw, assets := historicalLocalRoute(t, raw)
	for _, tc := range []struct{ name, group, outbound string }{
		{"foreign fallback to Normal member", `{"tag":"other","selector":["absent-"],"fallbackTag":"normal-a"}`, "normal-a"},
		{"foreign selector to Normal loopback", `{"tag":"other","selector":["fallback-to-cdn"]}`, "fallback-to-cdn"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := strings.Replace(raw, `"balancers":[`, `"balancers":[`+tc.group+`,`, 1)
			candidate = strings.Replace(candidate, `"rules":[`, `"rules":[{"type":"field","inboundTag":["tun"],"domain":["full:cp.cloudflare.com"],"ruleTag":"other-first","balancerTag":"other"},`, 1)
			profile, err := Prepare(candidate, assets)
			if err != nil {
				t.Fatal(err)
			}
			runtime, err := profile.Start(t.Context(), newPacketTestPort(), &testUnderlay{}, 1500)
			if err != nil {
				t.Fatal(err)
			}
			defer runtime.Close()
			if _, err := runtime.ManagedCandidatesFor(balancer, targetURL); !errors.Is(err, engine.ErrUnsupported) {
				t.Fatalf("URL-only route proof = %v", err)
			}
			_, stop, gateErr := runtime.ObserveAutoRoute(balancer, targetURL)
			if gateErr != nil && !errors.Is(gateErr, engine.ErrUnsupported) {
				t.Fatal(gateErr)
			}
			if stop != nil {
				defer stop()
			}
			packetContext, err := core.CreateObject(runtime.instance, packetContextConfig{})
			if err != nil {
				t.Fatal(err)
			}
			inbound := &packetHandler{runtime: runtime, ctx: packetContext.(context.Context)}
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				conn, e := listener.Accept()
				if e == nil {
					inbound.HandleConnection(conn, xnet.TCPDestination(xnet.ParseAddress("198.20.0.1"), 8080))
				}
			}()
			conn, err := net.Dial("tcp", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			_ = tls.Client(conn, &tls.Config{ServerName: "cp.cloudflare.com", MinVersion: tls.VersionTLS12}).HandshakeContext(ctx)
			cancel()
			_ = conn.Close()
			select {
			case <-done:
			case <-time.After(4 * time.Second):
				t.Fatal("TUN flow hung")
			}
			native := runtime.instance.GetFeature(routing.RouterType()).(*observedRouter).Router
			route, err := native.PickRoute(&routingsession.Context{Inbound: &session.Inbound{Name: "tun", Tag: "tun", Source: xnet.TCPDestination(xnet.LocalHostIP, 30000)}, Outbound: &session.Outbound{Target: xnet.TCPDestination(xnet.ParseAddress("198.20.0.1"), 8080), RouteTarget: xnet.TCPDestination(xnet.ParseAddress("cp.cloudflare.com"), 8080)}, Content: &session.Content{Protocol: "tls"}})
			if err != nil || route == nil || route.GetRuleTag() != "other-first" || route.GetOutboundTag() != tc.outbound {
				t.Fatalf("native foreign path: route=%v err=%v", route, err)
			}
			if !errors.Is(gateErr, engine.ErrUnsupported) {
				if runtime.AutoRouteAllowed() {
					t.Fatal("foreign path authorized Normal")
				}
				if pin := runtime.Override(balancer, "normal-b"); !errors.Is(pin, engine.ErrUnsupported) {
					t.Fatalf("foreign path pinned Normal B: %v", pin)
				}
				t.Fatal("foreign route observer armed")
			}
		})
	}
}

type announcedReadConn struct {
	net.Conn
	once sync.Once
	read chan struct{}
}

func (c *announcedReadConn) Read(p []byte) (int, error) {
	c.once.Do(func() { close(c.read) })
	return c.Conn.Read(p)
}

// A connection accepted under an old AUTO must not authorize its replacement
// if sniffing delays the first router decision until after StopAuto/StartAuto.
func TestAutoRouteObservationInFlightGeneration(t *testing.T) {
	const balancer = "Tunnly_Normal_Balancer"
	const targetURL = "https://cp.cloudflare.com:8080/generate_204"
	raw := fallbackRouteProfile(`"balancerTag":"reserve"`, `{"tag":"reserve","selector":["cdn"],"strategy":{"type":"leastLoad","settings":{"expected":1}},"fallbackTag":"direct"}`)
	raw = strings.Replace(raw, `"tag":"tun","settings":{"gateway":["10.0.0.1"]}`, `"tag":"tun","settings":{"gateway":["10.0.0.1"]},"sniffing":{"enabled":true,"routeOnly":true,"destOverride":["http","tls","quic"]}`, 1)
	raw = strings.Replace(raw, `"selector":["normal-"],"fallbackTag":"redispatch"`, `"selector":["normal-"],"strategy":{"type":"leastLoad","settings":{"expected":1}},"fallbackTag":"redispatch"`, 1)
	raw = strings.Replace(raw, `"routing":`, `"burstObservatory":{"subjectSelector":["normal-","cdn"],"pingConfig":{"destination":"http://198.20.0.1:8080/health","timeout":"1s","interval":"10s","sampling":1}},"routing":`, 1)
	raw = strings.Replace(raw, `{"protocol":"freedom","tag":"direct"}`, `{"protocol":"freedom","tag":"direct","settings":{"redirect":"127.0.0.1:1"}}`, 1)
	raw, assets := historicalLocalRoute(t, raw)
	profile, err := Prepare(raw, assets)
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := profile.Start(t.Context(), newPacketTestPort(), &testUnderlay{}, 1500)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	packetContext, err := core.CreateObject(runtime.instance, packetContextConfig{})
	if err != nil {
		t.Fatal(err)
	}
	inbound := &packetHandler{runtime: runtime, ctx: packetContext.(context.Context)}
	_, stopOld, err := runtime.ObserveAutoRoute(balancer, targetURL)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	flow := func(read chan struct{}) (net.Conn, <-chan struct{}) {
		t.Helper()
		done := make(chan struct{})
		go func() {
			defer close(done)
			conn, e := listener.Accept()
			if e == nil {
				inbound.HandleConnection(&announcedReadConn{Conn: conn, read: read}, xnet.TCPDestination(xnet.ParseAddress("198.20.0.1"), 8080))
			}
		}()
		conn, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		select {
		case <-read:
		case <-time.After(time.Second):
			t.Fatal("TUN dispatcher never read")
		}
		return conn, done
	}
	finish := func(conn net.Conn, done <-chan struct{}) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		_ = tls.Client(conn, &tls.Config{ServerName: "cp.cloudflare.com", MinVersion: tls.VersionTLS12}).HandshakeContext(ctx)
		cancel()
		_ = conn.Close()
		select {
		case <-done:
		case <-time.After(4 * time.Second):
			t.Fatal("TUN flow hung")
		}
	}
	old, oldDone := flow(make(chan struct{}))
	stopOld()
	changed, stopNew, err := runtime.ObserveAutoRoute(balancer, targetURL)
	if err != nil {
		t.Fatal(err)
	}
	defer stopNew()
	finish(old, oldDone)
	if runtime.AutoRouteAllowed() {
		t.Fatal("pre-StopAuto flow authorized a new generation")
	}
	fresh, freshDone := flow(make(chan struct{}))
	finish(fresh, freshDone)
	select {
	case <-changed:
	case <-time.After(time.Second):
		t.Fatal("new TUN route was not observed")
	}
	if !runtime.AutoRouteAllowed() {
		t.Fatal("fresh TUN flow did not authorize AUTO")
	}
}

// The real dispatcher sniffs the ClientHello before the one router decision.
// Local outbound endpoints cannot reach the public logical destination.
func TestAutoRouteObservationNativeTLS(t *testing.T) {
	const balancer = "Tunnly_Normal_Balancer"
	const url = "https://cp.cloudflare.com:8080/generate_204"
	raw := fallbackRouteProfile(`"balancerTag":"reserve"`, `{"tag":"reserve","selector":["cdn"],"strategy":{"type":"leastLoad","settings":{"expected":1}},"fallbackTag":"direct"}`)
	raw = strings.Replace(raw, `"tag":"tun","settings":{"gateway":["10.0.0.1"]}`, `"tag":"tun","settings":{"gateway":["10.0.0.1"]},"sniffing":{"enabled":true,"routeOnly":true,"destOverride":["http","tls","quic"]}`, 1)
	raw = strings.Replace(raw, `"selector":["normal-"],"fallbackTag":"redispatch"`, `"selector":["normal-"],"strategy":{"type":"leastLoad","settings":{"expected":1}},"fallbackTag":"redispatch"`, 1)
	raw = strings.Replace(raw, `"routing":`, `"burstObservatory":{"subjectSelector":["normal-","cdn"],"pingConfig":{"destination":"http://198.20.0.1:8080/health","timeout":"1s","interval":"10s","sampling":1}},"routing":`, 1)
	raw = strings.Replace(raw, `{"protocol":"freedom","tag":"direct"}`, `{"protocol":"freedom","tag":"direct","settings":{"redirect":"127.0.0.1:1"}}`, 1)
	raw, assets := historicalLocalRoute(t, raw)
	for _, tc := range []struct {
		name, rule string
		wantAllow  bool
	}{
		{"normal tail", "", true},
		{"sniffed protocol bypass", `{"type":"field","protocol":["tls"],"outboundTag":"direct"}`, false},
		{"source bypass", `{"type":"field","sourceIP":["127.0.0.0/8"],"outboundTag":"direct"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := raw
			if tc.rule != "" {
				candidate = strings.Replace(candidate, `{"type":"field","network":"tcp,udp","balancerTag":"Tunnly_Normal_Balancer"}`, tc.rule+`,{"type":"field","network":"tcp,udp","balancerTag":"Tunnly_Normal_Balancer"}`, 1)
			}
			profile, err := Prepare(candidate, assets)
			if err != nil {
				t.Fatal(err)
			}
			runtime, err := profile.Start(t.Context(), newPacketTestPort(), &testUnderlay{}, 1500)
			if err != nil {
				t.Fatal(err)
			}
			defer runtime.Close()
			if _, err := runtime.ManagedCandidatesFor(balancer, url); !errors.Is(err, engine.ErrUnsupported) {
				t.Fatalf("URL-only route proof = %v", err)
			}
			changed, stop, err := runtime.ObserveAutoRoute(balancer, url)
			if tc.rule != "" {
				if !errors.Is(err, engine.ErrUnsupported) {
					t.Fatalf("unsafe rule armed: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer stop()
			if runtime.AutoRouteAllowed() {
				t.Fatal("permission before the first TUN packet")
			}
			if err := runtime.Override(balancer, "normal-b"); !errors.Is(err, engine.ErrUnsupported) {
				t.Fatalf("pin before traffic: %v", err)
			}
			packetContext, err := core.CreateObject(runtime.instance, packetContextConfig{})
			if err != nil {
				t.Fatal(err)
			}
			inbound := &packetHandler{runtime: runtime, ctx: packetContext.(context.Context)}
			flow := func(ip string) {
				t.Helper()
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				done := make(chan struct{})
				go func() {
					defer close(done)
					conn, err := listener.Accept()
					if err == nil {
						inbound.HandleConnection(conn, xnet.TCPDestination(xnet.ParseAddress(ip), 8080))
					}
				}()
				conn, err := net.Dial("tcp", listener.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
				_ = tls.Client(conn, &tls.Config{ServerName: "cp.cloudflare.com", MinVersion: tls.VersionTLS12}).HandshakeContext(ctx)
				cancel()
				_ = conn.Close()
				select {
				case <-done:
				case <-time.After(4 * time.Second):
					t.Fatal("packet dispatcher did not stop")
				}
			}
			flow("198.20.0.1")
			select {
			case <-changed:
			case <-time.After(time.Second):
				t.Fatal("no original TUN decision")
			}
			if runtime.AutoRouteAllowed() != tc.wantAllow {
				t.Fatal("normal TUN route not proven")
			}
			if err := runtime.Override(balancer, "normal-b"); err != nil {
				t.Fatalf("proven normal pin: %v", err)
			}
			flow("127.0.0.1") // Same SNI, but original private IP bypasses Normal.
			select {
			case <-changed:
			case <-time.After(time.Second):
				t.Fatal("no bypass invalidation")
			}
			if runtime.AutoRouteAllowed() {
				t.Fatal("bypass retained route proof")
			}
			if err := runtime.Override(balancer, "normal-a"); !errors.Is(err, engine.ErrUnsupported) {
				t.Fatalf("bypass pinned another candidate: %v", err)
			}
			if err := runtime.Override(balancer, ""); err != nil {
				t.Fatalf("release after bypass: %v", err)
			}
			flow("198.20.0.1")
			if runtime.AutoRouteAllowed() {
				t.Fatal("conflicting flow was rearmed by a later positive decision")
			}
			stop()
			flow("198.20.0.1") // A result from the old observation must not arm a new AUTO.
			if runtime.AutoRouteAllowed() {
				t.Fatal("stopped observation revived")
			}
		})
	}
}

// A real untraced DispatchLink with a domain SNI first proves the TUN route;
// subsequent flows reach the local B and CDN peers through the unchanged router.
func TestAutoRouteObservationNativeFallback(t *testing.T) {
	const balancer = "Tunnly_Normal_Balancer"
	const targetURL = "https://cp.cloudflare.com:8080/generate_204"
	peer := func() (int, *net.TCPListener, *atomic.Int32, *atomic.Int32) {
		listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		count := &atomic.Int32{}
		health := &atomic.Int32{}
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				go func() {
					defer conn.Close()
					_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
					var hello [2]byte
					if _, err := io.ReadFull(conn, hello[:]); err != nil || hello[0] != 5 {
						return
					}
					if _, err := io.CopyN(io.Discard, conn, int64(hello[1])); err != nil {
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
					var first [1]byte
					if _, err := io.ReadFull(conn, first[:]); err != nil {
						return
					}
					if first[0] == 0x16 {
						count.Add(1)
						return
					}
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
					health.Add(1)
					_, _ = io.WriteString(conn, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
				}()
			}
		}()
		return listener.Addr().(*net.TCPAddr).Port, listener, count, health
	}
	bPort, bPeer, bFlows, bHealth := peer()
	defer bPeer.Close()
	cdnPort, cdnPeer, cdnFlows, cdnHealth := peer()
	defer cdnPeer.Close()
	raw := fallbackRouteProfile(`"balancerTag":"reserve"`, `{"tag":"reserve","selector":["cdn"],"strategy":{"type":"leastLoad","settings":{"expected":1}},"fallbackTag":"direct"}`)
	raw = strings.Replace(raw, `"tag":"tun","settings":{"gateway":["10.0.0.1"]}`, `"tag":"tun","settings":{"gateway":["10.0.0.1"]},"sniffing":{"enabled":true,"routeOnly":true,"destOverride":["http","tls","quic"]}`, 1)
	raw = strings.Replace(raw, `"selector":["normal-"],"fallbackTag":"redispatch"`, `"selector":["normal-"],"strategy":{"type":"leastLoad","settings":{"expected":1}},"fallbackTag":"redispatch"`, 1)
	raw = strings.Replace(raw, `"routing":`, `"burstObservatory":{"subjectSelector":["normal-","cdn"],"pingConfig":{"destination":"http://198.20.0.1:8080/health","timeout":"1s","interval":"10s","sampling":1}},"routing":`, 1)
	raw = strings.Replace(raw, `{"protocol":"freedom","tag":"direct"}`, `{"protocol":"freedom","tag":"direct","settings":{"redirect":"127.0.0.1:1"}}`, 1)
	for tag, port := range map[string]int{"normal-b": bPort, "cdn": cdnPort} {
		oldPort := 2
		if tag == "cdn" {
			oldPort = 3
		}
		old := fmt.Sprintf(`{"protocol":"vless","tag":%q,"settings":{"address":"127.0.0.1","port":%d,"id":"d4580bbc-fbce-480f-a5e2-d4401b7ed9f1","encryption":"none"}}`, tag, oldPort)
		if !strings.Contains(raw, old) {
			t.Fatalf("missing fixture outbound %s", tag)
		}
		raw = strings.Replace(raw, old, fmt.Sprintf(`{"protocol":"socks","tag":%q,"settings":{"servers":[{"address":"127.0.0.1","port":%d}]}}`, tag, port), 1)
	}
	raw, assets := historicalLocalRoute(t, raw)
	profile, err := Prepare(raw, assets)
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := profile.Start(t.Context(), newPacketTestPort(), &testUnderlay{}, 1500)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	changed, stop, err := runtime.ObserveAutoRoute(balancer, targetURL)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if err := runtime.Override(balancer, "normal-b"); !errors.Is(err, engine.ErrUnsupported) {
		t.Fatalf("pin before traffic: %v", err)
	}
	packetContext, err := core.CreateObject(runtime.instance, packetContextConfig{})
	if err != nil {
		t.Fatal(err)
	}
	inbound := &packetHandler{runtime: runtime, ctx: packetContext.(context.Context)}
	flow := func() {
		t.Helper()
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		done := make(chan struct{})
		go func() {
			defer close(done)
			conn, e := listener.Accept()
			if e == nil {
				inbound.HandleConnection(conn, xnet.TCPDestination(xnet.ParseAddress("198.20.0.1"), 8080))
			}
		}()
		conn, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		_ = tls.Client(conn, &tls.Config{ServerName: "cp.cloudflare.com", MinVersion: tls.VersionTLS12}).HandshakeContext(ctx)
		cancel()
		_ = conn.Close()
		select {
		case <-done:
		case <-time.After(4 * time.Second):
			t.Fatal("TUN flow hung")
		}
	}
	observer := runtime.instance.GetFeature(extension.ObservatoryType()).(interface{ Check([]string) })
	observer.Check([]string{"normal-a", "normal-b", "cdn"})
	flow() // No AUTO probe or pin is possible before this real route decision.
	select {
	case <-changed:
	case <-time.After(time.Second):
		t.Fatal("no TUN route proof")
	}
	if !runtime.AutoRouteAllowed() {
		t.Fatal("normal route not proven")
	}
	if err := runtime.Override(balancer, "normal-b"); err != nil {
		t.Fatal(err)
	}
	beforeB := bFlows.Load()
	flow()
	if bFlows.Load() <= beforeB || cdnFlows.Load() != 0 {
		t.Fatalf("pinned B flow: B=%d CDN=%d", bFlows.Load(), cdnFlows.Load())
	}
	_ = bPeer.Close()
	observer.Check([]string{"normal-a", "normal-b", "cdn"})
	if err := runtime.Override(balancer, ""); err != nil {
		t.Fatal(err)
	}
	router := runtime.instance.GetFeature(routing.RouterType()).(routing.Router)
	deadline := time.Now().Add(5 * time.Second)
	for {
		route, routeErr := router.PickRoute(&routingsession.Context{Inbound: &session.Inbound{Tag: "tun"}, Outbound: &session.Outbound{Target: xnet.TCPDestination(xnet.ParseAddress("198.20.0.1"), 8080)}})
		reserve, reserveErr := router.PickRoute(&routingsession.Context{Inbound: &session.Inbound{Tag: "cdn-fallback"}, Outbound: &session.Outbound{Target: xnet.TCPDestination(xnet.ParseAddress("198.20.0.1"), 8080)}})
		if routeErr == nil && reserveErr == nil && route.GetOutboundTag() == "fallback-to-cdn" && reserve.GetOutboundTag() == "cdn" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no native CDN route: %v/%v %v/%v B health=%d CDN health=%d", route, routeErr, reserve, reserveErr, bHealth.Load(), cdnHealth.Load())
		}
		time.Sleep(50 * time.Millisecond)
	}
	flow()
	if cdnFlows.Load() != 1 || bFlows.Load() != beforeB+1 {
		t.Fatalf("unforced CDN flow: B=%d CDN=%d", bFlows.Load(), cdnFlows.Load())
	}
}
