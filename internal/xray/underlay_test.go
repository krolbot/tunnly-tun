// SPDX-License-Identifier: Apache-2.0
package xray

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/krolbot/tunnly-tun/internal/engine"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet"
)

func TestPrepareRejectsPathsOutsideSessionControl(t *testing.T) {
	raw := packetProfile("127.0.0.1:53")
	for _, tt := range []struct{ name, old, new string }{
		{"implicit DNS", `"dns":{"servers":["192.0.2.53"]},`, ``},
		{"empty DNS", `["192.0.2.53"]`, `[]`},
		{"local DNS", `["192.0.2.53"]`, `["192.0.2.53",{"address":"localhost"}]`},
		{"local DoQ", `["192.0.2.53"]`, `["quic+local://192.0.2.53"]`},
		{"DoH without static bootstrap", `["192.0.2.53"]`, `["https://resolver.invalid/dns-query"]`},
		{"DoH with bootstrap alias", `["192.0.2.53"]`, `["https://resolver.invalid/dns-query"],"hosts":{"resolver.invalid":"other.invalid"}`},
		{"local DoH with static bootstrap", `["192.0.2.53"]`, `["https+local://resolver.invalid/dns-query"],"hosts":{"resolver.invalid":"192.0.2.53"}`},
		{"gRPC", `"tag":"packet-a"`, `"tag":"packet-a","streamSettings":{"network":"grpc"}`},
		{"socket SRV", `"tag":"packet-a"`, `"tag":"packet-a","streamSettings":{"sockopt":{"addressPortStrategy":"SrvPortOnly"}}`},
		{"proxy socket DNS", `"protocol":"freedom","tag":"packet-a"`, `"protocol":"vless","tag":"packet-a","streamSettings":{"sockopt":{"DomainStrategy":"UseIP"}}`},
		{"freedom fallback", `"tag":"packet-a"`, `"tag":"packet-a","settings":{"finalRules":[{"action":"block","ip":["127.0.0.1"]}]}`},
		{"mask", `"tag":"packet-a"`, `"tag":"packet-a","streamSettings":{"FinalMask":{}}`},
		{"global config", `"dns":`, `"Env":{},"dns":`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Prepare(strings.Replace(raw, tt.old, tt.new, 1), ""); !errors.Is(err, engine.ErrUnsupported) {
				t.Fatalf("expected unsupported configuration, got %v", err)
			}
		})
	}
}

func TestAcceptedTCPTransportsRespectSocketDenial(t *testing.T) {
	profile, err := Prepare(packetProfile("127.0.0.1:53"), "")
	if err != nil {
		t.Fatal(err)
	}
	underlay := &deniedUnderlay{}
	runtime, err := profile.Start(context.Background(), newPacketTestPort(), underlay, 1500)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close() })
	for _, network := range []conf.TransportProtocol{"raw", "tcp", "ws", "websocket", "httpupgrade"} {
		t.Run(string(network), func(t *testing.T) {
			before := underlay.calls.Load()
			stream, err := (&conf.StreamConfig{Network: &network}).Build()
			if err != nil {
				t.Fatal(err)
			}
			settings, err := internet.ToMemoryStreamConfig(stream)
			if err != nil {
				t.Fatal(err)
			}
			conn, err := internet.Dial(runtime.ctx, xnet.TCPDestination(xnet.LocalHostIP, 80), settings)
			if conn != nil {
				_ = conn.Close()
			}
			if conn != nil || !errors.Is(err, engine.ErrUnderlay) || underlay.calls.Load() != before+1 {
				t.Fatalf("expected one host denial and no socket, got conn=%t err=%v", conn != nil, err)
			}
		})
	}
}

func TestStartRejectsMissingGeodataWithoutExposingProfile(t *testing.T) {
	const marker = "tunnly-geodata-test-marker"
	raw := strings.Replace(packetProfile("127.0.0.1:53"), `"balancerTag":"balance"`, `"balancerTag":"balance","ip":["ext:`+marker+`.dat:test"]`, 1)
	profile, err := Prepare(raw, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	port := newPacketTestPort()
	defer port.Close()
	runtime, err := profile.Start(context.Background(), port, &testUnderlay{}, 1500)
	if runtime != nil {
		defer runtime.Close()
	}
	if !errors.Is(err, engine.ErrConfig) || strings.Contains(err.Error(), marker) {
		t.Fatalf("expected sanitized configuration error, got %v", err)
	}
}

func TestSystemDialerUsesOnlyCurrentUnderlayAndFailsClosed(t *testing.T) {
	profile, err := Prepare(packetProfile("127.0.0.1:53"), "")
	if err != nil {
		t.Fatal(err)
	}
	old, current := &deniedUnderlay{}, &deniedUnderlay{}
	runtime, err := profile.Start(context.Background(), newPacketTestPort(), old, 1500)
	if err != nil {
		t.Fatal(err)
	}
	if err := runtime.Close(); err != nil {
		t.Fatal(err)
	}
	runtime, err = profile.Start(context.Background(), newPacketTestPort(), current, 1500)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	for _, network := range []xnet.Network{xnet.Network_TCP, xnet.Network_UDP} {
		dest := xnet.Destination{Network: network, Address: xnet.LocalHostIP, Port: 53}
		conn, err := internet.DialSystem(context.Background(), dest, nil)
		if conn != nil {
			_ = conn.Close()
		}
		if conn != nil || !errors.Is(err, engine.ErrUnderlay) {
			t.Fatalf("%s: expected denial before socket use, got %v", network, err)
		}
	}
	if old.calls.Load() != 0 || current.calls.Load() != 2 {
		t.Fatalf("unexpected callback counts: old=%d current=%d", old.calls.Load(), current.calls.Load())
	}
	for _, option := range []string{`"mark":1`, `"interface":"wlan0"`} {
		raw := strings.Replace(packetProfile("127.0.0.1:53"), `"tag":"packet-a"`, `"tag":"packet-a","streamSettings":{"sockopt":{`+option+`}}`, 1)
		if _, err := Prepare(raw, ""); !errors.Is(err, engine.ErrUnsupported) {
			t.Fatalf("%s: expected conflicting path rejection, got %v", option, err)
		}
	}
}

func TestPrepareManagedTransportRawGate(t *testing.T) {
	raw := packetProfile("127.0.0.1:53")
	valid := strings.Replace(raw, `"tag":"packet-a"`, `"tag":"packet-a","streamSettings":{"network":"xhttp","security":"tls"}`, 1)
	profile, err := Prepare(valid, "")
	if err != nil {
		t.Fatalf("valid XHTTP profile: %v", err)
	}
	if !strings.Contains(string(profile.raw), `"network":"xhttp"`) || strings.Contains(string(profile.raw), managedXHTTPProtocol) {
		t.Fatal("private transport name escaped into profile JSON")
	}
	for _, stream := range []string{
		`{"network":"xhttp","security":"tls","tlsSettings":{"fingerprint":"unknown"}}`,
		`{"network":"xhttp","security":"tls","tlsSettings":{"alpn":["http/1.1"]}}`,
		`{"network":"xhttp","security":"tls","tlsSettings":{"alpn":["h3"]}}`,
		`{"network":"xhttp","security":"tls","tlsSettings":{"alpn":["h3","http/1.1"]}}`,
		`{"network":"xhttp","security":"tls","tlsSettings":{"alpn":["h2","h3","h3"]}}`,
		`{"network":"grpc","security":"tls","tlsSettings":{"alpn":["h3","h2"]}}`,
		`{"network":"grpc","security":"tls","grpcSettings":{"serviceName":"tun","idleTimeout":1}}`,
		`{"network":"splithttp","security":"tls","xhttpSettings":{"xmux":{"hMaxRequestTimes":-1}}}`,
		`{"network":"splithttp","security":"tls","xhttpSettings":{"extra":{"h2Params":{}}}}`,
		`{"network":"xhttp","security":"tls","splithttpSettings":{"downloadSettings":{}}}`,
		`{"network":"xhttp","security":"tls","tlsSettings":{"masterKeyLog":"never-open"}}`,
		`{"network":"xhttp","security":"tls","sockopt":{"tcpKeepAliveInterval":30}}`,
	} {
		t.Run(stream, func(t *testing.T) {
			candidate := strings.Replace(raw, `"tag":"packet-a"`, `"tag":"packet-a","streamSettings":`+stream, 1)
			if _, err := Prepare(candidate, ""); !errors.Is(err, engine.ErrUnsupported) {
				t.Fatalf("Prepare() error = %v, want unsupported", err)
			}
		})
	}
}

func TestManagedScopeRejectsStaleRuntime(t *testing.T) {
	profile, err := Prepare(packetProfile("127.0.0.1:53"), "")
	if err != nil {
		t.Fatal(err)
	}
	first, err := profile.Start(context.Background(), newPacketTestPort(), &testUnderlay{}, 1500)
	if err != nil {
		t.Fatal(err)
	}
	stale, release := first.requestContext(context.Background())
	defer release()
	if runtimeFromManagedContext(stale) != first {
		t.Fatal("current runtime scope was not recognized")
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second, err := profile.Start(context.Background(), newPacketTestPort(), &testUnderlay{}, 1500)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if runtimeFromManagedContext(stale) != nil {
		t.Fatal("stale scope acquired the next runtime")
	}
}

func TestManagedTransportSocketsCloseWithRuntime(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		connection, err := listener.Accept()
		if err == nil {
			accepted <- connection
		}
	}()

	profile, err := Prepare(packetProfile("127.0.0.1:53"), "")
	if err != nil {
		t.Fatal(err)
	}
	underlay := &testUnderlay{}
	runtime, err := profile.Start(context.Background(), newPacketTestPort(), underlay, 1500)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	connection, err := runtime.transports.dial(xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(port)))(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	server := <-accepted
	defer server.Close()

	underlay.mu.Lock()
	protected := underlay.protected
	underlay.mu.Unlock()
	if protected != 1 {
		t.Fatalf("protected sockets = %d, want 1", protected)
	}
	if err := runtime.Close(); err != nil {
		t.Fatal(err)
	}
	if err := server.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := server.Read(make([]byte, 1)); err == nil {
		t.Fatal("runtime close left managed socket open")
	}
}

type deniedUnderlay struct {
	testUnderlay
	calls atomic.Int32
}

func (u *deniedUnderlay) Protect(int) error {
	u.calls.Add(1)
	return engine.ErrUnderlay
}

func TestManagedStopFencesLateGatewayResult(t *testing.T) {
	profile, err := Prepare(packetProfile("127.0.0.1:53"), "")
	if err != nil {
		t.Fatal(err)
	}
	lookup := &lateGatewayUnderlay{entered: make(chan struct{}), cancelled: make(chan struct{}), release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(lookup.release) })
	runtime, err := profile.Start(context.Background(), newPacketTestPort(), lookup, 1500)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	defer release()
	dialed := make(chan error, 1)
	go func() {
		conn, err := runtime.transports.dial(xnet.TCPDestination(xnet.DomainAddress("late.invalid"), 443))(context.Background())
		if conn != nil {
			_ = conn.Close()
		}
		dialed <- err
	}()
	wait := func(c <-chan struct{}) {
		t.Helper()
		select {
		case <-c:
		case <-time.After(2 * time.Second):
			t.Fatal("managed transport stalled")
		}
	}
	wait(lookup.entered)
	closed := make(chan error, 1)
	go func() { closed <- runtime.Close() }()
	wait(lookup.cancelled)
	port := newPacketTestPort()
	defer port.Close()
	if next, err := profile.Start(context.Background(), port, &testUnderlay{}, 1500); !errors.Is(err, engine.ErrBusy) {
		if next != nil {
			_ = next.Close()
		}
		t.Fatalf("replacement started before cancellation drained: %v", err)
	}
	release()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("managed close did not complete after dial drained")
	}
	if err := <-dialed; err == nil || lookup.calls.Load() != 0 {
		t.Fatalf("late result opened a protected socket: close error=%v calls=%d", err, lookup.calls.Load())
	}
}

type lateGatewayUnderlay struct {
	deniedUnderlay
	entered, cancelled, release chan struct{}
}

func (u *lateGatewayUnderlay) Resolve(ctx context.Context, _ string) ([]netip.Addr, error) {
	close(u.entered)
	<-ctx.Done()
	close(u.cancelled)
	<-u.release
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}
