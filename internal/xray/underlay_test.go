// SPDX-License-Identifier: Apache-2.0
package xray

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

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

type deniedUnderlay struct {
	testUnderlay
	calls atomic.Int32
}

func (u *deniedUnderlay) Protect(int) error {
	u.calls.Add(1)
	return engine.ErrUnderlay
}
