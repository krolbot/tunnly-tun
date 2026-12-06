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
	"github.com/xtls/xray-core/transport/internet"
)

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
