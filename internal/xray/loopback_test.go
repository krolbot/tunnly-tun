// SPDX-License-Identifier: Apache-2.0
package xray

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
)

func TestLoopbackBalancerFallback(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	destination, err := xnet.ParseDestination("tcp:" + server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	for _, next := range []string{"direct", "redispatch"} {
		t.Run(next, func(t *testing.T) {
			raw := fmt.Sprintf(`{
				"dns":{"servers":["192.0.2.53"]},
				"inbounds":[{"protocol":"tun","tag":"tun","settings":{"gateway":["10.0.0.1"]}}],
				"outbounds":[{"protocol":"blackhole","tag":"blocked"},{"protocol":"freedom","tag":"direct"},
					{"protocol":"loopback","tag":"redispatch","settings":{"inboundTag":"retry"}}],
				"observatory":{"subjectSelector":["absent"]},
				"routing":{"balancers":[{"tag":"group","selector":["absent"],"fallbackTag":"redispatch"}],"rules":[
					{"type":"field","inboundTag":["tun"],"balancerTag":"group"},
					{"type":"field","inboundTag":["retry"],"outboundTag":%q}]}
			}`, next)
			profile, err := Prepare(raw, "")
			if err != nil {
				t.Fatal(err)
			}
			underlay := &testUnderlay{}
			runtime, err := profile.Start(t.Context(), newPacketTestPort(), underlay, 1500)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := runtime.Close(); err != nil {
					t.Error(err)
				}
			})
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			client := http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
				DisableKeepAlives: true,
				DialContext: func(_ context.Context, _, _ string) (xnet.Conn, error) {
					return core.Dial(session.ContextWithInbound(ctx, &session.Inbound{Tag: "tun"}), runtime.instance, destination)
				},
			}}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			response, err := client.Do(req)
			if response != nil {
				defer response.Body.Close()
			}
			if next == "direct" && (err != nil || response.StatusCode != http.StatusNoContent) {
				t.Fatalf("loopback did not reach the routed destination: %v", err)
			}
			if next == "redispatch" {
				if timeout, ok := err.(interface{ Timeout() bool }); err == nil || ok && timeout.Timeout() {
					t.Fatalf("second loopback hop did not promptly terminate: %v", err)
				}
			}
			underlay.mu.Lock()
			protected := underlay.protected
			underlay.mu.Unlock()
			if (next == "direct") != (protected > 0) {
				t.Fatalf("unexpected protected socket count %d for route %s", protected, next)
			}
		})
	}
}
