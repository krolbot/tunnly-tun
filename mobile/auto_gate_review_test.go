// SPDX-License-Identifier: Apache-2.0
package mobile

import (
	"errors"
	"strings"
	"testing"

	"github.com/krolbot/tunnly-tun/internal/engine"
)

func TestAutoGateTCPRouteConditions(t *testing.T) {
	cert, _ := managedGatewayCertificate(t)
	base := managedAutoProfile(1, 2, cert)
	const group = `{"type":"field","inboundTag":["tun"],"balancerTag":"balance"}`
	if !strings.Contains(base, group) {
		t.Fatal("wrong fixture")
	}
	for _, tc := range []struct {
		name, rules string
		managed     bool
	}{
		{"base", group, true},
		{"udpOnly", `{"type":"field","network":"udp","outboundTag":"fail-closed"},` + group, true},
		{"tcpUdp", `{"type":"field","network":"tcp,udp","outboundTag":"fail-closed"},` + group, false},
		{"tcpUpper", `{"type":"field","network":"TCP","outboundTag":"fail-closed"},` + group, false},
		{"tcpArray", `{"type":"field","network":["tcp"],"outboundTag":"fail-closed"},` + group, false},
		{"conditionalProtocol", `{"type":"field","inboundTag":["tun"],"protocol":["bittorrent"],"balancerTag":"balance"},{"type":"field","network":"tcp","outboundTag":"fail-closed"}`, false},
		{"conditionalSource", `{"type":"field","inboundTag":["tun"],"sourceIP":["127.0.0.1"],"balancerTag":"balance"},{"type":"field","network":"tcp","outboundTag":"fail-closed"}`, false},
		{"conditionalAttrs", `{"type":"field","inboundTag":["tun"],"attrs":{"x":"y"},"balancerTag":"balance"},{"type":"field","network":"tcp","outboundTag":"fail-closed"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Prepare("xray", strings.Replace(base, group, tc.rules, 1), "")
			if err != nil {
				t.Fatalf("prepare: %v", err)
			}
			pipe, err := NewPacketPipe(1500)
			if err != nil {
				t.Fatal(err)
			}
			defer pipe.Close()
			s, err := Start(p, pipe, &managedAutoLink{allow: true})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Stop(2000)
			waitState(t, s, "running")
			err = s.StartAuto("balance", "https://127.0.0.1:1/probe", 204)
			if (tc.managed && err != nil) || (!tc.managed && !errors.Is(err, engine.ErrUnsupported)) {
				t.Errorf("managed expected=%t; StartAuto err=%v", tc.managed, err)
			}
		})
	}
}
