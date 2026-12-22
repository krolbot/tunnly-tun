// SPDX-License-Identifier: Apache-2.0
package xray

import (
	"strings"
	"testing"
)

func TestManagedTunTCPRouteProof(t *testing.T) {
	base := testProfile(`""`)
	cases := []struct {
		name, raw string
		managed   bool
	}{
		{"unconditional group", base, true},
		{"early direct", strings.Replace(base, `"rules":[{"type":"field","inboundTag":["tun"],"balancerTag":"balance"}]`, `"rules":[{"type":"field","inboundTag":["tun"],"outboundTag":"direct"},{"type":"field","inboundTag":["tun"],"balancerTag":"balance"}]`, 1), false},
		{"conditional first", strings.Replace(base, `"inboundTag":["tun"],"balancerTag":"balance"`, `"inboundTag":["tun"],"domain":["example.invalid"],"balancerTag":"balance"`, 1), false},
		{"script", strings.Replace(base, `"routing":{`, `"routing":{"script":"return 'balance'",`, 1), false},
		{"fallback outside group", strings.Replace(base, `"selector":["out-"]`, `"selector":["out-"],"fallbackTag":"direct"`, 1), false},
		{"udp rule first", strings.Replace(base, `"rules":[`, `"rules":[{"type":"field","network":"udp","outboundTag":"direct"},`, 1), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Prepare(tc.raw, "")
			if err != nil {
				t.Fatal(err)
			}
			if got := p.managed == "balance"; got != tc.managed {
				t.Fatalf("managed=%q wanted %v", p.managed, tc.managed)
			}
		})
	}
}
