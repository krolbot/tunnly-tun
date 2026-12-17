// SPDX-License-Identifier: Apache-2.0
//go:build !android && !ios && (linux || darwin || windows)

package desktop

import (
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
)

func TestGatewayDNSBindsBothTransports(t *testing.T) {
	link, err := loopback()
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp4", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	var requests atomic.Int32
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		requests.Add(1)
		r := new(dns.Msg).SetReply(q)
		if w.RemoteAddr().Network() == "udp" {
			r.Truncated = true
		} else if q.Question[0].Qtype == dns.TypeA {
			for _, line := range []string{"unrelated.test. 1 IN A 192.0.2.3", "gateway.test. 1 IN CNAME target.test.", "target.test. 1 IN A 192.0.2.2"} {
				rr, err := dns.NewRR(line)
				if err != nil {
					t.Error(err)
					return
				}
				r.Answer = append(r.Answer, rr)
			}
		}
		if err := w.WriteMsg(r); err != nil {
			t.Error(err)
		}
	})
	for _, s := range []*dns.Server{{Listener: tcp, Handler: handler}, {PacketConn: udp, Handler: handler}} {
		ready := make(chan struct{})
		s.NotifyStartedFunc = func() { close(ready) }
		go s.ActivateAndServe()
		<-ready
		defer s.Shutdown()
	}
	link.servers = []netip.AddrPort{tcp.Addr().(*net.TCPAddr).AddrPort()}
	if got := link.Resolve("gateway.test"); got != "192.0.2.2" || requests.Load() != 4 {
		t.Fatalf("answers: %q, requests %d", got, requests.Load())
	}
	stale := *link
	stale.name = strings.Repeat("x", 12)
	if got := stale.Resolve("gateway.test"); got != "" || requests.Load() != 4 {
		t.Fatal("stale interface allowed DNS")
	}
}
