// SPDX-License-Identifier: Apache-2.0
package flowtrace

import (
	"testing"
	"time"
)

func TestCaptureBoundsCompletedFlows(t *testing.T) {
	capture := New(2)
	first := capture.Open(Open{Network: "tcp", Source: "a", OriginalDestination: "one"}, func() {})
	if first == nil {
		t.Fatal("first flow was not captured")
	}
	first.Finish()
	second := capture.Open(Open{Network: "tcp", Source: "b", OriginalDestination: "two"}, func() {})
	if second == nil {
		t.Fatal("second flow was not captured")
	}
	third := capture.Open(Open{Network: "tcp", Source: "c", OriginalDestination: "three"}, func() {})
	if third == nil {
		t.Fatal("completed flow was not evicted")
	}
	flows := capture.Snapshot()
	if len(flows) != 2 || flows[0].OriginalDestination != "two" || flows[1].OriginalDestination != "three" {
		t.Fatalf("bounded flows = %#v", flows)
	}
}

func TestCaptureClosesIndividualFlow(t *testing.T) {
	capture := New(1)
	cancelled := make(chan struct{}, 1)
	flow := capture.Open(Open{Network: "tcp", Source: "source", OriginalDestination: "target"}, func() { cancelled <- struct{}{} })
	if flow == nil {
		t.Fatal("flow was not captured")
	}
	flow.AddUplink(3)
	flow.AddDownlink(4)
	flow.Route("direct", "target", "")
	flow.Rule("matched-rule")
	if !capture.CloseFlow(1) {
		t.Fatal("active flow was not closed")
	}
	select {
	case <-cancelled:
	default:
		t.Fatal("flow close did not invoke its cancellation")
	}
	flow.Finish()
	captured := capture.Snapshot()
	if len(captured) != 1 {
		t.Fatalf("flow count = %d", len(captured))
	}
	got := captured[0]
	if got.State != StateCancelled || got.Outbound != "direct" || got.RouteRuleTag != "matched-rule" || got.RouteRuleStatus != RuleObserved || got.Uplink != 3 || got.Downlink != 4 || got.StartedAt.IsZero() || got.RoutedAt.IsZero() || got.ClosedAt.IsZero() {
		t.Fatalf("captured flow = %#v", got)
	}
	if capture.CloseFlow(got.ID) {
		t.Fatal("closed flow was cancelled twice")
	}
}

func TestCaptureRecordsTimedDNSOnOneFlow(t *testing.T) {
	capture := New(1)
	flow := capture.Open(Open{Network: "tcp", OriginalDestination: "203.0.113.53:53", DNS: true}, func() {})
	if flow == nil {
		t.Fatal("flow was not captured")
	}
	query := dnsTCP(dnsQuery(0x1234))
	response := dnsResponse(0x1234)
	flow.AddUplink(int64(len(query)))
	flow.ObserveDNS(query[:5], true)
	flow.ObserveDNS(query[5:], true)
	flow.AddDownlink(int64(len(response)))
	flow.ObserveDNS(response, false)
	flow.Failure(FailureOutboundProcess, FailureRefused)
	flow.Finish()

	captured := capture.Snapshot()
	if len(captured) != 1 {
		t.Fatalf("flow count = %d", len(captured))
	}
	got := captured[0]
	if got.RouteRuleStatus != RuleUnavailable || got.FirstUplinkAt.IsZero() || got.FirstDownlinkAt.IsZero() || got.FirstUplinkAt.Before(got.StartedAt) || got.FirstDownlinkAt.Before(got.StartedAt) || got.ErrorStage != FailureOutboundProcess || got.ErrorClass != FailureRefused {
		t.Fatalf("flow metadata = %#v", got)
	}
	if len(got.DNSExchanges) != 1 {
		t.Fatalf("DNS exchanges = %#v", got.DNSExchanges)
	}
	exchange := got.DNSExchanges[0]
	if exchange.QueryName != "example.test" || exchange.QueryType != "1" || exchange.ResponseCode != "0" || exchange.Incomplete || exchange.Truncated || exchange.Duration < 0 || len(exchange.Answers) != 1 || exchange.Answers[0].Type != "a" || exchange.Answers[0].Value != "203.0.113.9" || exchange.Answers[0].TTL != time.Minute {
		t.Fatalf("DNS exchange = %#v", exchange)
	}
}

func TestCaptureBoundsDNSExchanges(t *testing.T) {
	capture := New(1)
	flow := capture.Open(Open{Network: "udp", DNS: true}, func() {})
	if flow == nil {
		t.Fatal("flow was not captured")
	}
	for id := uint16(1); id <= maxDNSExchanges+1; id++ {
		flow.ObserveDNS(dnsQuery(id), true)
	}
	got := capture.Snapshot()[0]
	if len(got.DNSExchanges) != maxDNSExchanges || got.DNSDropped != 1 {
		t.Fatalf("bounded DNS = %#v", got)
	}
}

func dnsQuery(id uint16) []byte {
	return []byte{byte(id >> 8), byte(id), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1}
}

func dnsResponse(id uint16) []byte {
	message := []byte{byte(id >> 8), byte(id), 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 9}
	return dnsTCP(message)
}

func dnsTCP(message []byte) []byte {
	return append([]byte{byte(len(message) >> 8), byte(len(message))}, message...)
}
