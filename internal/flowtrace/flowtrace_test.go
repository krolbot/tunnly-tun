// SPDX-License-Identifier: Apache-2.0
package flowtrace

import "testing"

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
	if got.State != StateCancelled || got.Outbound != "direct" || got.Uplink != 3 || got.Downlink != 4 || got.StartedAt.IsZero() || got.RoutedAt.IsZero() || got.ClosedAt.IsZero() {
		t.Fatalf("captured flow = %#v", got)
	}
	if capture.CloseFlow(got.ID) {
		t.Fatal("closed flow was cancelled twice")
	}
}
