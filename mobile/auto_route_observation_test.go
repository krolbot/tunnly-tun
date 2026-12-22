// SPDX-License-Identifier: Apache-2.0
package mobile

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/krolbot/tunnly-tun/internal/engine"
)

type deferredRouteSelector struct {
	*selectorRuntime
	allowed atomic.Bool
	probes  atomic.Int32
	stopped atomic.Bool
	changed chan struct{}
}

func (*deferredRouteSelector) ManagedCandidatesFor(string, string) ([]string, error) {
	return nil, engine.ErrUnsupported
}

func (r *deferredRouteSelector) ObserveAutoRoute(_, _ string) (<-chan struct{}, func(), error) {
	r.allowed.Store(false)
	r.changed = make(chan struct{}, 1)
	return r.changed, func() { r.stopped.Store(true); r.allowed.Store(false) }, nil
}

func (r *deferredRouteSelector) AutoRouteAllowed() bool { return r.allowed.Load() }

func (r *deferredRouteSelector) Override(balancer, tag string) error {
	if tag != "" && !r.allowed.Load() {
		return engine.ErrUnsupported
	}
	return r.selectorRuntime.Override(balancer, tag)
}

func TestAutoDeferredRouteProof(t *testing.T) {
	base := &selectorRuntime{}
	r := &deferredRouteSelector{selectorRuntime: base}
	var hold atomic.Bool
	entered := make(chan struct{}, 1)
	resume := make(chan struct{})
	base.probe = func(_ context.Context, tag string) error {
		r.probes.Add(1)
		if tag == "out-a" {
			return engine.ErrProbe
		}
		if hold.Load() {
			entered <- struct{}{}
			<-resume
		}
		return nil
	}
	pipe, err := NewPacketPipe(1500)
	if err != nil {
		t.Fatal(err)
	}
	defer pipe.Close()
	s, err := Start(&Profile{start: func(context.Context, engine.Port, engine.Underlay, int) (engine.Runtime, error) { return r, nil }}, pipe, testLink{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop(1000)
	waitState(t, s, "running")
	if err := s.StartAuto("balance", "https://cp.cloudflare.com/generate_204", 204); err != nil {
		t.Fatal(err)
	}
	if r.probes.Load() != 0 || len(base.overrideTargets()) != 0 {
		t.Fatal("AUTO probed or pinned before the real TUN route")
	}
	result, err := s.SignalAuto(0, 20000)
	if err != nil || result.Outcome != autoUnmanaged || !result.PinReleased || r.probes.Load() != 0 {
		t.Fatalf("unproven route: %+v %v, probes=%d", result, err, r.probes.Load())
	}
	r.allowed.Store(true)
	r.changed <- struct{}{}
	waitSelected(t, s, "out-b")
	if r.probes.Load() < 2 {
		t.Fatalf("did not check both Normal proxies: %d", r.probes.Load())
	}
	hold.Store(true)
	type signalResult struct {
		result *AutoResult
		err    error
	}
	finished := make(chan signalResult, 1)
	go func() { result, err := s.SignalAuto(0, 20000); finished <- signalResult{result, err} }()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("active probe did not start")
	}
	r.allowed.Store(false)
	r.changed <- struct{}{}
	close(resume)
	late := <-finished
	if late.err != nil || late.result.Outcome != autoUnmanaged || !late.result.PinReleased || late.result.SelectedOutbound != "" {
		t.Fatalf("late successful probe overrode bypass: %+v %v", late.result, late.err)
	}
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	for {
		s.mu.Lock()
		changed := s.changed
		selected := s.state.Selected
		s.mu.Unlock()
		if selected == "" && len(base.overrideTargets()) == 2 {
			break
		}
		select {
		case <-changed:
		case <-deadline.C:
			t.Fatal("bypass kept AUTO pin")
		}
	}
	if got := base.overrideTargets(); len(got) != 2 || got[0] != "out-b" || got[1] != "" {
		t.Fatalf("override after bypass = %v", got)
	}
	result, err = s.SignalAuto(0, 20000)
	if err != nil || result.Outcome != autoUnmanaged || !result.PinReleased {
		t.Fatalf("bypass was treated as successful selection: %+v %v", result, err)
	}
	if err := s.StopAuto(); err != nil {
		t.Fatal(err)
	}
	if !r.stopped.Load() {
		t.Fatal("observer outlived AUTO generation")
	}
}

func TestAutoDeferredRouteRearmsAfterNetworkChange(t *testing.T) {
	base := &selectorRuntime{}
	r := &deferredRouteSelector{selectorRuntime: base}
	base.probe = func(context.Context, string) error { r.probes.Add(1); return nil }
	pipe, err := NewPacketPipe(1500)
	if err != nil {
		t.Fatal(err)
	}
	defer pipe.Close()
	s, err := Start(&Profile{start: func(context.Context, engine.Port, engine.Underlay, int) (engine.Runtime, error) { return r, nil }}, pipe, testLink{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop(1000)
	waitState(t, s, "running")
	if err := s.StartAuto("balance", "https://cp.cloudflare.com/generate_204", 204); err != nil {
		t.Fatal(err)
	}
	old := r.changed
	if err := s.UpdateNetwork(1, testLink{}); err != nil {
		t.Fatal(err)
	}
	waitState(t, s, "running")
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	for {
		s.mu.Lock()
		refreshed := r.changed
		s.mu.Unlock()
		if refreshed != old {
			break
		}
		select {
		case <-time.After(time.Millisecond):
		case <-deadline.C:
			t.Fatal("AUTO did not rearm on new runtime")
		}
	}
	old <- struct{}{}
	if r.AutoRouteAllowed() || r.probes.Load() != 0 || len(base.overrideTargets()) != 0 {
		t.Fatal("old network observation admitted a probe or pin")
	}
	if err := s.StopAuto(); err != nil {
		t.Fatal(err)
	}
}
