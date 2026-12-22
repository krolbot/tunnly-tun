// SPDX-License-Identifier: Apache-2.0
package mobile

import (
	"context"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/krolbot/tunnly-tun/internal/engine"
)

func TestLateNegativeDoesNotDisplaceSelection(t *testing.T) {
	var failedA atomic.Bool
	r := &selectorRuntime{probe: func(_ context.Context, tag string) error {
		if (tag == "out-a") == failedA.Load() {
			return engine.ErrProbe
		}
		return nil
	}}
	s := startTestSelector(t, r)
	waitSelected(t, s, "out-a")
	first, err := s.SignalAuto(0, 20000)
	if err != nil || first.SelectedOutbound != "out-a" {
		t.Fatalf("first: %+v %v", first, err)
	}
	failedA.Store(true)
	s.mu.Lock()
	s.auto.wake <- struct{}{}
	s.mu.Unlock()
	waitSelected(t, s, "out-b")
	before := r.overrideTargets()
	late, err := s.SignalAutoTunFailed(first.NetworkEpoch, first.EngineGeneration, first.SelectionGeneration, 18000)
	if err != nil || late.Outcome != autoCancelled {
		t.Fatalf("stale A: %+v %v", late, err)
	}
	s.mu.Lock()
	if s.state.Selected != "out-b" || !slices.Equal(before, r.overrideTargets()) {
		t.Errorf("late A displaced B: %q, writes=%v", s.state.Selected, r.overrideTargets())
	}
	s.mu.Unlock()
	failedA.Store(false)
	s.mu.Lock()
	s.auto.wake <- struct{}{}
	s.mu.Unlock()
	waitSelected(t, s, "out-a")
	before = r.overrideTargets()
	late, err = s.SignalAutoTunFailed(first.NetworkEpoch, first.EngineGeneration, first.SelectionGeneration, 18000)
	if err != nil || late.Outcome != autoCancelled {
		t.Fatalf("stale A after A-B-A: %+v %v", late, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.Selected != "out-a" || !slices.Equal(before, r.overrideTargets()) {
		t.Errorf("old A displaced newly selected A: %q, writes=%v", s.state.Selected, r.overrideTargets())
	}
}
