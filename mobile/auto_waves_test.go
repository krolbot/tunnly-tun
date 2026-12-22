// SPDX-License-Identifier: Apache-2.0
package mobile

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/krolbot/tunnly-tun/internal/engine"
)

type waveSelector struct {
	*selectorRuntime
	check func(context.Context, string) (time.Duration, error)
}

func (r *waveSelector) Probe(ctx context.Context, tag, _ string, status int) (time.Duration, error) {
	if status != 204 {
		return 0, engine.ErrProbe
	}
	return r.check(ctx, tag)
}

func TestAutoWavesCurrentFailureAndExact204(t *testing.T) {
	r := &waveSelector{selectorRuntime: &selectorRuntime{tags: []string{"A", "B", "C"}}, check: func(ctx context.Context, tag string) (time.Duration, error) {
		if tag == "A" {
			return time.Millisecond, engine.ErrProbe
		} // Fast HTTP 503 is not health.
		if tag == "B" {
			time.Sleep(30 * time.Millisecond)
			return 30 * time.Millisecond, nil
		}
		return 0, engine.ErrProbe
	}}
	m := &autoConfig{balancer: "balance", status: 204, history: map[string][]bool{}}
	s := &Session{}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	tag, outcome := s.autoPass(ctx, r, m, "A", "")
	if tag != "B" || outcome != autoSelected || m.failures("A") != 1 {
		t.Fatalf("tag=%s outcome=%s history=%v", tag, outcome, m.history)
	}
}

func TestAutoWavesNoCurrentRanksCompletedAndKeepsCurrent(t *testing.T) {
	var bCalls atomic.Int32
	r := &waveSelector{selectorRuntime: &selectorRuntime{tags: []string{"A", "B", "C"}}, check: func(ctx context.Context, tag string) (time.Duration, error) {
		switch tag {
		case "A":
			return 20 * time.Millisecond, nil
		case "B":
			bCalls.Add(1)
			return 5 * time.Millisecond, nil
		default:
			return 0, engine.ErrProbe
		}
	}}
	m := &autoConfig{balancer: "balance", status: 204, history: map[string][]bool{}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	s := &Session{}
	tag, outcome := s.autoPass(ctx, r, m, "", "")
	if tag != "B" || outcome != autoSelected {
		t.Fatalf("no current: %s %s", tag, outcome)
	}
	tag, outcome = s.autoPass(ctx, r, m, "A", "")
	if tag != "A" || outcome != autoSelected || bCalls.Load() != 1 {
		t.Fatalf("healthy current: %s %s B calls=%d", tag, outcome, bCalls.Load())
	}
}

func TestAutoWavesLocalTimeoutContinuesToB(t *testing.T) {
	r := &waveSelector{selectorRuntime: &selectorRuntime{tags: []string{"A", "B"}}, check: func(ctx context.Context, tag string) (time.Duration, error) {
		if tag == "A" {
			<-ctx.Done()
			return 0, ctx.Err()
		}
		time.Sleep(300 * time.Millisecond)
		return 300 * time.Millisecond, nil
	}}
	m := &autoConfig{balancer: "balance", status: 204, history: map[string][]bool{}}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	began := time.Now()
	tag, outcome := (&Session{}).autoPass(ctx, r, m, "A", "")
	if tag != "B" || outcome != autoSelected || time.Since(began) >= 6*time.Second || m.failures("A") != 0 {
		t.Fatalf("local timeout: %s %s elapsed=%v history=%v", tag, outcome, time.Since(began), m.history)
	}
}

func TestAutoWavesHostTunFailureConsidersOtherTag(t *testing.T) {
	var badB atomic.Bool
	badB.Store(true)
	r := &selectorRuntime{probe: func(_ context.Context, tag string) error {
		if tag == "out-b" && badB.Load() {
			return engine.ErrProbe
		}
		return nil
	}}
	s := startTestSelector(t, r)
	waitSelected(t, s, "out-a")
	first, err := s.SignalAuto(0, 20000)
	if err != nil || first.SelectedOutbound != "out-a" {
		t.Fatalf("initial selection: %+v %v", first, err)
	}
	badB.Store(false)
	result, err := s.SignalAutoTunFailed(first.NetworkEpoch, first.EngineGeneration, first.SelectionGeneration, 20000)
	if err != nil || result.Outcome != autoSelected || result.SelectedOutbound != "out-b" {
		t.Fatalf("host rejected address-healthy A: %+v %v", result, err)
	}
	s.mu.Lock()
	failures := s.auto.failures("out-a")
	s.mu.Unlock()
	if failures != 0 {
		t.Fatalf("host TUN failure penalized address-healthy A: %d", failures)
	}
}

func TestAutoWavesHostTunFailureIsNotAddressExhaustion(t *testing.T) {
	r := &waveSelector{selectorRuntime: &selectorRuntime{tags: []string{"A", "B"}}, check: func(_ context.Context, tag string) (time.Duration, error) {
		if tag == "B" {
			return time.Millisecond, engine.ErrProbe
		}
		return time.Millisecond, nil
	}}
	m := &autoConfig{balancer: "balance", status: 204, history: map[string][]bool{"A": {true}}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	tag, outcome := (&Session{}).autoPass(ctx, r, m, "A", "A")
	if tag != "" || outcome != autoTunNotConfirmed || m.failures("A") != 0 {
		t.Fatalf("TUN failure became outbound failure: %s %s %v", tag, outcome, m.history)
	}
}

func TestAutoWavesEmptyAndInvalidStatus(t *testing.T) {
	r := &selectorRuntime{tags: []string{}}
	// A known empty candidate list never authorizes an override.
	s := startTestSelectorNoAuto(t, r)
	if err := s.StartAuto("balance", "https://probe.test/", 204); !errors.Is(err, engine.ErrUnsupported) {
		t.Fatalf("empty: %v", err)
	}
	if err := s.StartAuto("balance", "https://probe.test/", 200); !errors.Is(err, engine.ErrConfig) {
		t.Fatalf("non-204: %v", err)
	}
	if len(r.overrideTargets()) != 0 {
		t.Fatal("unmanaged path was pinned")
	}
}

func startTestSelectorNoAuto(t *testing.T, r *selectorRuntime) *Session {
	t.Helper()
	pipe, err := NewPacketPipe(1500)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pipe.Close)
	s, err := Start(&Profile{start: func(context.Context, engine.Port, engine.Underlay, int) (engine.Runtime, error) { return r, nil }}, pipe, testLink{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Stop(1000) })
	waitState(t, s, "running")
	return s
}

func TestAutoWavesThreeCompletedResultsHistory(t *testing.T) {
	m := &autoConfig{history: map[string][]bool{}}
	for _, ok := range []bool{false, false, false, true, true} {
		m.record("A", ok)
	}
	if len(m.history["A"]) != 3 || m.failures("A") != 1 {
		t.Fatalf("history: %v", m.history)
	}
}

func TestAutoWavesTwoAutomaticPlusOneManualSlot(t *testing.T) {
	release := make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	var auto, manual, peak atomic.Int32
	entered := make(chan string, 3)
	r := &selectorRuntime{probe: func(ctx context.Context, tag string) error {
		if tag == "manual" {
			manual.Add(1)
			defer manual.Add(-1)
		} else {
			n := auto.Add(1)
			if n > 2 {
				peak.Store(n)
			}
			defer auto.Add(-1)
		}
		entered <- tag
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}}
	s := startTestSelectorNoAuto(t, r)
	if err := s.StartAuto("balance", "https://probe.test/", 204); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("AUTO wave did not fill two slots")
		}
	}
	p, err := s.NewProbe("manual", "https://probe.test/", 204, 1000)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("manual probe was displaced")
	}
	if auto.Load() != 2 || manual.Load() != 1 || peak.Load() != 0 {
		t.Fatalf("slots auto=%d manual=%d peak=%d", auto.Load(), manual.Load(), peak.Load())
	}
	close(release)
	if _, err := p.AwaitResult(); err != nil {
		t.Fatal(err)
	}
}
