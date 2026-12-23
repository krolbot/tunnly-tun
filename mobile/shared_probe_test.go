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

func TestCancelledWaiterDoesNotStartNativeProbe(t *testing.T) {
	base, cancel := context.WithCancel(context.Background())
	a := &attempt{ctx: context.Background()}
	s := &Session{current: a}
	var calls atomic.Int32
	r := &selectorRuntime{probe: func(context.Context, string) error { calls.Add(1); return nil }}
	cancel()
	_, err, done, _ := s.probeShared(base, a, r, "balance", "A", "https://probe.test/", 204)
	if !errors.Is(err, context.Canceled) || calls.Load() != 0 {
		t.Fatalf("cancelled request: %v calls=%d", err, calls.Load())
	}
	select {
	case <-done:
	default:
		t.Fatal("cancelled request did not release its slot")
	}
}

func TestSharedProbeWaitersAndIdentity(t *testing.T) {
	base, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &attempt{ctx: base}
	s := &Session{current: a}
	entered := make(chan struct{}, 4)
	release := make(chan struct{})
	var calls atomic.Int32
	r := &selectorRuntime{probe: func(ctx context.Context, tag string) error {
		calls.Add(1)
		entered <- struct{}{}
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}}
	first, cancelFirst := context.WithCancel(base)
	finished := make(chan error, 1)
	go func() {
		_, err, _, _ := s.probeShared(first, a, r, "balance", "A", "https://probe.test/", 204)
		finished <- err
	}()
	<-entered
	second := make(chan error, 1)
	go func() {
		_, err, _, _ := s.probeShared(base, a, r, "balance", "A", "https://probe.test/", 204)
		second <- err
	}()
	// Observe both attached waiters before cancelling either; no sleep-based ordering.
	deadline := time.Now().Add(time.Second)
	for {
		s.mu.Lock()
		waiters := 0
		for _, p := range s.probes {
			waiters = p.waiters
		}
		s.mu.Unlock()
		if waiters == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("second waiter not attached")
		}
		time.Sleep(time.Millisecond)
	}
	cancelFirst()
	if err := <-finished; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled waiter: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("same request invoked native %d times", calls.Load())
	}
	close(release)
	if err := <-second; err != nil {
		t.Fatalf("remaining waiter lost request: %v", err)
	}
	// Different expected status must not borrow the previous 204.
	_, err, _, _ := s.probeShared(base, a, r, "balance", "A", "https://probe.test/", 200)
	if err != nil || calls.Load() != 2 {
		t.Fatalf("status identity: %v calls=%d", err, calls.Load())
	}
}

func TestSharedProbeNetworkEpochFencesLateResult(t *testing.T) {
	base, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &attempt{ctx: base}
	s := &Session{current: a}
	entered := make(chan struct{})
	release := make(chan struct{})
	r := &waveSelector{selectorRuntime: &selectorRuntime{}, check: func(_ context.Context, _ string) (time.Duration, error) {
		close(entered)
		<-release
		return time.Millisecond, nil
	}}
	result := make(chan error, 1)
	go func() {
		_, err, _, _ := s.probeShared(base, a, r, "balance", "A", "https://probe.test/", 204)
		result <- err
	}()
	<-entered
	s.mu.Lock()
	s.epoch++
	s.mu.Unlock()
	close(release)
	if err := <-result; !errors.Is(err, engine.ErrCancelled) {
		t.Fatalf("stale network result: %v", err)
	}
}

func TestSharedProbeDifferentKeysDoNotMerge(t *testing.T) {
	for _, other := range []struct {
		balancer, tag, url string
		status             int
	}{
		{"balance", "A", "https://probe.test/", 200},
		{"balance", "A", "https://other.test/", 204},
		{"other", "A", "https://probe.test/", 204},
		{"balance", "B", "https://probe.test/", 204},
	} {
		base, cancel := context.WithCancel(context.Background())
		a := &attempt{ctx: base}
		s := &Session{current: a}
		entered := make(chan struct{}, 2)
		release := make(chan struct{})
		r := &selectorRuntime{probe: func(ctx context.Context, _ string) error {
			entered <- struct{}{}
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}}
		results := make(chan error, 2)
		go func() {
			_, err, _, _ := s.probeShared(base, a, r, "balance", "A", "https://probe.test/", 204)
			results <- err
		}()
		<-entered
		go func() {
			_, err, _, _ := s.probeShared(base, a, r, other.balancer, other.tag, other.url, other.status)
			results <- err
		}()
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatalf("distinct request %+v was merged", other)
		}
		close(release)
		if err := <-results; err != nil {
			t.Fatal(err)
		}
		if err := <-results; err != nil {
			t.Fatal(err)
		}
		cancel()
	}
}

func TestNetworkMetadataOnlyDoesNotReplaceEpoch(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	oldLink := testLink{}
	s := &Session{current: &attempt{ctx: ctx, cancel: cancel}, link: oldLink, changed: make(chan struct{}), signal: make(chan struct{}, 1)}
	if err := s.UpdateNetwork(0, nil); err != nil {
		t.Fatal(err)
	}
	if s.epoch != 0 || s.link == nil || ctx.Err() != nil {
		t.Fatal("same-path metadata invalidated native attempt")
	}
	if err := s.UpdateNetwork(1, nil); err != nil {
		t.Fatal(err)
	}
	if s.epoch != 1 || s.link != nil || ctx.Err() == nil {
		t.Fatal("new/offline physical path did not invalidate old attempt")
	}
}

func TestManualSharesAutoRequestWithoutOwningItsPin(t *testing.T) {
	entered := make(chan string, 2)
	release := make(chan struct{})
	var aCalls atomic.Int32
	r := &selectorRuntime{probe: func(ctx context.Context, tag string) error {
		if tag == "out-a" {
			aCalls.Add(1)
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
	for range 2 {
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("AUTO probe did not start")
		}
	}
	p, err := s.NewProbe("out-a", "https://probe.test/", 204, 1000)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for {
		s.mu.Lock()
		joined := false
		for k, probe := range s.probes {
			if k.tag == "out-a" && probe.waiters == 2 {
				joined = true
			}
		}
		s.mu.Unlock()
		if joined {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("manual waiter did not join AUTO request")
		}
		time.Sleep(time.Millisecond)
	}
	close(release)
	if _, err := p.AwaitResult(); err != nil {
		t.Fatal(err)
	}
	if aCalls.Load() != 1 {
		t.Fatalf("same outbound probed %d times", aCalls.Load())
	}
}

func TestManualProbeDoesNotWriteAutoOverride(t *testing.T) {
	r := &selectorRuntime{probe: func(context.Context, string) error { return nil }}
	s := startTestSelectorNoAuto(t, r)
	p, err := s.NewProbe("out-a", "https://probe.test/", 204, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.AwaitResult(); err != nil {
		t.Fatal(err)
	}
	if len(r.overrideTargets()) != 0 {
		t.Fatal("manual probe wrote override")
	}
}
