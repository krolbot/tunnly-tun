// SPDX-License-Identifier: Apache-2.0
package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/krolbot/tunnly-tun/internal/engine"
)

func TestSignalAutoDoesNotOverlapUninterruptiblePass(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var block, bCalls atomic.Bool
	r := &selectorRuntime{probe: func(ctx context.Context, tag string) error {
		if tag == "out-a" && block.Load() {
			select {
			case <-entered:
			default:
				close(entered)
			}
			<-release // Deliberately ignores cancellation.
		}
		if tag == "out-b" {
			bCalls.Store(true)
		}
		return nil
	}}
	s := startTestSelector(t, r)
	waitSelected(t, s, "out-a")
	bCalls.Store(false)
	block.Store(true)
	s.mu.Lock()
	select {
	case s.auto.wake <- struct{}{}:
	default:
	}
	s.mu.Unlock()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("scheduled pass never entered A")
	}
	started := time.Now()
	result, err := s.SignalAuto(0, 120)
	if err != nil || result.Outcome != autoInterruptedNotRecheck || time.Since(started) > 400*time.Millisecond || bCalls.Load() {
		t.Fatalf("uninterruptible pass: result=%+v err=%v elapsed=%s B=%v", result, err, time.Since(started), bCalls.Load())
	}
	close(release)
	time.Sleep(30 * time.Millisecond)
	if bCalls.Load() || len(r.overrideTargets()) != 1 {
		t.Fatalf("late planned pass wrote a result: %v", r.overrideTargets())
	}
}

func TestSignalAutoDeadlineCancelAndBusy(t *testing.T) {
	entered := make(chan struct{}, 1)
	var failB atomic.Bool
	r := &selectorRuntime{probe: func(ctx context.Context, tag string) error {
		if tag == "out-a" && failB.Load() {
			return engine.ErrProbe
		}
		if tag == "out-b" && failB.Load() {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-ctx.Done()
			return engine.ErrTimeout
		}
		return nil
	}}
	s := startTestSelector(t, r)
	waitSelected(t, s, "out-a")
	failB.Store(true)
	for _, window := range []int{0, -1, 120001, int(^uint(0) >> 1)} {
		if result, err := s.SignalAuto(0, window); !errors.Is(err, engine.ErrConfig) || result != nil {
			t.Fatalf("invalid window %d must not start a pass: %+v %v", window, result, err)
		}
	}
	results := make(chan *AutoResult, 1)
	go func() { result, _ := s.SignalAuto(0, 120); results <- result }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("B was not probed")
	}
	if result, err := s.SignalAuto(0, 20000); err != nil || result.Outcome != autoBusy {
		t.Fatalf("overlapping signal: %+v %v", result, err)
	}
	if result := <-results; result.Outcome != autoTimeoutWithUntried || result.SelectedOutbound != "" {
		t.Fatalf("deadline became exhaustion: %+v", result)
	}
	go func() { result, _ := s.SignalAuto(0, 1000); results <- result }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("second B probe was not started")
	}
	if err := s.UpdateNetwork(1, nil); err != nil {
		t.Fatal(err)
	}
	if result := <-results; result.Outcome != autoCancelled {
		t.Fatalf("network cancellation: %+v", result)
	}
}

func TestSignalAutoTinyWindowDoesNotSelectLate(t *testing.T) {
	var failing atomic.Bool
	r := &selectorRuntime{probe: func(ctx context.Context, tag string) error {
		if !failing.Load() {
			return nil
		}
		<-ctx.Done()
		return ctx.Err()
	}}
	s := startTestSelector(t, r)
	waitSelected(t, s, "out-a")
	failing.Store(true)
	started := time.Now()
	result, err := s.SignalAuto(0, 1)
	if err != nil || result.SelectedOutbound != "" || (result.Outcome != autoTimeoutWithUntried && result.Outcome != autoInterruptedNotRecheck) || time.Since(started) > 200*time.Millisecond {
		t.Fatalf("tiny window: %+v err=%v elapsed=%s", result, err, time.Since(started))
	}
	time.Sleep(10 * time.Millisecond)
	for _, tag := range r.overrideTargets() {
		if tag == "out-b" {
			t.Fatal("late selection after the tiny window")
		}
	}
}

func TestStopAutoCancelsPendingSignalAndClearsPin(t *testing.T) {
	entered := make(chan struct{}, 1)
	var failA atomic.Bool
	r := &selectorRuntime{probe: func(ctx context.Context, tag string) error {
		if tag == "out-a" && failA.Load() {
			return engine.ErrProbe
		}
		if tag == "out-b" && failA.Load() {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-ctx.Done()
			return ctx.Err()
		}
		return nil
	}}
	s := startTestSelector(t, r)
	waitSelected(t, s, "out-a")
	failA.Store(true)
	result := make(chan *AutoResult, 1)
	go func() { got, _ := s.SignalAuto(0, 20000); result <- got }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("urgent probe did not start")
	}
	if err := s.StopAuto(); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-result:
		if got.Outcome != autoCancelled {
			t.Fatalf("stop returned %+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("stop did not cancel the caller")
	}
	if got := r.overrideTargets(); len(got) != 2 || got[0] != "out-a" || got[1] != "" {
		t.Fatalf("stop did not clear the pin or wrote a late result: %v", got)
	}
}

type blockedCloseSelector struct {
	*selectorRuntime
	release <-chan struct{}
}

func (r *blockedCloseSelector) Close() error { <-r.release; return nil }

func TestStopAutoUnconfirmedHoldsNativeLease(t *testing.T) {
	release := make(chan struct{})
	r := &blockedCloseSelector{selectorRuntime: &selectorRuntime{override: func(tag string) error {
		if tag == "" {
			return engine.ErrNoCandidate
		}
		return nil
	}}, release: release}
	p := &Profile{start: func(context.Context, engine.Port, engine.Underlay, int) (engine.Runtime, error) {
		return r, nil
	}}
	pipe, _ := NewPacketPipe(1500)
	defer pipe.Close()
	s, err := Start(p, pipe, testLink{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop(1000)
	waitState(t, s, "running")
	if err := s.StartAuto("balance", "https://probe.test/", 204); err != nil {
		t.Fatal(err)
	}
	waitSelected(t, s, "out-a")
	if err := s.StopAutoForSelection(0, 0, 0); !errors.Is(err, engine.ErrCancelled) {
		t.Fatalf("stale stop = %v", err)
	}
	if err := s.StopAuto(); !errors.Is(err, engine.ErrUnconfirmed) {
		t.Fatalf("uncleared pin = %v", err)
	}
	if err := s.Stop(10); !errors.Is(err, engine.ErrUnconfirmed) {
		t.Fatalf("unconfirmed close = %v", err)
	}
	next, _ := NewPacketPipe(1500)
	defer next.Close()
	if _, err := Start(p, next, testLink{}); !errors.Is(err, engine.ErrBusy) {
		t.Fatalf("started over an unconfirmed native lease: %v", err)
	}
	close(release)
	if err := s.Stop(1000); err != nil {
		t.Fatalf("confirmed runtime closure: %v", err)
	}
}

func TestSignalAutoUnmanagedWithoutStart(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &Session{profile: &Profile{}, current: &attempt{ctx: ctx, runtime: &selectorRuntime{}}, state: sessionState{Status: running}}
	if result, err := s.SignalAuto(0, 20000); err != nil || result.Outcome != autoUnmanaged {
		t.Fatalf("unmanaged: %+v %v", result, err)
	}
	s.current.overrides = map[string]struct{}{"balance": {}}
	if result, err := s.SignalAuto(0, 20000); err != nil || result.Outcome != autoBusy {
		t.Fatalf("manual override: %+v %v", result, err)
	}
}

func TestAutoLocalTimeoutReleasesDeadPin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var failing atomic.Bool
		r := &selectorRuntime{probe: func(ctx context.Context, tag string) error {
			if !failing.Load() {
				return nil
			}
			if tag == "out-b" {
				return engine.ErrProbe
			}
			<-ctx.Done()
			return ctx.Err()
		}}
		s := startTestSelector(t, r)
		waitSelected(t, s, "out-a")
		failing.Store(true)
		s.mu.Lock()
		s.auto.wake <- struct{}{}
		s.mu.Unlock()
		time.Sleep(4 * time.Second)
		synctest.Wait()
		var state sessionState
		if err := json.Unmarshal([]byte(s.State()), &state); err != nil {
			t.Fatal(err)
		}
		if state.Selected != "" || state.AutoStatus != autoTimeoutWithUntried {
			t.Fatalf("local timeout retained pin: %s", s.State())
		}
		if got := r.overrideTargets(); len(got) != 2 || got[1] != "" {
			t.Fatalf("native pin not released: %v", got)
		}
	})
}

func TestAutoExhaustionClearsDeadPin(t *testing.T) {
	var failing atomic.Bool
	r := &selectorRuntime{probe: func(context.Context, string) error {
		if failing.Load() {
			return engine.ErrProbe
		}
		return nil
	}}
	s := startTestSelector(t, r)
	waitSelected(t, s, "out-a")
	failing.Store(true)
	s.mu.Lock()
	select {
	case s.auto.wake <- struct{}{}:
	default:
	}
	s.mu.Unlock()
	deadline := time.After(time.Second)
	for {
		s.mu.Lock()
		selected, status, changed := s.state.Selected, s.state.AutoStatus, s.changed
		s.mu.Unlock()
		if status == autoExhausted {
			if selected != "" {
				t.Fatalf("exhaustion kept a dead pin: %s", s.State())
			}
			break
		}
		select {
		case <-changed:
		case <-deadline:
			t.Fatalf("no exhausted result: %s", s.State())
		}
	}
	if got := r.overrideTargets(); len(got) != 2 || got[0] != "out-a" || got[1] != "" {
		t.Fatalf("native pin was not cleared: %v", got)
	}
}
