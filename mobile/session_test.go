// SPDX-License-Identifier: Apache-2.0
package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/krolbot/tunnly-tun/internal/engine"
)

type testLink struct{}

func (testLink) Protect(int) bool      { return true }
func (testLink) Resolve(string) string { return "127.0.0.1" }

type testRuntime struct{ stops *atomic.Int32 }

func (r testRuntime) Close() error { r.stops.Add(1); return nil }

func TestSessionReplacesOnlyAfterCleanup(t *testing.T) {
	var stops atomic.Int32
	p := &Profile{start: func(context.Context, engine.Port, engine.Underlay, int) (engine.Runtime, error) {
		return testRuntime{&stops}, nil
	}}
	pipe, _ := NewPacketPipe(1500)
	defer pipe.Close()
	s, e := Start(p, pipe, testLink{})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = s.Stop(1000) })
	waitState(t, s, "running")
	next, _ := NewPacketPipe(1500)
	if _, err := Start(p, next, testLink{}); !errors.Is(err, engine.ErrBusy) {
		t.Fatal(err)
	}
	gen := pipe.Generation()
	if e = s.UpdateNetwork(1, nil); e != nil {
		t.Fatal(e)
	}
	waitState(t, s, "offline")
	if stops.Load() != 1 {
		t.Fatal("old runtime was not stopped")
	}
	if e = s.UpdateNetwork(2, testLink{}); e != nil {
		t.Fatal(e)
	}
	waitState(t, s, "running")
	b := make([]byte, 20)
	b[0] = 0x45
	if pipe.SubmitFor(gen, b) || !pipe.SubmitFor(pipe.Generation(), b) {
		t.Fatal("packet generation fence")
	}
	if e = s.Stop(1000); e != nil {
		t.Fatal(e)
	}
	if e = s.Stop(1000); e != nil || stops.Load() != 2 {
		t.Fatalf("stop: %v, %d", e, stops.Load())
	}
}

func TestStopCancelsStartupAndRetainsOwnerUntilCleanup(t *testing.T) {
	entered, cancelled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	p := &Profile{start: func(ctx context.Context, _ engine.Port, _ engine.Underlay, _ int) (engine.Runtime, error) {
		close(entered)
		<-ctx.Done()
		close(cancelled)
		<-release
		return nil, engine.ErrCancelled
	}}
	pipe, _ := NewPacketPipe(1500)
	s, e := Start(p, pipe, testLink{})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Stop(1000)
	defer closeIfOpen(release)
	<-entered
	if e = s.Stop(5); !errors.Is(e, engine.ErrUnconfirmed) {
		t.Fatal(e)
	}
	<-cancelled
	next, _ := NewPacketPipe(1500)
	if _, e = Start(p, next, testLink{}); !errors.Is(e, engine.ErrBusy) {
		t.Fatal(e)
	}
	closeIfOpen(release)
	if e = s.Stop(1000); e != nil {
		t.Fatal(e)
	}
}
func TestAutoSelectionIgnoresManualProbe(t *testing.T) {
	runtime := &selectorRuntime{}
	profile := &Profile{start: func(context.Context, engine.Port, engine.Underlay, int) (engine.Runtime, error) {
		return runtime, nil
	}}
	pipe, err := NewPacketPipe(1500)
	if err != nil {
		t.Fatal(err)
	}
	defer pipe.Close()
	session, err := Start(profile, pipe, testLink{})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Stop(1000)
	waitState(t, session, "running")
	if err := session.StartAuto("balance", "https://probe.test/", 204); err != nil {
		t.Fatal(err)
	}
	waitSelected(t, session, "out-a")
	probe, err := session.NewProbe("out-b", "https://probe.test/", 204, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := probe.Wait(); err != nil {
		t.Fatal(err)
	}
	var state sessionState
	if err := json.Unmarshal([]byte(session.State()), &state); err != nil {
		t.Fatal(err)
	}
	if state.Selected != "out-a" {
		t.Fatalf("manual probe changed automatic selection to %q", state.Selected)
	}
	if err := session.StopAuto(); err != nil {
		t.Fatal(err)
	}
	if got := runtime.overrideTargets(); len(got) != 2 || got[0] != "out-a" || got[1] != "" {
		t.Fatalf("override targets = %v", got)
	}
}

type selectorRuntime struct {
	mu        sync.Mutex
	overrides []string
}

func (*selectorRuntime) Close() error { return nil }
func (*selectorRuntime) Candidates(string) ([]string, error) {
	return []string{"out-a", "out-b"}, nil
}
func (r *selectorRuntime) Override(_ string, tag string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.overrides = append(r.overrides, tag)
	return nil
}
func (*selectorRuntime) Probe(context.Context, string, string, int) (time.Duration, error) {
	return time.Millisecond, nil
}
func (r *selectorRuntime) overrideTargets() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.overrides...)
}

func waitSelected(t *testing.T, s *Session, selected string) {
	t.Helper()
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	for {
		s.mu.Lock()
		changed := s.changed
		s.mu.Unlock()
		var state sessionState
		_ = json.Unmarshal([]byte(s.State()), &state)
		if state.Selected == selected {
			return
		}
		select {
		case <-changed:
		case <-deadline.C:
			t.Fatalf("want selected %q, have %s", selected, s.State())
		}
	}
}

func closeIfOpen(c chan struct{}) {
	select {
	case <-c:
	default:
		close(c)
	}
}
func waitState(t *testing.T, s *Session, status string) {
	t.Helper()
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	for {
		s.mu.Lock()
		c := s.changed
		s.mu.Unlock()
		var state sessionState
		_ = json.Unmarshal([]byte(s.State()), &state)
		if state.Status == status {
			return
		}
		select {
		case <-c:
		case <-deadline.C:
			t.Fatalf("want %s, have %s", status, s.State())
		}
	}
}
