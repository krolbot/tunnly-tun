// SPDX-License-Identifier: Apache-2.0
package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/krolbot/tunnly-tun/internal/engine"
)

type testLink struct{}

func TestPreparedMobileNetworkPlan(t *testing.T) {
	const raw = `{"dns":{"servers":["192.0.2.53"]},"inbounds":[{"tag":"tun","protocol":"tun","settings":{"gateway":["fdfe:dcba:9876::1","172.19.0.1"]}}],"outbounds":[{"protocol":"blackhole"}]}`
	p, err := Prepare("xray", raw, "")
	if err != nil {
		t.Fatal(err)
	}
	var plan engine.NetworkPlan
	if err := json.Unmarshal([]byte(p.NetworkPlanJSON()), &plan); err != nil {
		t.Fatal(err)
	}
	if plan.MTU != 1500 || len(plan.Addresses) != 1 || plan.Addresses[0] != "172.19.0.1/30" ||
		len(plan.Routes) != 1 || plan.Routes[0] != "0.0.0.0/0" || len(plan.DNS) != 1 || plan.DNS[0] != "1.1.1.1" {
		t.Fatalf("unexpected projected Xray plan: %+v", plan)
	}
	for _, mtu := range []int{0, 1420} {
		p = &Profile{awg: true, plan: engine.NetworkPlan{MTU: mtu}}
		if err := json.Unmarshal([]byte(p.NetworkPlanJSON()), &plan); err != nil {
			t.Fatal(err)
		}
		want := mtu
		if want == 0 {
			want = 1280
		}
		if plan.MTU != want || p.plan.MTU != mtu {
			t.Fatalf("AWG plan MTU = %d, want %d (stored MTU %d)", plan.MTU, want, p.plan.MTU)
		}
	}
}

func TestPublicErrorsAreStableAndAWGDoesNotSelect(t *testing.T) {
	if _, err := Prepare("xray", "private invalid profile", ""); err != engine.ErrConfig {
		t.Fatalf("expected the public configuration sentinel, got %v", err)
	}
	s := &Session{profile: &Profile{awg: true}}
	const target = "https://example.test/"
	if _, err := s.NewProbe("out", target, 204, 1000); err != engine.ErrUnsupported {
		t.Fatalf("AWG probe: %v", err)
	}
	if err := s.StartAuto("balance", target, 204); err != engine.ErrUnsupported {
		t.Fatalf("AWG start auto: %v", err)
	}
	if err := s.StopAuto(); err != engine.ErrUnsupported {
		t.Fatalf("AWG stop auto: %v", err)
	}
}

func (testLink) Protect(int) bool      { return true }
func (testLink) Resolve(string) string { return "127.0.0.1" }

type testRuntime struct{ stops *atomic.Int32 }

func (r testRuntime) Close() error { r.stops.Add(1); return nil }

type resolverLink struct {
	testLink
	resolve func(string) string
}

func (l resolverLink) Resolve(host string) string { return l.resolve(host) }

func TestNetworkEpochDiscardsLateGatewayDNS(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var stops atomic.Int32
		var addresses []string
		const gateway = "gateway.test"
		p := &Profile{start: func(ctx context.Context, _ engine.Port, link engine.Underlay, _ int) (engine.Runtime, error) {
			ips, err := link.Resolve(ctx, gateway)
			if err != nil {
				return nil, err
			}
			addresses = append(addresses, ips[0].String())
			return testRuntime{&stops}, nil
		}}
		finishOld := make(chan struct{})
		first := resolverLink{resolve: func(string) string { <-finishOld; return "192.0.2.1" }}
		pipe, _ := NewPacketPipe(1500)
		defer pipe.Close()
		s, err := Start(p, pipe, first)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Stop(1000)
		defer closeIfOpen(finishOld)
		synctest.Wait()
		for i := 0; i < 2; i++ {
			if err := s.UpdateNetwork(1, resolverLink{resolve: func(host string) string {
				if host != gateway {
					return ""
				}
				return "192.0.2.2"
			}}); err != nil {
				t.Fatal(err)
			}
		}
		waitState(t, s, "running")
		close(finishOld)
		synctest.Wait()
		if len(addresses) != 1 || addresses[0] != "192.0.2.2" || stops.Load() != 0 {
			t.Fatalf("old or repeated DNS result used: addresses=%v stops=%d", addresses, stops.Load())
		}
	})
}

func TestStopDoesNotWaitForGatewayResolver(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		entered, release := make(chan struct{}), make(chan struct{})
		defer close(release)
		p := &Profile{start: func(ctx context.Context, _ engine.Port, u engine.Underlay, _ int) (engine.Runtime, error) {
			_, err := u.Resolve(ctx, "gateway.test")
			return nil, err
		}}
		pipe, _ := NewPacketPipe(1500)
		defer pipe.Close()
		s, err := Start(p, pipe, resolverLink{resolve: func(string) string {
			close(entered)
			<-release
			return "192.0.2.1"
		}})
		if err != nil {
			t.Fatal(err)
		}
		<-entered
		if err := s.Stop(100); err != nil {
			t.Fatal(err)
		}
	})
}

func TestRetriesTemporaryPacketPortAcquisition(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var opens, stops atomic.Int32
		pipe, _ := NewPacketPipe(1500)
		defer pipe.Close()
		p := &Profile{start: func(context.Context, engine.Port, engine.Underlay, int) (engine.Runtime, error) {
			return testRuntime{&stops}, nil
		}}
		s, err := start(p, 1500, testLink{}, func() (engine.Port, error) {
			if opens.Add(1) == 1 {
				return nil, engine.ErrStart
			}
			return pipe.open()
		}, func() {}, pipe.claim)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Stop(1000)
		waitState(t, s, "recovering")
		waitState(t, s, "running")
		if opens.Load() != 2 || pipe.Generation() != 1 {
			t.Fatalf("opens=%d pipe generation=%d", opens.Load(), pipe.Generation())
		}
	})
}

func TestOfflineStartRetriesOnSameNetwork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts, stops atomic.Int32
		p := &Profile{start: func(context.Context, engine.Port, engine.Underlay, int) (engine.Runtime, error) {
			if attempts.Add(1) == 1 {
				return nil, engine.ErrUnderlay
			}
			return testRuntime{&stops}, nil
		}}
		pipe, _ := NewPacketPipe(1500)
		defer pipe.Close()
		s, err := Start(p, pipe, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Stop(1000)
		waitState(t, s, "offline")
		if pipe.Generation() != 0 {
			t.Fatal("offline session opened a packet port")
		}
		if err := s.UpdateNetwork(1, testLink{}); err != nil {
			t.Fatal(err)
		}
		waitState(t, s, "recovering")
		waitState(t, s, "running")
		if attempts.Load() != 2 || pipe.Generation() != 2 {
			t.Fatalf("expected retry on the existing pipe: %s", s.State())
		}
	})
}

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

func TestPacketReadFailureClosesAttemptOnceAndNextEpochRecovers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		failRead := make(chan struct{})
		var attempts []*failingReadPort
		profile := &Profile{start: func(_ context.Context, port engine.Port, _ engine.Underlay, _ int) (engine.Runtime, error) {
			go port.ReadPacket(make([]byte, 1500))
			return port, nil // The native runtime also closes its TUN port.
		}}
		s, err := start(profile, 1500, testLink{}, func() (engine.Port, error) {
			port := &failingReadPort{failed: failRead, closed: make(chan struct{})}
			attempts = append(attempts, port)
			failRead = make(chan struct{})
			return port, nil
		}, func() {}, func() bool { return true })
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Stop(1000) })
		waitState(t, s, "running")
		synctest.Wait()
		close(attempts[0].failed)
		waitState(t, s, "failed")
		var state sessionState
		if err := json.Unmarshal([]byte(s.State()), &state); err != nil {
			t.Fatal(err)
		}
		if state.Error != engine.ErrPacketIO.Error() || attempts[0].closes != 1 {
			t.Fatalf("packet failure: state=%s, close calls=%d", s.State(), attempts[0].closes)
		}
		if err := s.UpdateNetwork(1, testLink{}); err != nil {
			t.Fatal(err)
		}
		waitState(t, s, "running")
		if err := s.Stop(1000); err != nil || len(attempts) != 2 || attempts[1].closes != 1 {
			t.Fatalf("stop after recovery: err=%v, attempts=%d", err, len(attempts))
		}
	})
}

type failingReadPort struct {
	failed, closed chan struct{}
	closes         int
}

func (p *failingReadPort) ReadPacket([]byte) (int, error) {
	select {
	case <-p.failed:
		return 0, errors.New("packet device read failed")
	case <-p.closed:
		return 0, io.EOF
	}
}

func (*failingReadPort) WritePacket([]byte) error { return nil }

func (p *failingReadPort) Close() error {
	p.closes++
	if p.closes != 1 {
		return errors.New("duplicate close")
	}
	close(p.closed)
	return nil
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
	var stops atomic.Int32
	replacement, e := Start(&Profile{start: func(context.Context, engine.Port, engine.Underlay, int) (engine.Runtime, error) {
		return testRuntime{&stops}, nil
	}}, next, testLink{})
	if e != nil {
		t.Fatal(e)
	}
	defer replacement.Stop(1000)
	waitState(t, replacement, "running")
	packet := make([]byte, 20)
	packet[0] = 0x45
	if e = s.Stop(1000); e != nil || stops.Load() != 0 || !next.SubmitFor(next.Generation(), packet) {
		t.Fatalf("stopping A touched B: %v", e)
	}
}
func TestBalancerOverrideRejectsStaleGeneration(t *testing.T) {
	runtime := &selectorRuntime{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &attempt{ctx: ctx, runtime: runtime}
	s := &Session{profile: &Profile{}, current: a, state: sessionState{Engine: 2, Status: running}}
	if err := s.SetBalancerOverride("balance", "out-a", 1); !errors.Is(err, engine.ErrCancelled) {
		t.Fatalf("stale override = %v", err)
	}
	if err := s.SetBalancerOverride("balance", "out-b", 2); err != nil {
		t.Fatal(err)
	}
	if err := s.StartAuto("balance", "https://probe.test/", 204); !errors.Is(err, engine.ErrBusy) {
		t.Fatalf("automatic selector during explicit override = %v", err)
	}
	if err := s.SetBalancerOverride("balance", "", 2); err != nil {
		t.Fatal(err)
	}
	if got := runtime.overrideTargets(); len(got) != 2 || got[0] != "out-b" || got[1] != "" {
		t.Fatalf("native overrides = %q", got)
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
	if _, err := probe.AwaitResult(); err != nil {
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
	override  func(string) error
	tags      []string
	probe     func(context.Context, string) error
}

func (*selectorRuntime) Close() error { return nil }
func (r *selectorRuntime) Candidates(string) ([]string, error) {
	if r.tags != nil {
		return r.tags, nil
	}
	return []string{"out-a", "out-b"}, nil
}
func (r *selectorRuntime) Override(_ string, tag string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.override != nil {
		if err := r.override(tag); err != nil {
			return err
		}
	}
	r.overrides = append(r.overrides, tag)
	return nil
}
func (r *selectorRuntime) Probe(ctx context.Context, tag, _ string, _ int) (time.Duration, error) {
	if r.probe != nil {
		return time.Millisecond, r.probe(ctx, tag)
	}
	return time.Millisecond, nil
}

func TestAutoSelectionRequiresConfirmedFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		r := &selectorRuntime{probe: func(_ context.Context, tag string) error {
			if tag == "out-a" {
				calls++
				if calls != 1 && calls != 3 {
					return engine.ErrProbe
				}
			}
			return nil
		}}
		s := startTestSelector(t, r)
		waitSelected(t, s, "out-a")
		time.Sleep(31 * time.Second)
		synctest.Wait()
		if got := r.overrideTargets(); len(got) != 1 || got[0] != "out-a" {
			t.Fatalf("single failure switched selection: %v", got)
		}
		time.Sleep(30 * time.Second)
		synctest.Wait()
		if got := r.overrideTargets(); len(got) != 2 || got[1] != "out-b" {
			t.Fatalf("confirmed failure did not switch: %v", got)
		}
	})
}

func TestLateAutoResultCannotOverride(t *testing.T) {
	for _, action := range []string{"disable", "offline", "stop"} {
		t.Run(action, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := &selectorRuntime{probe: func(ctx context.Context, _ string) error {
					<-ctx.Done()
					return nil
				}}
				s := startTestSelector(t, r)
				synctest.Wait()
				var err error
				want := 0
				switch action {
				case "disable":
					err = s.StopAuto()
					want = 0 // No selected pin was installed.
				case "offline":
					err = s.UpdateNetwork(1, nil)
				case "stop":
					err = s.Stop(1000)
				}
				synctest.Wait()
				if got := r.overrideTargets(); err != nil || len(got) != want || (want == 1 && got[0] != "") {
					t.Fatalf("stale result after %s: %v, %v", action, got, err)
				}
			})
		})
	}
}

func TestAutoSearchKeepsSelectionAndResumesPastDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := time.Now()
		r := &selectorRuntime{
			tags: []string{"a", "b", "c", "d", "e", "f", "g"},
			probe: func(ctx context.Context, tag string) error {
				if (tag == "a" && time.Since(started) == 0) || tag == "g" {
					return nil
				}
				<-ctx.Done()
				return engine.ErrTimeout
			},
		}
		s := startTestSelector(t, r)
		waitSelected(t, s, "a")
		// 30s healthy interval + two 3s A failures + one 12s search window.
		time.Sleep(49 * time.Second)
		synctest.Wait()
		var state sessionState
		if err := json.Unmarshal([]byte(s.State()), &state); err != nil {
			t.Fatal(err)
		}
		if state.Selected != "a" || state.AutoStatus != autoTimeoutWithUntried {
			t.Fatalf("deadline with untried candidates lost its distinction: %s", s.State())
		}
		// Allow the retry interval, A reconfirmation, and a probe before G.
		time.Sleep(20 * time.Second)
		synctest.Wait()
		if got := r.overrideTargets(); len(got) != 2 || got[1] != "g" {
			t.Fatalf("search did not resume after the last candidate: %v", got)
		}
	})
}

func startTestSelector(t *testing.T, r *selectorRuntime) *Session {
	t.Helper()
	pipe, err := NewPacketPipe(1500)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pipe.Close)
	s, err := Start(&Profile{start: func(context.Context, engine.Port, engine.Underlay, int) (engine.Runtime, error) {
		return r, nil
	}}, pipe, testLink{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Stop(1000) })
	waitState(t, s, "running")
	if err := s.StartAuto("balance", "https://probe.test/", 204); err != nil {
		t.Fatal(err)
	}
	return s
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
		if string(state.Status) == status {
			return
		}
		select {
		case <-c:
		case <-deadline.C:
			t.Fatalf("want %s, have %s", status, s.State())
		}
	}
}
