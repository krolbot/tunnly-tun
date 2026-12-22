// SPDX-License-Identifier: Apache-2.0
package mobile

import (
	"cmp"
	"context"
	"errors"
	"net/url"
	"slices"
	"time"

	"github.com/krolbot/tunnly-tun/internal/engine"
)

type selector interface {
	Candidates(string) ([]string, error)
	ManagedCandidates(string) ([]string, error)
	Override(string, string) error
	Probe(context.Context, string, string, int) (time.Duration, error)
}

type Probe struct {
	cancel context.CancelFunc
	done   chan struct{}
	result ProbeResult
	err    error
}
type ProbeResult struct{ LatencyMs int64 }

type probeKey struct {
	attempt            *attempt
	epoch              int64
	balancer, tag, url string
	status             int
}

type sharedProbe struct {
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	latency time.Duration
	err     error
}

// The native request belongs to the attempt, not to whichever waiter arrived first.
// Each waiter can leave independently; the last departure cancels the request.
func (s *Session) probeShared(ctx context.Context, a *attempt, r selector, balancer, tag, raw string, status int) (time.Duration, error, <-chan struct{}, bool) {
	return s.probeSharedOwned(ctx, a, r, balancer, tag, raw, status, false)
}

func (s *Session) probeSharedOwned(ctx context.Context, a *attempt, r selector, balancer, tag, raw string, status int, automatic bool) (time.Duration, error, <-chan struct{}, bool) {
	s.mu.Lock()
	if err := ctx.Err(); err != nil {
		s.mu.Unlock()
		done := make(chan struct{})
		close(done)
		return 0, err, done, false
	}
	key := probeKey{a, s.epoch, balancer, tag, raw, status}
	if s.probes == nil {
		s.probes = make(map[probeKey]*sharedProbe)
	}
	p := s.probes[key]
	if p == nil {
		if automatic {
			if s.autoNative >= 2 {
				s.mu.Unlock()
				done := make(chan struct{})
				close(done)
				return 0, engine.ErrBusy, done, false
			}
			s.autoNative++
		}
		nativeCtx, cancel := context.WithCancel(a.ctx)
		p = &sharedProbe{done: make(chan struct{}), cancel: cancel}
		s.probes[key] = p
		go func() {
			p.latency, p.err = r.Probe(nativeCtx, tag, raw, status)
			cancel()
			s.mu.Lock()
			if automatic {
				s.autoNative--
			}
			if s.probes[key] == p {
				delete(s.probes, key)
			}
			close(p.done)
			s.mu.Unlock()
		}()
	}
	p.waiters++
	s.mu.Unlock()
	select {
	case <-p.done:
	case <-ctx.Done():
	}
	s.mu.Lock()
	p.waiters--
	// Another waiter may keep the native request alive after this timeout.
	retained := p.waiters > 0 && ctx.Err() != nil
	if p.waiters == 0 {
		if s.probes[key] == p {
			delete(s.probes, key)
		}
		p.cancel()
	}
	var latency time.Duration
	var err error
	if ctx.Err() != nil {
		err = ctx.Err()
	} else if a.ctx.Err() != nil || s.current != a || s.epoch != key.epoch {
		err = engine.ErrCancelled
	} else {
		// A closed done channel publishes the native result before we read it.
		latency, err = p.latency, p.err
	}
	s.mu.Unlock()
	return latency, err, p.done, retained
}

func (p *Probe) Cancel() { p.cancel() }
func (p *Probe) AwaitResult() (*ProbeResult, error) {
	<-p.done
	if p.err != nil {
		return nil, p.err
	}
	r := p.result
	return &r, nil
}

func validProbe(raw string, status int) bool {
	u, e := url.Parse(raw)
	return e == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == "" && status >= 200 && status < 300
}
func (s *Session) NewProbe(tag, raw string, status, timeoutMs int) (*Probe, error) {
	if tag == "" || !validProbe(raw, status) || timeoutMs <= 0 || timeoutMs > 120000 {
		return nil, engine.ErrConfig
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, r, err := s.selectorLocked()
	if err != nil {
		return nil, err
	}
	if s.manual {
		return nil, engine.ErrBusy
	}
	s.manual = true
	ctx, cancel := context.WithTimeout(a.ctx, time.Duration(timeoutMs)*time.Millisecond)
	p := &Probe{cancel: cancel, done: make(chan struct{})}
	a.wg.Go(func() {
		balancer := ""
		s.mu.Lock()
		if s.auto != nil {
			if tags, err := r.ManagedCandidates(s.auto.balancer); err == nil && slices.Contains(tags, tag) {
				balancer = s.auto.balancer
			}
		}
		s.mu.Unlock()
		d, err, nativeDone, _ := s.probeShared(ctx, a, r, balancer, tag, raw, status)
		s.mu.Lock()
		defer func() {
			s.mu.Unlock()
			cancel()
			close(p.done)
			<-nativeDone // A cancelled native request still owns the manual slot.
			s.mu.Lock()
			s.manual = false
			s.mu.Unlock()
		}()
		if s.current != a || a.ctx.Err() != nil {
			err = engine.ErrCancelled
		} else if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			err = engine.ErrTimeout
		} else if ctx.Err() != nil {
			err = engine.ErrCancelled
		}
		if err != nil {
			p.err = publicError(err)
			return
		}
		p.result.LatencyMs = d.Milliseconds()
	})
	return p, nil
}

func (s *Session) selectorLocked() (*attempt, selector, error) {
	if s.closing {
		return nil, nil, engine.ErrStopped
	}
	if s.profile.awg {
		return nil, nil, engine.ErrUnsupported
	}
	a := s.current
	if a == nil || s.state.Status != running || a.ctx.Err() != nil {
		return nil, nil, engine.ErrNoNetwork
	}
	r, ok := a.runtime.(selector)
	if !ok {
		return nil, nil, engine.ErrUnsupported
	}
	return a, r, nil
}

type AutoResult struct {
	Outcome             string
	SelectedOutbound    string
	NetworkEpoch        int64
	EngineGeneration    int64
	SelectionGeneration int64
	PinReleased         bool
}

const (
	autoSelected              = "selected"
	autoExhausted             = "exhausted"
	autoTimeoutWithUntried    = "timeout_with_untried"
	autoInterruptedNotRecheck = "interrupted_not_rechecked"
	autoUnmanaged             = "unmanaged"
	autoCancelled             = "cancel"
	autoBusy                  = "BUSY"
	autoTunNotConfirmed       = "tun_not_confirmed"
)

type autoRequest struct {
	ctx     context.Context
	cancel  context.CancelFunc
	done    chan struct{}
	result  AutoResult
	started bool
}

type autoConfig struct {
	balancer, url string
	attempt       *attempt
	status        int
	routeChanged  <-chan struct{}
	routeStop     func()
	cancel        context.CancelFunc
	wake          chan struct{}
	passCancel    context.CancelFunc // guarded by Session.mu
	version       int64              // fences a pass before its Probe returns
	pending       *autoRequest
	rejected      string
	history       map[string][]bool
	historyEpoch  int64
}

// SetBalancerOverride pins an outbound in the expected running generation.
// An empty outbound restores the profile's strategy. StartAuto cannot own
// selection concurrently with explicit overrides.
func (s *Session) SetBalancerOverride(balancer, outboundTag string, expectedGeneration int64) error {
	if balancer == "" || expectedGeneration <= 0 {
		return engine.ErrConfig
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return engine.ErrStopped
	}
	if s.state.Engine != expectedGeneration || s.replacement != nil {
		return engine.ErrCancelled
	}
	a, runtime, err := s.selectorLocked()
	if err != nil {
		return err
	}
	if s.auto != nil {
		return engine.ErrBusy
	}
	if err = runtime.Override(balancer, outboundTag); err != nil {
		return publicError(err)
	}
	if outboundTag == "" {
		delete(a.overrides, balancer)
	} else {
		if a.overrides == nil {
			a.overrides = make(map[string]struct{})
		}
		a.overrides[balancer] = struct{}{}
	}
	return nil
}

func (s *Session) StartAuto(balancer, raw string, status int) error {
	if balancer == "" || status != 204 || !validProbe(raw, status) {
		return engine.ErrConfig
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, r, e := s.selectorLocked()
	if e != nil {
		return e
	}
	tags, e := r.ManagedCandidates(balancer)
	if e != nil {
		if errors.Is(e, engine.ErrNoCandidate) || errors.Is(e, engine.ErrUnsupported) {
			return engine.ErrUnsupported
		}
		return publicError(e)
	}
	if len(tags) < 2 {
		return engine.ErrUnsupported
	}
	if s.auto != nil || s.autoNative > 0 || len(a.overrides) > 0 {
		return engine.ErrBusy
	}
	m := &autoConfig{balancer: balancer, url: raw, status: status, wake: make(chan struct{}, 1), history: make(map[string][]bool), historyEpoch: s.epoch}
	if route, ok := r.(interface {
		ManagedCandidatesFor(string, string) ([]string, error)
	}); ok {
		routeTags, routeErr := route.ManagedCandidatesFor(balancer, raw)
		e = routeErr
		if e == nil && len(routeTags) < 2 {
			return engine.ErrUnsupported
		}
		if errors.Is(e, engine.ErrUnsupported) {
			if observer, ok := r.(interface {
				ObserveAutoRoute(string, string) (<-chan struct{}, func(), error)
			}); ok {
				// Wait inside the existing loop for the missing real TUN context.
				m.routeChanged, m.routeStop, e = observer.ObserveAutoRoute(balancer, raw)
			}
		}
		if e != nil {
			if errors.Is(e, engine.ErrNoCandidate) || errors.Is(e, engine.ErrUnsupported) {
				return engine.ErrUnsupported
			}
			return publicError(e)
		}
	}
	s.auto = m
	s.launchAutoLocked(a)
	return nil
}

// SignalAuto reports a failed host TUN check to the existing StartAuto loop.
// remainingMs is the window already allocated by the host from its monotonic
// recovery deadline, including cancellation of an in-flight scheduled pass.
// The host reserves time for its own TUN checks and any safe reserve start.
func (s *Session) SignalAuto(epoch int64, remainingMs int) (*AutoResult, error) {
	return s.signalAuto(epoch, 0, 0, remainingMs, false)
}

// SignalAutoTunFailed is the one bounded retry after an address-level 204
// failed the host's fresh TUN check. It does not penalize that outbound.
func (s *Session) SignalAutoTunFailed(epoch, engineGeneration, selectionGeneration int64, remainingMs int) (*AutoResult, error) {
	return s.signalAuto(epoch, engineGeneration, selectionGeneration, remainingMs, true)
}

func (s *Session) signalAuto(epoch, engineGeneration, selectionGeneration int64, remainingMs int, tunFailed bool) (*AutoResult, error) {
	received := time.Now()
	if remainingMs <= 0 || remainingMs > 120000 || epoch < 0 {
		return nil, engine.ErrConfig
	}
	deadline := received.Add(time.Duration(remainingMs) * time.Millisecond)
	s.mu.Lock()
	if s.closing || s.current == nil || s.state.Status != running || s.current.ctx.Err() != nil || epoch != s.epoch {
		s.mu.Unlock()
		return &AutoResult{Outcome: autoCancelled}, nil
	}
	a := s.current
	result := AutoResult{NetworkEpoch: epoch, EngineGeneration: s.state.Engine, PinReleased: s.state.Selected == ""}
	m := s.auto
	// The failed TUN check must belong to this selection, not just its network.
	// A later pass may select B (or even A again) in the same epoch.
	if tunFailed && (m == nil || s.state.Engine != engineGeneration || m.version != selectionGeneration || selectionGeneration <= 0 || s.state.Selected == "") {
		s.mu.Unlock()
		return &AutoResult{Outcome: autoCancelled}, nil
	}
	if m == nil {
		result.Outcome = autoUnmanaged
		result.PinReleased = len(a.overrides) == 0
		if len(a.overrides) > 0 {
			result.Outcome = autoBusy
		}
		s.mu.Unlock()
		return &result, nil
	}
	if m.pending != nil {
		result.Outcome = autoBusy
		s.mu.Unlock()
		return &result, nil
	}
	if !time.Now().Before(deadline) {
		result.Outcome = autoTimeoutWithUntried
		s.mu.Unlock()
		return &result, nil
	}
	if tunFailed {
		m.rejected = s.state.Selected
	} else {
		m.rejected = ""
	}
	ctx, cancel := context.WithDeadline(a.ctx, deadline)
	req := &autoRequest{ctx: ctx, cancel: cancel, done: make(chan struct{}), result: result}
	m.pending = req
	s.autoVersion++
	m.version = s.autoVersion
	req.result.SelectionGeneration = m.version
	if m.passCancel != nil {
		m.passCancel()
	}
	select {
	case m.wake <- struct{}{}:
	default:
	}
	s.mu.Unlock()
	select {
	case <-req.done:
	case <-ctx.Done():
		s.mu.Lock()
		if m.pending == req {
			outcome := autoTimeoutWithUntried
			if a.ctx.Err() != nil || s.auto != m || s.current != a {
				outcome = autoCancelled
			} else if !req.started {
				outcome = autoInterruptedNotRecheck
			}
			s.finishAutoLocked(m, req, outcome, "")
		}
		s.mu.Unlock()
	}
	s.mu.Lock()
	result = req.result
	s.mu.Unlock()
	return &result, nil
}

// StopAutoForSelection rejects a delayed stop belonging to an older pass.
func (s *Session) StopAutoForSelection(epoch, generation, selectionGeneration int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if selectionGeneration <= 0 || s.epoch != epoch || s.state.Engine != generation || s.auto == nil || s.auto.version != selectionGeneration {
		return engine.ErrCancelled
	}
	return s.stopAutoLocked()
}

func (s *Session) StopAuto() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stopAutoLocked()
}

func (s *Session) stopAutoLocked() error {
	if s.profile != nil && s.profile.awg {
		return engine.ErrUnsupported
	}
	m := s.auto
	if m == nil {
		return nil
	}
	s.autoVersion++
	m.version = s.autoVersion
	if m.passCancel != nil {
		m.passCancel()
	}
	if m.cancel != nil {
		m.cancel()
	}
	if m.routeStop != nil {
		m.routeStop()
		m.routeStop = nil
	}
	if m.pending != nil {
		s.finishAutoLocked(m, m.pending, autoCancelled, "")
	}
	// The runtime must own the pin until clearing it is confirmed. On a
	// selector error, stop the whole session; the native lease remains held
	// until Close confirms the runtime is gone.
	if s.state.Selected != "" {
		_, r, e := s.selectorLocked()
		if e == nil {
			e = r.Override(m.balancer, "")
		}
		if e != nil {
			s.closing = true
			s.invalidateLocked(stopping)
			return engine.ErrUnconfirmed
		}
	}
	s.auto = nil
	s.state.Selected = ""
	s.state.AutoStatus = ""
	s.notifyLocked()
	return nil
}
func (s *Session) launchAutoLocked(a *attempt) {
	m := s.auto
	r, ok := a.runtime.(selector)
	if m == nil || !ok {
		return
	}
	if m.attempt != nil && m.attempt != a && m.routeChanged != nil {
		if m.routeStop != nil {
			m.routeStop()
		}
		m.routeChanged, m.routeStop = nil, nil
		if observer, ok := r.(interface {
			ObserveAutoRoute(string, string) (<-chan struct{}, func(), error)
		}); ok {
			m.routeChanged, m.routeStop, _ = observer.ObserveAutoRoute(m.balancer, m.url)
		}
	}
	m.attempt = a
	if m.historyEpoch != s.epoch {
		m.history = make(map[string][]bool)
		m.historyEpoch = s.epoch
	}
	m.rejected = ""
	ctx, cancel := context.WithCancel(a.ctx)
	m.cancel = cancel
	s.state.AutoStatus = "searching"
	s.notifyLocked()
	a.wg.Go(func() { defer cancel(); s.autoLoop(ctx, a, m, r) })
}

// Only this goroutine runs passes. A host signal cancels the current pass
// before it can commit, then waits for that pass to release its native Probe.
func (s *Session) autoLoop(ctx context.Context, a *attempt, m *autoConfig, r selector) {
	var active string
	for ctx.Err() == nil {
		s.mu.Lock()
		if m.routeChanged != nil {
			proof, ok := r.(interface{ AutoRouteAllowed() bool })
			if !ok || !proof.AutoRouteAllowed() {
				if s.state.Selected != "" {
					if err := r.Override(m.balancer, ""); err != nil {
						s.closing = true
						s.invalidateLocked(stopping)
						s.mu.Unlock()
						return
					}
					s.state.Selected, active = "", ""
				}
				s.state.AutoStatus = autoUnmanaged
				if m.pending != nil {
					s.finishAutoLocked(m, m.pending, autoUnmanaged, "")
				}
				s.notifyLocked()
				s.mu.Unlock()
				select {
				case <-ctx.Done():
				case <-m.routeChanged:
				case <-m.wake:
				}
				continue
			}
		}
		req := m.pending
		if req != nil && req.ctx.Err() != nil {
			outcome := autoTimeoutWithUntried
			if ctx.Err() != nil {
				outcome = autoCancelled
			}
			s.finishAutoLocked(m, req, outcome, "")
			req = nil
		}
		s.autoVersion++
		m.version = s.autoVersion
		version := m.version
		if req != nil {
			req.started = true
			req.result.SelectionGeneration = version
		}
		var pass context.Context
		var cancel context.CancelFunc
		if req != nil {
			pass, cancel = context.WithCancel(req.ctx)
		} else {
			pass, cancel = context.WithTimeout(ctx, 18*time.Second)
		}
		m.passCancel = cancel
		rejected := m.rejected
		m.rejected = ""
		s.mu.Unlock()

		tag, outcome := s.autoPass(pass, r, m, active, rejected)
		cancel()
		s.mu.Lock()
		m.passCancel = nil
		if m.routeChanged != nil && !r.(interface{ AutoRouteAllowed() bool }).AutoRouteAllowed() {
			tag, outcome = "", autoUnmanaged
		}
		if s.auto == m && s.current == a && s.state.Status == running && m.version == version && ctx.Err() == nil && tag == "" && s.state.Selected != "" && (outcome == autoExhausted || outcome == autoUnmanaged || outcome == autoTunNotConfirmed || (outcome == autoTimeoutWithUntried && active != "")) {
			// A failed or locally timed-out current may not leave its old pin in place.
			if err := r.Override(m.balancer, ""); err != nil {
				outcome = code(engine.ErrUnconfirmed)
				s.closing = true
				s.invalidateLocked(stopping)
			} else {
				s.state.Selected, active = "", ""
			}
		}
		valid := s.auto == m && s.current == a && s.state.Status == running && m.version == version && ctx.Err() == nil
		if valid && (req == nil || (m.pending == req && req.ctx.Err() == nil)) {
			if tag != "" {
				if tag != s.state.Selected {
					if err := r.Override(m.balancer, tag); err != nil {
						outcome, tag = code(err), ""
					} else {
						s.state.Selected = tag
					}
				}
				if tag != "" {
					active = tag
				}
			}
			if s.state.Status == running {
				s.state.AutoStatus = outcome
				s.notifyLocked()
			}
			if req != nil {
				s.finishAutoLocked(m, req, outcome, tag)
			}
		} else if req != nil && m.pending == req {
			outcome := autoCancelled
			if ctx.Err() == nil && errors.Is(req.ctx.Err(), context.DeadlineExceeded) {
				outcome = autoTimeoutWithUntried
			}
			s.finishAutoLocked(m, req, outcome, "")
		}
		if s.auto != m || s.current != a || ctx.Err() != nil {
			s.mu.Unlock()
			return
		}
		// Never start the next pass while a host signal is queued.
		pending := m.pending != nil
		if !pending {
			select {
			case <-m.wake: // Discard the wake for an expired, already consumed request.
			default:
			}
		}
		s.mu.Unlock()
		if pending {
			continue
		}
		delay := 5 * time.Second
		if outcome == autoSelected {
			delay = 30 * time.Second
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
		case <-m.wake:
		case <-m.routeChanged:
		case <-timer.C:
		}
		timer.Stop()
	}
}

func (s *Session) finishAutoLocked(m *autoConfig, req *autoRequest, outcome, tag string) {
	if m.pending != req {
		return
	}
	req.result.Outcome = outcome
	req.result.SelectedOutbound = tag
	req.result.PinReleased = s.state.Selected == ""
	m.pending = nil
	req.cancel()
	close(req.done)
}

type autoProbeResult struct {
	tag       string
	latency   time.Duration
	err       error
	completed bool
}

func (s *Session) autoPass(ctx context.Context, r selector, m *autoConfig, active, rejected string) (string, string) {
	tags, err := r.ManagedCandidates(m.balancer)
	if route, ok := r.(interface {
		ManagedCandidatesFor(string, string) ([]string, error)
	}); ok && m.routeChanged == nil {
		tags, err = route.ManagedCandidatesFor(m.balancer, m.url)
	}
	if m.routeChanged != nil && !r.(interface{ AutoRouteAllowed() bool }).AutoRouteAllowed() {
		return "", autoUnmanaged
	}
	if err != nil {
		if errors.Is(err, engine.ErrNoCandidate) || errors.Is(err, engine.ErrUnsupported) {
			return "", autoUnmanaged
		}
		return "", code(err)
	}
	if len(tags) < 2 {
		return "", autoUnmanaged
	}
	probe := func(parent context.Context, tag string, results chan<- autoProbeResult) {
		check, cancel := context.WithTimeout(parent, 3*time.Second)
		defer cancel()
		var latency time.Duration
		var err error
		if m.attempt != nil {
			var nativeDone <-chan struct{}
			var retained bool
			latency, err, nativeDone, retained = s.probeSharedOwned(check, m.attempt, r, m.balancer, tag, m.url, m.status, true)
			if check.Err() != nil && !retained {
				<-nativeDone
			} // Do not reuse an AUTO slot until its native request returns.
		} else {
			latency, err = r.Probe(check, tag, m.url, m.status)
		}
		results <- autoProbeResult{tag: tag, latency: latency, err: err, completed: check.Err() == nil && parent.Err() == nil}
	}
	timedOut := false
	if active != "" && active != rejected && slices.Contains(tags, active) {
		result := make(chan autoProbeResult, 1)
		probe(ctx, active, result)
		got := <-result
		if errors.Is(got.err, engine.ErrBusy) {
			return "", autoInterruptedNotRecheck
		}
		if got.completed {
			m.record(got.tag, got.err == nil)
		} else {
			timedOut = true
		}
		if got.err == nil && got.completed {
			return active, autoSelected
		}
	}
	for i := 0; i < len(tags); {
		if ctx.Err() != nil {
			return "", autoTimeoutWithUntried
		}
		free := 2
		if m.attempt != nil {
			s.mu.Lock()
			free -= s.autoNative
			s.mu.Unlock()
		}
		if free == 0 {
			return "", autoInterruptedNotRecheck
		}
		wave, cancel := context.WithTimeout(ctx, 3*time.Second)
		results := make(chan autoProbeResult, 2)
		count := 0
		for i < len(tags) && count < free {
			tag := tags[i]
			i++
			if tag == active || tag == rejected {
				continue
			}
			count++
			go probe(wave, tag, results)
		}
		var winners []autoProbeResult
		for j := 0; j < count; j++ {
			got := <-results // Do not admit another pass while a native Probe owns a slot.
			if errors.Is(got.err, engine.ErrBusy) {
				timedOut = true
				continue
			}
			if got.completed {
				m.record(got.tag, got.err == nil)
				if got.err == nil {
					winners = append(winners, got)
				}
			} else {
				timedOut = true
			}
		}
		cancel()
		if len(winners) > 0 {
			slices.SortFunc(winners, func(a, b autoProbeResult) int {
				ah, bh := m.failures(a.tag), m.failures(b.tag)
				if (ah == 0) != (bh == 0) {
					if ah == 0 {
						return -1
					}
					return 1
				}
				if ah != bh {
					return cmp.Compare(ah, bh)
				}
				if a.latency != b.latency {
					return cmp.Compare(a.latency, b.latency)
				}
				return cmp.Compare(slices.Index(tags, a.tag), slices.Index(tags, b.tag))
			})
			return winners[0].tag, autoSelected
		}
	}
	if ctx.Err() != nil || timedOut {
		return "", autoTimeoutWithUntried
	}
	if rejected != "" {
		return "", autoTunNotConfirmed
	}
	return "", autoExhausted
}

func (m *autoConfig) record(tag string, success bool) {
	h := append(m.history[tag], success)
	if len(h) > 3 {
		h = h[len(h)-3:]
	}
	m.history[tag] = h
}

func (m *autoConfig) failures(tag string) int {
	n := 0
	for _, success := range m.history[tag] {
		if !success {
			n++
		}
	}
	return n
}
