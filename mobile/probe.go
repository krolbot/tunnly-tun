// SPDX-License-Identifier: Apache-2.0
package mobile

import (
	"context"
	"errors"
	"net/url"
	"time"

	"github.com/krolbot/tunnly-tun/internal/engine"
)

type selector interface {
	Candidates(string) ([]string, error)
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
		defer func() { cancel(); s.mu.Lock(); s.manual = false; s.mu.Unlock(); close(p.done) }()
		d, err := r.Probe(ctx, tag, raw, status)
		s.mu.Lock()
		defer s.mu.Unlock()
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
	status        int
	cancel        context.CancelFunc
	wake          chan struct{}
	passCancel    context.CancelFunc // guarded by Session.mu
	version       int64              // fences a pass before its Probe returns
	pending       *autoRequest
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
	if balancer == "" || !validProbe(raw, status) {
		return engine.ErrConfig
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, r, e := s.selectorLocked()
	if e != nil {
		return e
	}
	tags, e := r.Candidates(balancer)
	if e != nil {
		return publicError(e)
	}
	if len(tags) < 2 {
		return engine.ErrConfig
	}
	if s.auto != nil || len(a.overrides) > 0 {
		return engine.ErrBusy
	}
	s.auto = &autoConfig{balancer: balancer, url: raw, status: status, wake: make(chan struct{}, 1)}
	s.launchAutoLocked(a)
	return nil
}

// SignalAuto reports a failed host TUN check to the existing StartAuto loop.
// remainingMs is the host's monotonic remaining recovery budget, not a new
// deadline. The host retains 12s for two HEADs and 2s for a safe reserve start.
// This call blocks off the UI thread for at most min(6s, remainingMs-14s).
func (s *Session) SignalAuto(epoch int64, remainingMs int) (*AutoResult, error) {
	if remainingMs <= 0 || remainingMs > 120000 || epoch < 0 {
		return nil, engine.ErrConfig
	}
	received := time.Now()
	budget := time.Duration(remainingMs)*time.Millisecond - 14*time.Second
	if budget > 6*time.Second {
		budget = 6 * time.Second
	}
	s.mu.Lock()
	if s.closing || s.current == nil || s.state.Status != running || s.current.ctx.Err() != nil || epoch != s.epoch {
		s.mu.Unlock()
		return &AutoResult{Outcome: autoCancelled}, nil
	}
	a := s.current
	result := AutoResult{NetworkEpoch: epoch, EngineGeneration: s.state.Engine, PinReleased: s.state.Selected == ""}
	m := s.auto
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
	if budget <= 0 || !time.Now().Before(received.Add(budget)) {
		result.Outcome = autoTimeoutWithUntried
		s.mu.Unlock()
		return &result, nil
	}
	ctx, cancel := context.WithDeadline(a.ctx, received.Add(budget))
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
	pos := 0
	for ctx.Err() == nil {
		s.mu.Lock()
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
		parent := ctx
		if req != nil {
			parent = req.ctx
		}
		window := 18 * time.Second
		if req != nil {
			window = 6 * time.Second
		}
		pass, cancel := context.WithTimeout(parent, window)
		m.passCancel = cancel
		s.mu.Unlock()

		tag, outcome := s.autoPass(pass, r, m, active, req != nil, &pos)
		cancel()
		s.mu.Lock()
		m.passCancel = nil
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
			} else if outcome == autoExhausted && s.state.Selected != "" {
				// An exhausted pass must not retain an unverified old pin.
				if err := r.Override(m.balancer, ""); err != nil {
					outcome = code(engine.ErrUnconfirmed)
					s.closing = true
					s.invalidateLocked(stopping)
				} else {
					s.state.Selected, active = "", ""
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

func (s *Session) autoPass(ctx context.Context, r selector, m *autoConfig, active string, urgent bool, pos *int) (string, string) {
	tags, err := r.Candidates(m.balancer)
	if err != nil {
		return "", code(err)
	}
	if len(tags) < 2 {
		return "", autoUnmanaged
	}
	check := func(parent context.Context, tag string) bool {
		c, cancel := context.WithTimeout(parent, 3*time.Second)
		defer cancel()
		_, err := r.Probe(c, tag, m.url, m.status)
		return err == nil && c.Err() == nil
	}
	if active != "" && !urgent {
		if check(ctx, active) || (ctx.Err() == nil && check(ctx, active)) {
			return active, autoSelected
		}
	}
	search := ctx
	// shortcut: urgent probes are sequential until bounded waves land in 2.2.
	if !urgent {
		var cancel context.CancelFunc
		search, cancel = context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
	}
	for range tags {
		if search.Err() != nil {
			return "", autoTimeoutWithUntried
		}
		tag := tags[*pos%len(tags)]
		*pos = (*pos + 1) % len(tags)
		if tag == active {
			continue
		}
		if check(search, tag) {
			return tag, autoSelected
		}
	}
	if search.Err() != nil || (urgent && active != "") {
		return "", autoTimeoutWithUntried
	}
	return "", autoExhausted
}
