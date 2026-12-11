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

type autoConfig struct {
	balancer, url string
	status        int
	cancel        context.CancelFunc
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
	s.auto = &autoConfig{balancer: balancer, url: raw, status: status}
	s.launchAutoLocked(a)
	return nil
}
func (s *Session) StopAuto() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.profile != nil && s.profile.awg {
		return engine.ErrUnsupported
	}
	m := s.auto
	if m == nil {
		return nil
	}
	if m.cancel != nil {
		m.cancel()
	}
	s.auto = nil
	if _, r, e := s.selectorLocked(); e == nil {
		if e = r.Override(m.balancer, ""); e != nil {
			return publicError(e)
		}
	}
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
func (s *Session) autoLoop(ctx context.Context, a *attempt, m *autoConfig, r selector) {
	tags, e := r.Candidates(m.balancer)
	if e != nil || len(tags) < 2 {
		s.autoUpdate(a, m, ctx, "", engine.ErrNoCandidate)
		return
	}
	var active string
	pos := 0
	check := func(parent context.Context, tag string) bool {
		c, done := context.WithTimeout(parent, 3*time.Second)
		defer done()
		_, e := r.Probe(c, tag, m.url, m.status)
		return e == nil && c.Err() == nil
	}
	for ctx.Err() == nil {
		if active != "" && (check(ctx, active) || (ctx.Err() == nil && check(ctx, active))) {
			if !s.autoUpdate(a, m, ctx, active, nil) || !pause(ctx, 30*time.Second) {
				return
			}
			continue
		}
		window, end := context.WithTimeout(ctx, 12*time.Second)
		found := ""
		for n := 0; n < len(tags) && window.Err() == nil; n++ {
			tag := tags[pos]
			pos = (pos + 1) % len(tags)
			if tag == active {
				continue
			}
			if check(window, tag) {
				found = tag
				break
			}
		}
		end()
		if !s.autoUpdate(a, m, ctx, found, engine.ErrNoCandidate) {
			return
		}
		delay := 5 * time.Second
		if found != "" {
			active = found
			delay = 30 * time.Second
		}
		if !pause(ctx, delay) {
			return
		}
	}
}
func (s *Session) autoUpdate(a *attempt, m *autoConfig, ctx context.Context, tag string, miss error) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current != a || s.auto != m || ctx.Err() != nil || s.state.Status != running {
		return false
	}
	if tag != "" {
		if tag != s.state.Selected {
			if err := a.runtime.(selector).Override(m.balancer, tag); err != nil {
				s.state.AutoStatus = code(err)
				s.notifyLocked()
				return false
			}
		}
		s.state.Selected = tag
		s.state.AutoStatus = "healthy"
	} else {
		s.state.AutoStatus = code(miss)
	}
	s.notifyLocked()
	return true
}
func pause(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
