// SPDX-License-Identifier: Apache-2.0
package mobile

import (
	"encoding/json"
	"slices"
	"time"

	"github.com/krolbot/tunnly-tun/internal/engine"
)

// Replacement represents one accepted profile change. A wait deadline does not cancel it.
type Replacement struct {
	done   chan struct{}
	result ReplacementResult
}

type replacementOutcome string

const (
	committed        replacementOutcome = "committed"
	rolledBack       replacementOutcome = "rolledBack"
	rollbackFailed   replacementOutcome = "rollbackFailed"
	replaceCancelled replacementOutcome = "cancelled"
	stopUnconfirmed  replacementOutcome = "stopUnconfirmed"
)

type ReplacementResult struct {
	Outcome          string
	CandidateError   string
	ErrorCode        string
	NetworkEpoch     int64
	EngineGeneration int64
}

func (r *Replacement) AwaitResult(timeoutMs int) (*ReplacementResult, error) {
	if timeoutMs <= 0 || timeoutMs > 120000 {
		return nil, engine.ErrConfig
	}
	timer := time.NewTimer(time.Duration(timeoutMs) * time.Millisecond)
	defer timer.Stop()
	select {
	case <-r.done:
		v := r.result
		return &v, nil
	case <-timer.C:
		return nil, engine.ErrTimeout
	}
}

type replacement struct {
	profile *Profile
	ticket  *Replacement
	// Nonempty once the candidate has failed after confirmed cleanup.
	candidateError string
}

// ReplaceProfile starts a profile change without changing the host's network settings.
// The host supplies the exact current and proposed effective plans, including MTU.
func (s *Session) ReplaceProfile(p *Profile, installed, desired string) (*Replacement, error) {
	var current, next engine.NetworkPlan
	if p == nil || !decodePlan(installed, &current) || !decodePlan(desired, &next) {
		return nil, engine.ErrConfig
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return nil, engine.ErrStopped
	}
	if s.replacement != nil {
		return nil, engine.ErrBusy
	}
	if s.state.Status != running || s.current == nil || s.current.ctx.Err() != nil {
		return nil, engine.ErrNoNetwork
	}
	if !samePlan(current, next) || current.MTU != s.mtu ||
		!fitsPlan(s.profile, current) || !fitsPlan(p, next) {
		return nil, engine.ErrPlanChange
	}
	ticket := &Replacement{done: make(chan struct{})}
	s.replacement = &replacement{profile: p, ticket: ticket}
	s.invalidateLocked(recovering)
	return ticket, nil
}

func decodePlan(raw string, plan *engine.NetworkPlan) bool {
	return len(raw) <= 64<<10 && json.Unmarshal([]byte(raw), plan) == nil && plan.MTU >= 576 && plan.MTU <= 65535
}

func samePlan(a, b engine.NetworkPlan) bool {
	return a.MTU == b.MTU && slices.Equal(a.Addresses, b.Addresses) && slices.Equal(a.Routes, b.Routes) &&
		slices.Equal(a.DNS, b.DNS) && slices.Equal(a.SearchDomains, b.SearchDomains)
}

func fitsPlan(p *Profile, current engine.NetworkPlan) bool {
	if !p.awg {
		return true
	}
	plan := p.plan
	if plan.MTU == 0 {
		plan.MTU = current.MTU
	}
	return samePlan(plan, current)
}

func (s *Session) finishReplacementLocked(outcome replacementOutcome, err error) {
	r := s.replacement
	if r == nil {
		return
	}
	s.replacement = nil
	r.ticket.result = ReplacementResult{string(outcome), r.candidateError, code(err), s.epoch, s.state.Engine}
	close(r.ticket.done)
}
