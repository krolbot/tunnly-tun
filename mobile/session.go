// SPDX-License-Identifier: Apache-2.0
package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/krolbot/tunnly-tun/internal/awg"
	sessiondiagnostics "github.com/krolbot/tunnly-tun/internal/diagnostics"
	"github.com/krolbot/tunnly-tun/internal/engine"
	"github.com/krolbot/tunnly-tun/internal/xray"
)

type Profile struct {
	plan    engine.NetworkPlan
	start   func(context.Context, engine.Port, engine.Underlay, int) (engine.Runtime, error)
	awg     bool
	measure measureProfile
}

const defaultAWGMTU = 1280

func Prepare(kind, raw, assets string) (*Profile, error) {
	if len(raw) == 0 || len(raw) > 8<<20 {
		return nil, engine.ErrConfig
	}
	switch kind {
	case "awg":
		p, err := awg.Prepare(raw)
		if err != nil {
			return nil, publicError(err)
		}
		plan := p.Plan()
		return &Profile{plan: plan, awg: true, start: func(c context.Context, t engine.Port, l engine.Underlay, m int) (engine.Runtime, error) {
			r, e := p.Start(c, t, l, m)
			if r == nil {
				return nil, e
			}
			return r, e
		}, measure: func(c context.Context, l engine.Underlay, _, raw string, ip netip.Addr, status int, timeout time.Duration) (time.Duration, error) {
			mtu := plan.MTU
			if mtu == 0 {
				mtu = defaultAWGMTU
			}
			return p.MeasureHTTPS(c, l, mtu, raw, ip, status, timeout)
		}}, nil
	case "xray":
		p, err := xray.Prepare(raw, assets)
		if err != nil {
			return nil, publicError(err)
		}
		return &Profile{plan: p.Plan(), start: func(c context.Context, t engine.Port, l engine.Underlay, m int) (engine.Runtime, error) {
			r, e := p.Start(c, t, l, m)
			if r == nil {
				return nil, e
			}
			return r, e
		}, measure: func(c context.Context, l engine.Underlay, tag, raw string, _ netip.Addr, status int, _ time.Duration) (time.Duration, error) {
			return xray.Measure(c, p, l, raw, status, tag)
		}}, nil
	default:
		return nil, engine.ErrUnsupported
	}
}

func (p *Profile) NetworkPlanJSON() string {
	v := p.plan
	if p.awg && v.MTU == 0 {
		v.MTU = defaultAWGMTU
	}
	for _, s := range []*[]string{&v.Addresses, &v.Routes, &v.DNS, &v.SearchDomains} {
		if *s == nil {
			*s = []string{}
		}
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// Link is an immutable view of one physical network. Resolve must be safe to
// call concurrently and bound its own work; it returns newline-separated IPs.
type Link interface {
	Protect(fd int) bool
	Resolve(host string) string
}

type underlay struct {
	ctx    context.Context
	link   Link
	failed func()
}

func (u underlay) Protect(fd int) error {
	if u.ctx.Err() != nil {
		return engine.ErrNoNetwork
	}
	if !u.link.Protect(fd) {
		u.failed()
		return engine.ErrUnderlay
	}
	if u.ctx.Err() != nil {
		return engine.ErrNoNetwork
	}
	return nil
}

// A foreign synchronous callback cannot be interrupted. Keep its slot until
// it returns, even if the request or the owning session has already ended.
var gatewayLookups = make(chan struct{}, 16)

func (u underlay) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if ctx.Err() != nil || u.ctx.Err() != nil {
		return nil, engine.ErrNoNetwork
	}
	select {
	case gatewayLookups <- struct{}{}:
	default:
		u.failed()
		return nil, engine.ErrUnderlay
	}
	result := make(chan string, 1)
	go func(link Link) {
		defer func() { <-gatewayLookups }()
		if ctx.Err() == nil && u.ctx.Err() == nil {
			result <- link.Resolve(host)
		}
	}(u.link)
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	var raw string
	select {
	case <-ctx.Done():
		return nil, engine.ErrNoNetwork
	case <-u.ctx.Done():
		return nil, engine.ErrNoNetwork
	case <-timer.C:
		u.failed()
		return nil, engine.ErrUnderlay
	case raw = <-result:
	}
	if ctx.Err() != nil || u.ctx.Err() != nil {
		return nil, engine.ErrNoNetwork
	}
	var ips []netip.Addr
	for s := range strings.FieldsSeq(raw) {
		if ip, e := netip.ParseAddr(s); e == nil && ip.Zone() == "" {
			ips = append(ips, ip.Unmap())
		}
	}
	if len(ips) == 0 {
		u.failed()
		return nil, engine.ErrUnderlay
	}
	return ips, nil
}

var owner struct {
	sync.Mutex
	active bool
}

type attempt struct {
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	runtime   engine.Runtime
	packets   atomic.Pointer[packetCapture]
	overrides map[string]struct{} // guarded by Session.mu
}
type phase string

const (
	starting   phase = "starting"
	running    phase = "running"
	recovering phase = "recovering"
	offline    phase = "offline"
	stopping   phase = "stopping"
	stopped    phase = "stopped"
	failed     phase = "failed"
)

type sessionState struct {
	Status     phase           `json:"status"`
	Error      string          `json:"error,omitempty"`
	Epoch      int64           `json:"networkEpoch"`
	Engine     int64           `json:"engineGeneration"`
	Selected   string          `json:"selectedOutbound,omitempty"`
	AutoStatus string          `json:"autoStatus,omitempty"`
	Replacing  bool            `json:"replacingProfile"`
	Traffic    trafficSnapshot `json:"traffic"`
}
type Session struct {
	mu          sync.Mutex
	profile     *Profile
	mtu         int
	open        func() (engine.Port, error)
	release     func()
	epoch       int64
	link        Link
	current     *attempt
	closing     bool
	signal      chan struct{}
	changed     chan struct{}
	done        chan struct{}
	state       sessionState
	auto        *autoConfig
	autoVersion int64
	manual      bool
	autoNative  int // physical AUTO requests, including cancelled requests still inside Probe
	probes      map[probeKey]*sharedProbe
	replacement *replacement
	traffic     *packetTraffic
	diagnostics *Diagnostics
}

// Start accepts a nil link to wait offline for the first physical network.
func Start(p *Profile, pipe *PacketPipe, link Link) (*Session, error) {
	if pipe == nil {
		return nil, engine.ErrConfig
	}
	return start(p, pipe.mtu, link, pipe.open, func() {}, pipe.claim)
}

func start(p *Profile, mtu int, link Link, open func() (engine.Port, error), release func(), claim func() bool) (*Session, error) {
	if p == nil || mtu < 576 || mtu > 65535 || (p.awg && p.plan.MTU != 0 && p.plan.MTU != mtu) {
		release()
		return nil, engine.ErrConfig
	}
	s := &Session{profile: p, mtu: mtu, link: link, open: open, release: release, changed: make(chan struct{}), signal: make(chan struct{}, 1), done: make(chan struct{}), state: sessionState{Status: starting}}
	s.diagnostics = newDiagnostics(s)
	s.diagnostics.journal.Record(0, 0, "session", "info", "lifecycle", "started")
	if link == nil {
		s.state.Status, s.state.Error = offline, code(engine.ErrNoNetwork)
	}
	owner.Lock()
	if owner.active || !claim() {
		owner.Unlock()
		release()
		return nil, engine.ErrBusy
	}
	owner.active = true
	owner.Unlock()
	go s.run()
	return s, nil
}

func (s *Session) State() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.state
	v.Replacing = s.replacement != nil
	if s.traffic != nil {
		v.Traffic = s.traffic.snapshot()
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// Diagnostics returns the session's immutable diagnostics handle. It remains
// valid after Stop so retained events and packet capture can be read.
func (s *Session) Diagnostics() *Diagnostics { return s.diagnostics }

// UpdateNetwork invalidates the old route immediately; observe asynchronous recovery in State.
func (s *Session) UpdateNetwork(epoch int64, link Link) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return engine.ErrStopped
	}
	if epoch < s.epoch {
		return engine.ErrNoNetwork
	}
	if epoch == s.epoch {
		return nil
	}
	s.epoch, s.link = epoch, link
	s.invalidateLocked(recovering)
	return nil
}
func (s *Session) Stop(timeoutMs int) error {
	if timeoutMs <= 0 || timeoutMs > 120000 {
		return engine.ErrConfig
	}
	s.mu.Lock()
	if !s.closing {
		s.closing = true
		s.link = nil
		s.invalidateLocked(stopping)
	}
	s.mu.Unlock()
	timer := time.NewTimer(time.Duration(timeoutMs) * time.Millisecond)
	defer timer.Stop()
	select {
	case <-s.done:
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.state.Status != stopped {
			return engine.ErrUnconfirmed
		}
		return nil
	case <-timer.C:
		return engine.ErrUnconfirmed
	}
}
func (s *Session) invalidateLocked(status phase) {
	if s.current != nil {
		s.current.cancel()
	}
	s.state.Status = status
	s.state.Error = ""
	s.state.Epoch = s.epoch
	s.state.Selected = ""
	s.state.AutoStatus = ""
	s.recordStateLocked(status, nil)
	select {
	case s.signal <- struct{}{}:
	default:
	}
	s.notifyLocked()
}
func (s *Session) notifyLocked() { close(s.changed); s.changed = make(chan struct{}) }
func (s *Session) publishLocked(status phase, err error) {
	s.state.Status = status
	s.state.Error = code(err)
	s.recordStateLocked(status, err)
	s.notifyLocked()
}
func (s *Session) recordStateLocked(status phase, err error) {
	if s.diagnostics == nil {
		return
	}
	message := string(status)
	level := "info"
	if status == stopping {
		message = "cancel requested"
	}
	if value := code(err); value != "" {
		message += ": " + value
		level = "warning"
	}
	if status == failed {
		level = "error"
	}
	s.diagnostics.journal.Record(s.state.Engine, s.epoch, "session", level, "lifecycle", message)
}

func (s *Session) run() {
	// Retire our handles even on a failed shutdown, but never admit another
	// engine unless the first one confirmed that it released its globals.
	confirmed := false
	defer func() {
		s.release()
		s.mu.Lock()
		defer s.mu.Unlock()
		s.profile, s.link, s.open, s.release, s.auto = nil, nil, nil, nil, nil
		if confirmed {
			owner.Lock()
			defer owner.Unlock()
			owner.active = false
			s.publishLocked(stopped, nil)
			s.finishReplacementLocked(replaceCancelled, engine.ErrCancelled)
		}
		close(s.done)
	}()
	const maxStartRetries = 3
	var retryEpoch int64
	retries := 0
	for {
		s.mu.Lock()
		if s.closing {
			s.mu.Unlock()
			confirmed = true
			return
		}
		select {
		case <-s.signal:
		default:
		}
		epoch, link := s.epoch, s.link
		if epoch != retryEpoch {
			retryEpoch, retries = epoch, 0
		}
		if link == nil {
			s.publishLocked(offline, engine.ErrNoNetwork)
			s.mu.Unlock()
			<-s.signal
			continue
		}
		transaction := s.replacement
		profile := s.profile
		tryingCandidate := transaction != nil && transaction.candidateError == ""
		if tryingCandidate {
			profile = transaction.profile
		}
		s.state.Engine++
		generation := s.state.Engine
		base, cancel := context.WithCancel(context.Background())
		engineName := "xray"
		if profile.awg {
			engineName = "awg"
		}
		ctx := sessiondiagnostics.WithEmitter(base, &s.diagnostics.journal, generation, epoch, engineName)
		a := &attempt{ctx: ctx, cancel: cancel}
		s.current = a
		traffic := &packetTraffic{}
		s.traffic = traffic
		s.publishLocked(starting, nil)
		s.mu.Unlock()
		rawPort, err := s.open()
		var port *attemptPort
		if err == nil {
			port = &attemptPort{Port: rawPort, failed: make(chan struct{}), traffic: traffic, ctx: ctx, attempt: a,
				ready: make(chan struct{}), closed: make(chan struct{}),
			}
			if pp, ok := rawPort.(*packetPort); ok {
				s.mu.Lock()
				traffic.queueDrops = pp.queueDrops
				s.mu.Unlock()
			}
			a.runtime, err = profile.start(ctx, port, underlay{ctx, link, func() {
				s.mu.Lock()
				if s.current == a && a.ctx.Err() == nil {
					s.state.Error = code(engine.ErrUnderlay)
					s.notifyLocked()
				}
				s.mu.Unlock()
			}}, s.mtu)
		}
		if err == nil && port != nil {
			select {
			case <-port.failed:
				err = engine.ErrPacketIO
			default:
			}
		}
		s.mu.Lock()
		live := !s.closing && s.epoch == epoch && ctx.Err() == nil
		if live && err == nil && a.runtime != nil {
			close(port.ready)
			s.publishLocked(running, nil)
			if transaction != nil {
				if tryingCandidate {
					s.profile, s.auto = profile, nil
					s.finishReplacementLocked(committed, nil)
				} else {
					s.finishReplacementLocked(rolledBack, nil)
				}
				transaction = nil
			}
			retries = 0
			s.launchAutoLocked(a)
		}
		if live && err == nil && a.runtime == nil {
			err = engine.ErrStart
		}
		s.mu.Unlock()
		if live && err == nil {
			select {
			case <-ctx.Done():
			case <-port.failed:
				err = engine.ErrPacketIO
			}
		}
		cancel()
		var cleanup error
		if port != nil {
			cleanup = port.Close()
		}
		a.wg.Wait()
		if a.runtime != nil {
			cleanup = errors.Join(cleanup, a.runtime.Close())
		}
		s.mu.Lock()
		s.current = nil
		if s.diagnostics.flowGeneration == generation && s.diagnostics.flow != nil {
			s.diagnostics.flow.Close()
		}
		if cleanup != nil || errors.Is(err, engine.ErrUnconfirmed) {
			s.closing = true
			s.publishLocked(failed, engine.ErrUnconfirmed)
			if tryingCandidate && s.replacement != nil && s.replacement == transaction {
				s.replacement.candidateError = code(err)
			}
			s.finishReplacementLocked(stopUnconfirmed, engine.ErrUnconfirmed)
			s.mu.Unlock()
			return
		}
		if s.closing || s.epoch != epoch || transaction != s.replacement {
			s.mu.Unlock()
			continue
		}
		if transaction != nil && tryingCandidate {
			transaction.candidateError = code(err)
			retries = 0
			s.publishLocked(recovering, err)
			s.mu.Unlock()
			continue
		}
		if retries < maxStartRetries && (errors.Is(err, engine.ErrUnderlay) || errors.Is(err, engine.ErrStart)) {
			delay := (500 * time.Millisecond) << retries
			retries++
			s.publishLocked(recovering, err)
			s.mu.Unlock()
			timer := time.NewTimer(delay)
			select {
			case <-timer.C:
			case <-s.signal:
			}
			timer.Stop()
			continue
		}
		s.publishLocked(failed, err)
		s.finishReplacementLocked(rollbackFailed, err)
		s.mu.Unlock()
		<-s.signal
	}
}

func code(err error) string {
	if e := publicError(err); e != nil {
		return e.Error()
	}
	return ""
}

func publicError(err error) error {
	if err == nil {
		return nil
	}
	for _, e := range []error{engine.ErrConfig, engine.ErrStart, engine.ErrPacketIO, engine.ErrUnsupported, engine.ErrUnderlay, engine.ErrBusy, engine.ErrStopped, engine.ErrUnconfirmed, engine.ErrNoNetwork, engine.ErrTimeout, engine.ErrCancelled, engine.ErrProbe, engine.ErrNoCandidate, engine.ErrPlanChange} {
		if errors.Is(err, e) {
			return e
		}
	}
	return engine.ErrStart
}
