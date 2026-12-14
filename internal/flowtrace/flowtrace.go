// SPDX-License-Identifier: Apache-2.0

// Package flowtrace keeps opt-in, in-process Xray flow observations.
package flowtrace

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// State describes a logical flow's current terminal or active state.
type State string

const (
	StateOpen      State = "open"
	StateClosed    State = "closed"
	StateCancelled State = "cancelled"
)

// RuleStatus states whether an Xray route rule was observable for this flow.
type RuleStatus string

const (
	// RuleUnavailable is used when the configured Xray dispatcher exposes no
	// rule observation seam. An outbound tag is not a rule identity.
	RuleUnavailable RuleStatus = "unavailable"
	RuleObserved    RuleStatus = "observed"
)

// FailureClass is a stable, non-sensitive category for an observed failure.
type FailureClass string

const (
	FailureTimeout     FailureClass = "timeout"
	FailureDNS         FailureClass = "dns"
	FailureRefused     FailureClass = "refused"
	FailureReset       FailureClass = "reset"
	FailureUnreachable FailureClass = "unreachable"
	FailureIO          FailureClass = "io"
	FailureOther       FailureClass = "other"
)

// FailureStage identifies the public Xray boundary that reported a failure.
type FailureStage string

const (
	FailureDispatch        FailureStage = "dispatch"
	FailureRouting         FailureStage = "routing"
	FailureOutboundProcess FailureStage = "outbound_process"
)

// Flow contains only metadata observed at the Xray packet and routing boundaries.
type Flow struct {
	ID                  uint64
	OwnerUID            *int `json:",omitempty"`
	Network             string
	Source              string
	OriginalDestination string
	Target              string
	RouteTarget         string
	Outbound            string
	RouteRuleTag        string
	RouteRuleStatus     RuleStatus
	Uplink              int64
	Downlink            int64
	StartedAt           time.Time
	FirstUplinkAt       time.Time
	FirstDownlinkAt     time.Time
	RoutedAt            time.Time
	ClosedAt            time.Time
	ErrorClass          FailureClass
	ErrorStage          FailureStage
	DNSExchanges        []DNSExchange
	DNSDropped          int64
	State               State
}

// Open describes the tuple known before Xray dispatches a flow.
type Open struct {
	StartedAt           time.Time
	OwnerUID            *int
	Network             string
	Source              string
	OriginalDestination string
	// DNS enables bounded parsing only for an original TCP/UDP port-53 flow.
	DNS bool
}

// OwnerResolver looks up a numeric socket tuple before dispatch. Negative means unknown.
type OwnerResolver func(network string, local []byte, localPort int, remote []byte, remotePort int) int

// Capture is one bounded, local observation generation. It never exports data.
type Capture struct {
	ResolveOwner OwnerResolver
	mu           sync.Mutex
	limit        int
	closed       bool
	ids          *atomic.Uint64
	order        []uint64
	flows        map[uint64]*flow
	lost         int64
	dnsTracked   int
}

type flow struct {
	Flow
	active     bool
	cancelled  bool
	cancel     context.CancelFunc
	dns        *dnsFlow
	dnsTracked bool
}

// Handle updates one flow while Xray owns it.
type Handle struct {
	capture *Capture
	id      uint64
}

// New creates a capture retaining at most limit active or completed flows.
func New(limit int) *Capture {
	return NewWithIDs(limit, new(atomic.Uint64), nil)
}

// NewWithIDs shares a sequence across captures in the same engine generation.
func NewWithIDs(limit int, ids *atomic.Uint64, resolve OwnerResolver) *Capture {
	return &Capture{ResolveOwner: resolve, limit: limit, ids: ids, flows: make(map[uint64]*flow)}
}

func (h *Handle) ID() uint64 { return h.id }

// Active reports whether the capture can accept new flows.
func (c *Capture) Active() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.closed
}

// Open starts a flow. It returns nil when the bounded capture cannot retain it.
func (c *Capture) Open(tuple Open, cancel context.CancelFunc) *Handle {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.limit < 1 {
		return nil
	}
	for len(c.flows) >= c.limit {
		c.lost++
		if !c.evictClosed() {
			return nil
		}
	}
	if tuple.StartedAt.IsZero() {
		tuple.StartedAt = time.Now()
	}
	f := &flow{Flow: Flow{
		ID:                  c.ids.Add(1),
		OwnerUID:            tuple.OwnerUID,
		Network:             tuple.Network,
		Source:              tuple.Source,
		OriginalDestination: tuple.OriginalDestination,
		StartedAt:           tuple.StartedAt,
		RouteRuleStatus:     RuleUnavailable,
		State:               StateOpen,
	}, active: true, cancel: cancel}
	if tuple.DNS && (tuple.Network == "tcp" || tuple.Network == "udp") {
		// Bound aggregate DNS metadata and TCP framing buffers independently of
		// the flow limit. Other flows keep ordinary timing and byte counters.
		if c.dnsTracked < 64 {
			f.dns = newDNSFlow(tuple.Network)
			f.dnsTracked = true
			c.dnsTracked++
		} else {
			f.DNSDropped = 1
		}
	}
	c.flows[f.ID] = f
	c.order = append(c.order, f.ID)
	return &Handle{capture: c, id: f.ID}
}

func (c *Capture) evictClosed() bool {
	for i, id := range c.order {
		if f := c.flows[id]; f != nil && !f.active {
			if f.dnsTracked {
				c.dnsTracked--
			}
			delete(c.flows, id)
			copy(c.order[i:], c.order[i+1:])
			c.order = c.order[:len(c.order)-1]
			return true
		}
	}
	return false
}

// Snapshot returns flows in creation order.
func (c *Capture) Snapshot() []Flow {
	result, _ := c.SnapshotWithLoss()
	return result
}

// SnapshotWithLoss returns a stable copy of retained flow metadata and loss count.
func (c *Capture) SnapshotWithLoss() ([]Flow, int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	result := make([]Flow, 0, len(c.order))
	for _, id := range c.order {
		if f := c.flows[id]; f != nil {
			if f.dns != nil {
				f.DNSExchanges, f.DNSDropped = f.dns.snapshot()
			}
			result = append(result, cloneFlow(f.Flow))
		}
	}
	return result, c.lost
}

func cloneFlow(value Flow) Flow {
	if value.OwnerUID != nil {
		uid := *value.OwnerUID
		value.OwnerUID = &uid
	}
	value.DNSExchanges = append([]DNSExchange(nil), value.DNSExchanges...)
	for i := range value.DNSExchanges {
		value.DNSExchanges[i].Answers = append([]DNSAnswer(nil), value.DNSExchanges[i].Answers...)
	}
	return value
}

// CloseFlow cancels one active flow. Its final record remains in the capture.
func (c *Capture) CloseFlow(id uint64) bool {
	c.mu.Lock()
	f := c.flows[id]
	if c.closed || f == nil || !f.active || f.cancelled {
		c.mu.Unlock()
		return false
	}
	f.cancelled = true
	cancel := f.cancel
	c.mu.Unlock()
	cancel()
	return true
}

// Close freezes observation without interrupting existing traffic.
func (c *Capture) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	for _, f := range c.flows {
		f.cancel = nil
		if f.active && f.dns != nil {
			f.DNSExchanges, f.DNSDropped = f.dns.snapshot()
			f.dns.finish()
			f.dns = nil
		}
	}
}

// Discard releases a superseded capture even if live flow wrappers still hold it.
func (c *Capture) Discard() {
	c.Close()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.flows, c.order = nil, nil
}

// Route records Xray's final routing metadata after dispatch returns.
func (h *Handle) Route(outbound, target, routeTarget string) {
	h.capture.mu.Lock()
	defer h.capture.mu.Unlock()
	f := h.capture.flows[h.id]
	if h.capture.closed || f == nil || !f.active {
		return
	}
	f.Outbound, f.Target, f.RouteTarget = outbound, target, routeTarget
	if outbound != "" {
		f.RoutedAt = time.Now()
	}
}

// Rule records a rule tag only when an Xray router observation supplied it.
func (h *Handle) Rule(tag string) bool {
	if tag == "" || len(tag) > 128 {
		return false
	}
	h.capture.mu.Lock()
	defer h.capture.mu.Unlock()
	f := h.capture.flows[h.id]
	if h.capture.closed || f == nil || !f.active {
		return false
	}
	f.RouteRuleTag, f.RouteRuleStatus = tag, RuleObserved
	return true
}

// Failure records the first typed failure from a public Xray observation.
func (h *Handle) Failure(stage FailureStage, class FailureClass) {
	if stage == "" || class == "" {
		return
	}
	h.capture.mu.Lock()
	defer h.capture.mu.Unlock()
	f := h.capture.flows[h.id]
	if h.capture.closed || f == nil || !f.active || f.ErrorStage != "" {
		return
	}
	f.ErrorStage, f.ErrorClass = stage, class
}

// AddUplink records bytes read from the packet-side connection.
func (h *Handle) AddUplink(n int64) { h.add(n, true) }

// AddDownlink records bytes written to the packet-side connection.
func (h *Handle) AddDownlink(n int64) { h.add(n, false) }

func (h *Handle) add(n int64, uplink bool) {
	if n < 1 {
		return
	}
	h.capture.mu.Lock()
	defer h.capture.mu.Unlock()
	f := h.capture.flows[h.id]
	if h.capture.closed || f == nil || !f.active {
		return
	}
	if uplink {
		f.Uplink += n
		if f.FirstUplinkAt.IsZero() {
			f.FirstUplinkAt = time.Now()
		}
	} else {
		f.Downlink += n
		if f.FirstDownlinkAt.IsZero() {
			f.FirstDownlinkAt = time.Now()
		}
	}
}

// DNSActive reports whether this flow supports bounded port-53 DNS parsing.
func (h *Handle) DNSActive() bool {
	h.capture.mu.Lock()
	defer h.capture.mu.Unlock()
	f := h.capture.flows[h.id]
	return !h.capture.closed && f != nil && f.active && f.dns != nil
}

// ObserveDNS retains bounded DNS evidence from this flow only. Call it only
// after bytes have passed the observed packet boundary.
func (h *Handle) ObserveDNS(data []byte, uplink bool) {
	if len(data) == 0 {
		return
	}
	h.capture.mu.Lock()
	defer h.capture.mu.Unlock()
	f := h.capture.flows[h.id]
	if h.capture.closed || f == nil || !f.active || f.dns == nil {
		return
	}
	f.dns.observe(data, uplink)
	f.DNSExchanges, f.DNSDropped = f.dns.snapshot()
}

// DropDNS records a bounded parser drop after bytes were too large to retain.
func (h *Handle) DropDNS() {
	h.capture.mu.Lock()
	defer h.capture.mu.Unlock()
	f := h.capture.flows[h.id]
	if h.capture.closed || f == nil || !f.active || f.dns == nil {
		return
	}
	f.dns.drop()
	f.DNSExchanges, f.DNSDropped = f.dns.snapshot()
}

// Finish closes the flow record after Xray returns from dispatch.
func (h *Handle) Finish() {
	h.capture.mu.Lock()
	defer h.capture.mu.Unlock()
	f := h.capture.flows[h.id]
	if h.capture.closed || f == nil || !f.active {
		return
	}
	f.active = false
	f.cancel = nil
	f.ClosedAt = time.Now()
	if f.dns != nil {
		f.dns.finish()
		f.DNSExchanges, f.DNSDropped = f.dns.snapshot()
	}
	if f.cancelled {
		f.State = StateCancelled
		f.ErrorClass, f.ErrorStage = "", ""
	} else {
		f.State = StateClosed
	}
}
