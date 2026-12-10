// SPDX-License-Identifier: Apache-2.0

// Package flowtrace keeps opt-in, in-process Xray flow observations.
package flowtrace

import (
	"context"
	"sync"
	"time"
)

// State describes a logical flow's current terminal or active state.
type State string

const (
	StateOpen      State = "open"
	StateClosed    State = "closed"
	StateCancelled State = "cancelled"
)

// Flow contains only metadata observed at the Xray packet and routing boundaries.
type Flow struct {
	ID                  uint64
	Network             string
	Source              string
	OriginalDestination string
	Target              string
	RouteTarget         string
	Outbound            string
	Uplink              int64
	Downlink            int64
	StartedAt           time.Time
	RoutedAt            time.Time
	ClosedAt            time.Time
	State               State
}

// Open describes the tuple known before Xray dispatches a flow.
type Open struct {
	Network             string
	Source              string
	OriginalDestination string
}

// Capture is one bounded, local observation generation. It never exports data.
type Capture struct {
	mu     sync.Mutex
	limit  int
	closed bool
	next   uint64
	order  []uint64
	flows  map[uint64]*flow
	lost   int64
}

type flow struct {
	Flow
	active    bool
	cancelled bool
	cancel    context.CancelFunc
}

// Handle updates one flow while Xray owns it.
type Handle struct {
	capture *Capture
	id      uint64
}

// New creates a capture retaining at most limit active or completed flows.
func New(limit int) *Capture {
	return &Capture{limit: limit, flows: make(map[uint64]*flow)}
}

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
	c.next++
	f := &flow{Flow: Flow{
		ID:                  c.next,
		Network:             tuple.Network,
		Source:              tuple.Source,
		OriginalDestination: tuple.OriginalDestination,
		StartedAt:           time.Now(),
		State:               StateOpen,
	}, active: true, cancel: cancel}
	c.flows[f.ID] = f
	c.order = append(c.order, f.ID)
	return &Handle{capture: c, id: f.ID}
}

func (c *Capture) evictClosed() bool {
	for i, id := range c.order {
		if f := c.flows[id]; f != nil && !f.active {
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

func (c *Capture) SnapshotWithLoss() ([]Flow, int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	result := make([]Flow, 0, len(c.order))
	for _, id := range c.order {
		if f := c.flows[id]; f != nil {
			result = append(result, f.Flow)
		}
	}
	return result, c.lost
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
	}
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
	} else {
		f.Downlink += n
	}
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
	if f.cancelled {
		f.State = StateCancelled
	} else {
		f.State = StateClosed
	}
}
