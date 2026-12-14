// SPDX-License-Identifier: Apache-2.0
package mobile

import (
	"encoding/json"

	internaldiagnostics "github.com/krolbot/tunnly-tun/internal/diagnostics"
	"github.com/krolbot/tunnly-tun/internal/engine"
	"github.com/krolbot/tunnly-tun/internal/flowtrace"
)

// Diagnostics owns the session's bounded in-memory logs, flow trace and packet capture.
type Diagnostics struct {
	session *Session
	journal internaldiagnostics.Journal

	// All fields below are protected by session.mu.
	packet         *packetCapture
	flow           *flowtrace.Capture
	flowGeneration int64
}

func newDiagnostics(session *Session) *Diagnostics { return &Diagnostics{session: session} }

func (s *Session) captureAttemptLocked() (*attempt, error) {
	if s.closing {
		return nil, engine.ErrStopped
	}
	if s.current == nil || s.state.Status != running || s.current.ctx.Err() != nil {
		return nil, engine.ErrNoNetwork
	}
	return s.current, nil
}

func (d *Diagnostics) SetLogLevel(level string) error {
	if !d.journal.SetLevel(level) {
		return engine.ErrConfig
	}
	return nil
}

// ConfigureCapture changes the current running attempt only. Zero disables its
// corresponding capture; a stopped packet capture remains drainable until a new
// packet capture is explicitly configured.
func (d *Diagnostics) ConfigureCapture(maxFlows, maxPackets, snapLength int) error {
	return d.configureCapture(maxFlows, maxPackets, snapLength, nil)
}

func (d *Diagnostics) configureCapture(maxFlows, maxPackets, snapLength int, resolve flowtrace.OwnerResolver) error {
	if maxFlows < 0 || maxFlows > 4096 || maxPackets < 0 || maxPackets > 4096 ||
		(maxPackets == 0 && snapLength != 0) ||
		(maxPackets > 0 && (snapLength < 1 || snapLength > 65535 || snapLength > packetCaptureBudget/maxPackets)) {
		return engine.ErrConfig
	}
	s := d.session
	if s == nil {
		return engine.ErrStopped
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.captureAttemptLocked()
	if err != nil {
		return err
	}
	generation := s.state.Engine
	var tracer flowTracer
	if maxFlows > 0 {
		var ok bool
		tracer, ok = a.runtime.(flowTracer)
		if !ok {
			return engine.ErrUnsupported
		}
	}
	if d.flow != nil {
		d.flow.Close()
	}
	if maxFlows > 0 {
		flow, err := tracer.StartFlowTrace(maxFlows, resolve)
		if err != nil {
			return publicError(err)
		}
		if d.flow != nil {
			d.flow.Discard()
		}
		d.flow, d.flowGeneration = flow, generation
	}
	if old := a.packets.Load(); old != nil {
		old.Stop()
		a.packets.CompareAndSwap(old, nil)
	}
	if maxPackets > 0 {
		capture := &packetCapture{ctx: a.ctx, generation: generation, snap: snapLength, slots: make([]capturedPacket, maxPackets), data: make([]byte, maxPackets*snapLength)}
		a.packets.Store(capture)
		d.packet = capture
	}
	return nil
}

type diagnosticsSnapshot struct {
	EngineGeneration int64              `json:"engineGeneration"`
	NetworkEpoch     int64              `json:"networkEpoch"`
	Status           phase              `json:"status"`
	LogLevel         string             `json:"logLevel"`
	Flows            flowSnapshot       `json:"flows"`
	Packets          packetCaptureStats `json:"packets"`
}

type flowSnapshot struct {
	Generation int64            `json:"generation"`
	Active     bool             `json:"active"`
	Lost       int64            `json:"lost"`
	Flows      []flowtrace.Flow `json:"flows"`
}

// SnapshotJSON returns one bounded state view without enabling any capture.
func (d *Diagnostics) SnapshotJSON() string {
	snapshot := diagnosticsSnapshot{Status: stopped, LogLevel: d.journal.Level(), Flows: flowSnapshot{Flows: []flowtrace.Flow{}}}
	s := d.session
	if s != nil {
		s.mu.Lock()
		snapshot.EngineGeneration, snapshot.NetworkEpoch, snapshot.Status = s.state.Engine, s.state.Epoch, s.state.Status
		if d.flow != nil {
			snapshot.Flows.Generation = d.flowGeneration
			snapshot.Flows.Active = d.flow.Active() && s.current != nil && s.current.ctx.Err() == nil
			snapshot.Flows.Flows, snapshot.Flows.Lost = d.flow.SnapshotWithLoss()
		}
		if d.packet != nil {
			snapshot.Packets = d.packet.stats()
		}
		s.mu.Unlock()
	}
	data, _ := json.Marshal(snapshot)
	return string(data)
}

func (d *Diagnostics) ReadEventsJSON(after int64, limit int) (string, error) {
	if after < 0 || limit < 1 || limit > 512 {
		return "", engine.ErrConfig
	}
	data, _ := json.Marshal(d.journal.Read(after, limit))
	return string(data), nil
}

// CloseFlow requests termination only for the current capture generation.
func (d *Diagnostics) CloseFlow(generation, id int64) bool {
	if generation < 1 || id < 1 || d.session == nil {
		return false
	}
	s := d.session
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.current != nil && s.current.ctx.Err() == nil && s.state.Engine == generation &&
		d.flow != nil && d.flowGeneration == generation && d.flow.CloseFlow(uint64(id))
}

// DrainPCAPNG consumes the matching retained packet capture. A capture from a
// stopped generation remains available until the next explicit packet capture.
func (d *Diagnostics) DrainPCAPNG(generation int64, maxPackets int) (*PacketCaptureChunk, error) {
	if generation < 1 || maxPackets < 1 || maxPackets > 4096 {
		return nil, engine.ErrConfig
	}
	s := d.session
	if s == nil {
		return nil, engine.ErrStopped
	}
	s.mu.Lock()
	capture := d.packet
	if capture == nil || capture.generation != generation {
		s.mu.Unlock()
		return nil, engine.ErrNoNetwork
	}
	s.mu.Unlock()
	return capture.drainPCAPNG(maxPackets)
}
