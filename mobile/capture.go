// SPDX-License-Identifier: Apache-2.0
package mobile

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"sync"
	"time"

	"github.com/krolbot/tunnly-tun/internal/engine"
	"github.com/krolbot/tunnly-tun/internal/flowtrace"
)

const packetCaptureBudget = 8 << 20
const packetDrainBudget = 256 << 10

type capturedPacket struct {
	at             int64
	direction      uint32
	size, captured int
}

// PacketCapture retains a bounded window of raw IP packets in memory.
type PacketCapture struct {
	mu                    sync.Mutex
	ctx                   context.Context
	generation            int64
	snap, head, count     int
	slots                 []capturedPacket
	data                  []byte
	seen, truncated, lost int64
	stopped               bool
}

type PacketCaptureStats struct {
	Generation, Seen, Truncated, Lost, Pending int64
	Active                                     bool
}

// PacketCaptureChunk keeps an empty drain distinct from an error in Swift.
type PacketCaptureChunk struct {
	Data []byte
}

func (s *Session) captureAttemptLocked() (*attempt, error) {
	if s.closing {
		return nil, engine.ErrStopped
	}
	if s.current == nil || s.state.Status != running || s.current.ctx.Err() != nil {
		return nil, engine.ErrNoNetwork
	}
	return s.current, nil
}

// StartPacketCapture explicitly enables capture for this engine generation.
// Limit is the number of packets retained, snap is the maximum bytes per packet.
func (s *Session) StartPacketCapture(limit, snap int) (*PacketCapture, error) {
	if limit < 1 || limit > 4096 || snap < 1 || snap > 65535 || limit*snap > packetCaptureBudget {
		return nil, engine.ErrConfig
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, e := s.captureAttemptLocked()
	if e != nil {
		return nil, e
	}
	if old := a.packets.Load(); old != nil && old.Stats().Active {
		return nil, engine.ErrBusy
	}
	c := &PacketCapture{ctx: a.ctx, generation: s.state.Engine, snap: snap, slots: make([]capturedPacket, limit), data: make([]byte, limit*snap)}
	a.packets.Store(c)
	return c, nil
}

func (c *PacketCapture) record(packet []byte, direction uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped || c.ctx.Err() != nil {
		return
	}
	c.seen++
	n := min(len(packet), c.snap)
	if n < len(packet) {
		c.truncated++
	}
	if c.count == len(c.slots) {
		c.lost++
		c.head = (c.head + 1) % len(c.slots)
		c.count--
	}
	i := (c.head + c.count) % len(c.slots)
	copy(c.data[i*c.snap:i*c.snap+n], packet[:n])
	c.slots[i] = capturedPacket{time.Now().UnixMicro(), direction, len(packet), n}
	c.count++
}

// Stop seals the capture without affecting network traffic. Buffered data can still be drained.
func (c *PacketCapture) Stop() { c.mu.Lock(); defer c.mu.Unlock(); c.stopped = true }

// Discard stops the capture and releases its buffered data.
func (c *PacketCapture) Discard() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stopped = true
	clear(c.data)
	c.data, c.slots, c.count = nil, nil, 0
}

func (c *PacketCapture) Stats() *PacketCaptureStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return &PacketCaptureStats{c.generation, c.seen, c.truncated, c.lost, int64(c.count), !c.stopped && c.ctx.Err() == nil}
}

// DrainPCAPNG consumes at most maxPackets and returns a standalone capture file in memory.
// An empty Data field means no packets were buffered. No files are created by the SDK.
func (c *PacketCapture) DrainPCAPNG(maxPackets int) (*PacketCaptureChunk, error) {
	if maxPackets < 1 || maxPackets > 4096 {
		return nil, engine.ErrConfig
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.count == 0 {
		return &PacketCaptureChunk{}, nil
	}
	data := pcapHeader(c.snap)
	for range min(maxPackets, c.count) {
		i := c.head
		p := c.slots[i]
		if len(data)+32+((p.captured+3)&^3) > packetDrainBudget {
			break
		}
		offset := i * c.snap
		data = pcapPacket(data, p, c.data[offset:offset+p.captured])
		clear(c.data[offset : offset+p.captured])
		c.head = (c.head + 1) % len(c.slots)
		c.count--
	}
	return &PacketCaptureChunk{Data: data}, nil
}

var pcapEndian = binary.LittleEndian

func pcapHeader(snap int) []byte {
	// Section Header Block; interface 0 is FROM_TUN, interface 1 is TO_TUN.
	data := pcapWords(nil, 0x0a0d0d0a, 28, 0x1a2b3c4d, 1, ^uint32(0), ^uint32(0), 28)
	for _, name := range []string{"fromTun", "toTun"} {
		// LINKTYPE_RAW (101); if_name option (2); default microsecond resolution.
		n := uint32(len(name))
		length := uint32(28) + (n+3)&^3
		data = pcapWords(data, 1, length, 101, uint32(snap), n<<16|2)
		data = append(data, name...)
		data = append(data, make([]byte, (-len(name))&3)...)
		data = pcapWords(data, 0, length)
	}
	return data
}

func pcapPacket(data []byte, p capturedPacket, packet []byte) []byte {
	n := uint32(len(packet))
	length := uint32(32) + ((n + 3) &^ 3)
	data = pcapWords(data, 6, length, p.direction, uint32(uint64(p.at)>>32), uint32(p.at), n, uint32(p.size))
	data = append(data, packet...)
	data = append(data, make([]byte, (-len(packet))&3)...)
	return pcapWords(data, length)
}

func pcapWords(data []byte, words ...uint32) []byte {
	for _, w := range words {
		data = pcapEndian.AppendUint32(data, w)
	}
	return data
}

type flowTracer interface {
	StartFlowTrace(int) (*flowtrace.Capture, error)
}

// FlowCapture tracks new Xray flows for one engine generation.
type FlowCapture struct {
	ctx        context.Context
	generation int64
	trace      *flowtrace.Capture
}

func (s *Session) StartFlowCapture(limit int) (*FlowCapture, error) {
	if limit < 1 || limit > 4096 {
		return nil, engine.ErrConfig
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, e := s.captureAttemptLocked()
	if e != nil {
		return nil, e
	}
	r, ok := a.runtime.(flowTracer)
	if !ok {
		return nil, engine.ErrUnsupported
	}
	trace, e := r.StartFlowTrace(limit)
	if e != nil {
		return nil, publicError(e)
	}
	return &FlowCapture{a.ctx, s.state.Engine, trace}, nil
}

func (c *FlowCapture) Stop() { c.trace.Close() }

// CloseFlow requests termination of one active flow recorded by this handle.
func (c *FlowCapture) CloseFlow(id int64) bool {
	return id > 0 && c.ctx.Err() == nil && c.trace.CloseFlow(uint64(id))
}

// SnapshotJSON returns generation, active, lost and the currently retained flows.
func (c *FlowCapture) SnapshotJSON() string {
	items, lost := c.trace.SnapshotWithLoss()
	data, _ := json.Marshal(struct {
		Generation int64            `json:"generation"`
		Active     bool             `json:"active"`
		Lost       int64            `json:"lost"`
		Flows      []flowtrace.Flow `json:"flows"`
	}{c.generation, c.ctx.Err() == nil && c.trace.Active(), lost, items})
	return string(data)
}
