// SPDX-License-Identifier: Apache-2.0
package mobile

import (
	"context"
	"encoding/binary"
	"sync"
	"time"

	"github.com/krolbot/tunnly-tun/internal/flowtrace"
)

const packetCaptureBudget = 8 << 20
const packetDrainBudget = 256 << 10

// PacketCaptureChunk keeps an empty drain distinct from an error in Swift.
type PacketCaptureChunk struct {
	Data []byte
}

type capturedPacket struct {
	at             int64
	direction      uint32
	size, captured int
}

// packetCapture retains a bounded window of raw IP packets in memory.
type packetCapture struct {
	mu                    sync.Mutex
	ctx                   context.Context
	generation            int64
	snap, head, count     int
	slots                 []capturedPacket
	data                  []byte
	seen, truncated, lost int64
	stopped               bool
}

type packetCaptureStats struct {
	Generation int64 `json:"generation"`
	Seen       int64 `json:"seen"`
	Truncated  int64 `json:"truncated"`
	Lost       int64 `json:"lost"`
	Pending    int64 `json:"pending"`
	Active     bool  `json:"active"`
}

func (c *packetCapture) record(packet []byte, direction uint32) {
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
func (c *packetCapture) Stop() { c.mu.Lock(); defer c.mu.Unlock(); c.stopped = true }

func (c *packetCapture) stats() packetCaptureStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return packetCaptureStats{c.generation, c.seen, c.truncated, c.lost, int64(c.count), !c.stopped && c.ctx.Err() == nil}
}

// drainPCAPNG consumes at most maxPackets and returns a standalone capture file in memory.
// An empty Data field means no packets were buffered. No files are created by the SDK.
func (c *packetCapture) drainPCAPNG(maxPackets int) (*PacketCaptureChunk, error) {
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
	StartFlowTrace(int, flowtrace.OwnerResolver) (*flowtrace.Capture, error)
}
