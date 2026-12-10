// SPDX-License-Identifier: Apache-2.0
package mobile

import (
	"context"
	"io"
	"sync"
	"sync/atomic"

	"github.com/krolbot/tunnly-tun/internal/engine"
)

// A native stack may close the port to wake I/O. The session still owns the
// underlying handle and must observe the same close result.
type attemptPort struct {
	engine.Port
	ctx       context.Context
	traffic   *packetTraffic
	attempt   *attempt
	ready     chan struct{}
	closed    chan struct{}
	failed    chan struct{}
	failure   sync.Once
	closeOnce sync.Once
	closeErr  error
}

// Adapter workers may start before their constructor returns. No packet crosses
// the core boundary until the session owner accepts that exact attempt.
func (p *attemptPort) available() bool {
	select {
	case <-p.ctx.Done():
		return false
	case <-p.closed:
		return false
	case <-p.ready:
		return p.ctx.Err() == nil
	}
}

func (p *attemptPort) ReadPacket(b []byte) (int, error) {
	if !p.available() {
		return 0, io.ErrClosedPipe
	}
	n, err := p.Port.ReadPacket(b)
	if err != nil {
		p.failure.Do(func() { close(p.failed) })
	} else if p.ctx.Err() != nil {
		return 0, io.ErrClosedPipe
	} else if n > 0 {
		p.traffic.record(n, false)
		p.capture(b[:n], 0)
	}
	return n, err
}

func (p *attemptPort) WritePacket(b []byte) error {
	if !p.available() {
		return io.ErrClosedPipe
	}
	var accepted bool
	var err error
	if port, ok := p.Port.(*packetPort); ok {
		accepted, err = port.write(b)
	} else {
		err = p.Port.WritePacket(b)
		accepted = err == nil
	}
	if err != nil {
		p.failure.Do(func() { close(p.failed) })
	} else if accepted {
		p.traffic.record(len(b), true)
		p.capture(b, 1)
	}
	return err
}

func (p *attemptPort) capture(packet []byte, direction uint32) {
	if p.attempt != nil {
		if capture := p.attempt.packets.Load(); capture != nil {
			capture.record(packet, direction)
		}
	}
}

func (p *attemptPort) Close() error {
	p.closeOnce.Do(func() {
		close(p.closed)
		p.failure.Do(func() { close(p.failed) })
		p.closeErr = p.Port.Close()
	})
	return p.closeErr
}

type trafficSnapshot struct {
	FromTunPackets int64 `json:"fromTunPackets"`
	FromTunBytes   int64 `json:"fromTunBytes"`
	ToTunPackets   int64 `json:"toTunPackets"`
	ToTunBytes     int64 `json:"toTunBytes"`
	QueueDrops     int64 `json:"queueDrops"`
}

type packetTraffic struct {
	mu         sync.Mutex
	totals     trafficSnapshot
	queueDrops *atomic.Int64 // attachment is protected by the session lock
}

func (t *packetTraffic) record(n int, toTun bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if toTun {
		t.totals.ToTunPackets++
		t.totals.ToTunBytes += int64(n)
	} else {
		t.totals.FromTunPackets++
		t.totals.FromTunBytes += int64(n)
	}
}

func (t *packetTraffic) snapshot() trafficSnapshot {
	t.mu.Lock()
	defer t.mu.Unlock()
	v := t.totals
	if t.queueDrops != nil {
		v.QueueDrops = t.queueDrops.Load()
	}
	return v
}

const queuePackets = 64

type PacketPipe struct {
	mu              sync.Mutex
	mtu             int
	generation      int64
	current         *packetPort
	changed         chan struct{}
	closed, claimed bool
}

type packetPort struct {
	parent     *PacketPipe
	in, out    chan []byte
	done       chan struct{}
	queueDrops *atomic.Int64
}

func NewPacketPipe(mtu int) (*PacketPipe, error) {
	if mtu < 576 || mtu > 65535 {
		return nil, engine.ErrConfig
	}
	return &PacketPipe{mtu: mtu, changed: make(chan struct{})}, nil
}
func (p *PacketPipe) claim() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.claimed || p.closed {
		return false
	}
	p.claimed = true
	return true
}
func (p *PacketPipe) open() (engine.Port, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, engine.ErrStopped
	}
	if p.current != nil {
		return nil, engine.ErrBusy
	}
	v := &packetPort{p, make(chan []byte, queuePackets), make(chan []byte, queuePackets), make(chan struct{}), new(atomic.Int64)}
	p.current = v
	p.generation++
	p.notify()
	return v, nil
}
func (p *PacketPipe) notify()              { close(p.changed); p.changed = make(chan struct{}) }
func (p *PacketPipe) Generation() int64    { p.mu.Lock(); defer p.mu.Unlock(); return p.generation }
func (p *PacketPipe) Submit(b []byte) bool { return p.SubmitFor(p.Generation(), b) }
func (p *PacketPipe) SubmitFor(gen int64, b []byte) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.current == nil || gen != p.generation || !packetOK(b, p.mtu) {
		return false
	}
	if len(p.current.in) == cap(p.current.in) {
		p.current.queueDrops.Add(1)
		return false
	}
	p.current.in <- append([]byte(nil), b...)
	return true
}
func (p *PacketPipe) WaitGeneration(after int64) int64 {
	for {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return -1
		}
		if p.current != nil && p.generation > after {
			g := p.generation
			p.mu.Unlock()
			return g
		}
		c := p.changed
		p.mu.Unlock()
		<-c
	}
}
func (p *PacketPipe) Receive() []byte {
	gen := p.WaitGeneration(-1)
	if gen < 0 {
		return nil
	}
	return p.ReceiveFor(gen)
}
func (p *PacketPipe) ReceiveFor(generation int64) []byte {
	p.mu.Lock()
	v := p.current
	if generation != p.generation {
		v = nil
	}
	p.mu.Unlock()
	if v == nil {
		return nil
	}
	select {
	case <-v.done:
		return nil
	case b := <-v.out:
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.current == v {
			return b
		}
		return nil
	}
}
func (p *PacketPipe) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.closed {
		p.closed = true
		if p.current != nil {
			close(p.current.done)
			p.current = nil
		}
		p.notify()
	}
}
func (v *packetPort) Close() error {
	p := v.parent
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.current == v {
		close(v.done)
		p.current = nil
		p.notify()
	}
	return nil
}
func (v *packetPort) ReadPacket(b []byte) (int, error) {
	select {
	case <-v.done:
		return 0, io.EOF
	case d := <-v.in:
		select {
		case <-v.done:
			return 0, io.EOF
		default:
		}
		if len(d) > len(b) {
			return 0, io.ErrShortBuffer
		}
		return copy(b, d), nil
	}
}
func (v *packetPort) WritePacket(b []byte) error {
	_, err := v.write(b)
	return err
}

func (v *packetPort) write(b []byte) (bool, error) {
	p := v.parent
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.current != v {
		return false, io.ErrClosedPipe
	}
	if !packetOK(b, p.mtu) {
		return false, engine.ErrConfig
	}
	if len(v.out) == cap(v.out) {
		v.queueDrops.Add(1)
		return false, nil
	}
	v.out <- append([]byte(nil), b...)
	return true, nil
}
func packetOK(b []byte, mtu int) bool {
	return len(b) > 0 && len(b) <= mtu && ((b[0]>>4 == 4 && len(b) >= 20) || (b[0]>>4 == 6 && len(b) >= 40))
}
