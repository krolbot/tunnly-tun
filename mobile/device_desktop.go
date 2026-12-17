// SPDX-License-Identifier: Apache-2.0
//go:build !android && !ios && (linux || darwin || windows)

package mobile

import (
	"io"
	"sync"

	"github.com/krolbot/tunnly-tun/internal/engine"
)

// StartDevice uses PacketPipe for ingress and synchronous writes to the host
// device. Close of an attempt must fence its final write before the next open.
func StartDevice(profile *Profile, pipe *PacketPipe, link Link, write func([]byte) error) (*Session, error) {
	if pipe == nil || write == nil {
		return nil, engine.ErrConfig
	}
	return start(profile, pipe.mtu, link, func() (engine.Port, error) {
		port, err := pipe.open()
		if err != nil {
			return nil, err
		}
		return &devicePort{Port: port, write: write}, nil
	}, func() {}, pipe.claim)
}

type devicePort struct {
	engine.Port
	mu    sync.Mutex
	write func([]byte) error
}

func (p *devicePort) WritePacket(b []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.write == nil {
		return io.ErrClosedPipe
	}
	return p.write(b)
}
func (p *devicePort) Close() error {
	err := p.Port.Close()
	p.mu.Lock()
	p.write = nil
	p.mu.Unlock()
	return err
}
