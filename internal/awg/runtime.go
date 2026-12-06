// SPDX-License-Identifier: Apache-2.0
package awg

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/krolbot/tunnly-tun/internal/engine"
)

var newBind = func(underlay engine.Underlay) conn.Bind { return &protectedBind{underlay: underlay} }

// Start creates an attempt-owned TUN adapter and bind. The supplied Port may be
// closed by the returned Runtime and is never reused after Close.
func (p *Profile) Start(ctx context.Context, port engine.Port, underlay engine.Underlay, mtu int) (*Runtime, error) {
	if err := ctx.Err(); err != nil {
		return nil, startContextError(err)
	}
	if port == nil || underlay == nil {
		return nil, engine.ErrStart
	}
	if mtu <= 0 {
		mtu = p.mtu
	}
	if mtu <= 0 {
		return nil, engine.ErrConfig
	}

	uapi, err := p.uapi(ctx, underlay)
	if err != nil {
		return nil, err
	}
	adapter := &portTUN{port: port, mtu: mtu, events: make(chan tun.Event)}
	bind := newBind(underlay)
	dev := device.NewDevice(adapter, bind, &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf})
	runtime := &Runtime{device: dev, port: adapter, bind: bind}
	if err := dev.IpcSet(uapi); err != nil {
		return runtime.startFailure(fmt.Errorf("%w: %w", engine.ErrConfig, err))
	}
	if err := ctx.Err(); err != nil {
		return runtime.startFailure(startContextError(err))
	}
	if err := dev.Up(); err != nil {
		return runtime.startFailure(fmt.Errorf("%w: %w", engine.ErrStart, err))
	}
	return runtime, nil
}

func startContextError(err error) error {
	if errors.Is(err, context.Canceled) {
		return engine.ErrCancelled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return engine.ErrTimeout
	}
	return engine.ErrStart
}

func (p *Profile) uapi(ctx context.Context, underlay engine.Underlay) (string, error) {
	lines := append([]string(nil), p.device...)
	for _, peer := range p.peers {
		host, port, _ := net.SplitHostPort(peer.endpoint)
		endpoint, err := resolveEndpoint(ctx, underlay, host, port)
		if err != nil {
			return "", fmt.Errorf("%w: %w", engine.ErrUnderlay, err)
		}
		lines = append(lines, "public_key="+peer.publicKey, "endpoint="+endpoint)
		for _, field := range peer.fields {
			lines = append(lines, field.key+"="+field.value)
		}
		for _, route := range peer.allowed {
			lines = append(lines, "allowed_ip="+route)
		}
	}
	return strings.Join(lines, "\n") + "\n\n", nil
}

func resolveEndpoint(ctx context.Context, underlay engine.Underlay, host, port string) (string, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return net.JoinHostPort(addr.String(), port), nil
	}
	addresses, err := underlay.Resolve(ctx, host)
	if err != nil || len(addresses) == 0 {
		return "", errors.New("endpoint resolution failed")
	}
	return net.JoinHostPort(addresses[0].String(), port), nil
}

type Runtime struct {
	device *device.Device
	port   *portTUN
	bind   conn.Bind
	once   sync.Once
	err    error
}

func (r *Runtime) startFailure(cause error) (*Runtime, error) {
	if closeErr := r.Close(); closeErr != nil {
		return r, errors.Join(cause, engine.ErrUnconfirmed, closeErr)
	}
	return nil, cause
}

func (r *Runtime) Close() error {
	r.once.Do(func() {
		r.device.Close()
		if err := r.port.closeErr(); err != nil {
			r.err = err
			return
		}
		if err := r.bind.Close(); err != nil {
			r.err = err
		}
	})
	return r.err
}

var _ engine.Runtime = (*Runtime)(nil)

type portTUN struct {
	port   engine.Port
	mtu    int
	events chan tun.Event
	once   sync.Once
	err    error
}

func (t *portTUN) File() *os.File           { return nil }
func (t *portTUN) MTU() (int, error)        { return t.mtu, nil }
func (t *portTUN) Name() (string, error)    { return "host", nil }
func (t *portTUN) Events() <-chan tun.Event { return t.events }
func (t *portTUN) BatchSize() int           { return 1 }

func (t *portTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if len(bufs) == 0 || len(sizes) == 0 || offset < 0 || offset > len(bufs[0]) {
		return 0, errors.New("invalid TUN read")
	}
	n, err := t.port.ReadPacket(bufs[0][offset:])
	if err != nil {
		return 0, err
	}
	sizes[0] = n + offset
	return 1, nil
}

func (t *portTUN) Write(bufs [][]byte, offset int) (int, error) {
	for i := range bufs {
		if offset < 0 || offset > len(bufs[i]) {
			return i, errors.New("invalid TUN write")
		}
		if err := t.port.WritePacket(bufs[i][offset:]); err != nil {
			return i, err
		}
	}
	return len(bufs), nil
}

func (t *portTUN) Close() error {
	t.once.Do(func() { t.err = t.port.Close(); close(t.events) })
	return t.err
}

func (t *portTUN) closeErr() error { return t.err }
