// SPDX-License-Identifier: Apache-2.0
//go:build !android && !ios && (linux || darwin || windows)

package desktop

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/krolbot/tunnly-tun/internal/engine"
	"github.com/krolbot/tunnly-tun/mobile"
)

// Plan contains the effective settings the host must install on Name().
type Plan = engine.NetworkPlan

// Device owns a single system interface across engine restarts.
// Serialize Start with network configuration and close on every exit path.
type Device struct {
	dev     tun.Device
	name    string
	plan    Plan
	profile *mobile.Profile
	pipe    *mobile.PacketPipe
	mu      sync.Mutex
	session *mobile.Session
	closing bool
	done    chan struct{}
	err     error
	workers sync.WaitGroup
}

// Open prepares the native profile before acquiring a system interface. The
// caller supplies trusted assets, never a path from an unprivileged peer.
func Open(kind, raw, assets string) (*Device, error) {
	return open(kind, raw, assets, tun.CreateTUN)
}

func open(kind, raw, assets string, create func(string, int) (tun.Device, error)) (*Device, error) {
	p, err := mobile.Prepare(kind, raw, assets)
	if err != nil {
		return nil, err
	}
	var plan Plan
	if json.Unmarshal([]byte(p.NetworkPlanJSON()), &plan) != nil || len(plan.Addresses) == 0 || len(plan.Routes) == 0 {
		return nil, engine.ErrConfig
	}
	pipe, err := mobile.NewPacketPipe(plan.MTU)
	if err != nil {
		return nil, err
	}
	// Never request a fixed adapter name: Wintun can reuse a matching adapter.
	var id [5]byte
	rand.Read(id[:])
	name := "tun" + hex.EncodeToString(id[:])
	if runtime.GOOS == "darwin" {
		if os.Getenv("WG_TUN_NAME_FILE") != "" {
			return nil, errors.New("unexpected utun name export")
		}
		name = "utun"
	} else {
		interfaces, err := net.Interfaces()
		if err != nil {
			return nil, err
		}
		for _, iface := range interfaces {
			if strings.EqualFold(name, iface.Name) {
				return nil, errors.New("adapter name conflict")
			}
		}
	}
	dev, err := create(name, plan.MTU)
	if err != nil {
		return nil, fmt.Errorf("open TUN: %w", err)
	}
	d := &Device{dev: dev, profile: p, plan: plan, pipe: pipe, done: make(chan struct{})}
	// Upstream may block sending events during teardown if nobody drains them.
	if events := dev.Events(); events != nil {
		d.workers.Go(func() {
			for range events {
			}
		})
	}
	d.name, err = dev.Name()
	if err != nil || d.name == "" || dev.BatchSize() < 1 || dev.BatchSize() > 256 {
		return nil, errors.Join(errors.New("invalid TUN interface"), err, d.Close())
	}
	return d, nil
}
func (d *Device) Name() string { return d.name }
func (d *Device) Plan() Plan {
	p := d.plan
	p.Addresses = slices.Clone(p.Addresses)
	p.DNS = slices.Clone(p.DNS)
	p.SearchDomains = slices.Clone(p.SearchDomains)
	p.Routes = slices.Clone(p.Routes)
	return p
}

// Start attaches the existing session owner after the host has configured the
// device. A nil link starts offline. Use Session.UpdateNetwork for later epochs.
func (d *Device) Start(link *Link) (*mobile.Session, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closing {
		return nil, os.ErrClosed
	}
	if d.session != nil {
		return nil, engine.ErrBusy
	}
	if link != nil && link.name == d.name {
		return nil, engine.ErrUnderlay
	}
	var physical mobile.Link
	if link != nil {
		physical = link
	}
	s, err := mobile.StartDevice(d.profile, d.pipe, physical, d.write)
	if err != nil {
		return nil, err
	}
	d.session = s
	d.workers.Go(d.read)
	return s, nil
}

// Reserve headroom for both Linux virtio headers and Darwin's family word.
const headroom = 16

func (d *Device) read() {
	bufs := make([][]byte, d.dev.BatchSize())
	sizes := make([]int, len(bufs))
	for i := range bufs {
		bufs[i] = make([]byte, headroom+65535)
	}
	for {
		generation := d.pipe.WaitGeneration(-1)
		if generation < 0 {
			return
		}
		n, err := d.dev.Read(bufs, sizes, headroom)
		if err != nil || n < 1 || n > len(bufs) {
			if err == nil {
				err = io.ErrUnexpectedEOF
			}
			d.shutdown(fmt.Errorf("read TUN: %w", err))
			return
		}
		for i, size := range sizes[:n] {
			if size <= 0 || size > d.plan.MTU {
				d.shutdown(fmt.Errorf("read TUN: %w", io.ErrShortBuffer))
				return
			}
			d.pipe.SubmitFor(generation, bufs[i][headroom:headroom+size])
		}
	}
}
func (d *Device) write(packet []byte) error {
	if len(packet) == 0 || len(packet) > d.plan.MTU {
		d.shutdown(io.ErrShortBuffer)
		return io.ErrShortBuffer
	}
	buf := make([]byte, headroom+len(packet))
	copy(buf[headroom:], packet)
	n, err := d.dev.Write([][]byte{buf}, headroom)
	// The pinned Linux implementation counts bytes, Windows and Darwin packets.
	if err == nil && (n < 1 || (runtime.GOOS == "linux" && n < len(packet))) {
		err = io.ErrShortWrite
	}
	if err != nil {
		d.shutdown(fmt.Errorf("write TUN: %w", err))
	}
	return err
}

func (d *Device) shutdown(cause error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closing {
		return
	}
	d.closing = true
	// Never wait on an engine from its own packet callback.
	go func() {
		d.pipe.Close()
		closeErr := d.dev.Close()
		var stopErr error
		if d.session != nil {
			stopErr = d.session.Stop(10000)
		}
		d.workers.Wait()
		d.err = errors.Join(cause, closeErr, stopErr)
		close(d.done)
	}()
}

// Done closes after device teardown. Call Close to collect any I/O or stop error.
func (d *Device) Done() <-chan struct{} { return d.done }
func (d *Device) Close() error          { return d.Stop(context.Background()) }

// Stop starts irreversible teardown. A deadline does not release the session lease.
func (d *Device) Stop(ctx context.Context) error {
	d.shutdown(nil)
	select {
	case <-d.done:
		return d.err
	case <-ctx.Done():
		return ctx.Err()
	}
}
