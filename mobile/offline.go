// SPDX-License-Identifier: Apache-2.0
package mobile

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/krolbot/tunnly-tun/internal/engine"
)

type measureProfile func(context.Context, engine.Underlay, string, string, netip.Addr, int, time.Duration) (time.Duration, error)

// NewOfflineProbe reserves the process runtime until the probe has confirmed
// cleanup. The caller cancels it when the supplied physical link becomes stale.
func NewOfflineProbe(profile *Profile, link Link, tag, raw, destinationIP string, status, timeoutMs int) (*Probe, error) {
	if profile == nil || profile.measure == nil || !validProbe(raw, status) || timeoutMs <= 0 || timeoutMs > 120000 {
		return nil, engine.ErrConfig
	}
	if link == nil {
		return nil, engine.ErrNoNetwork
	}
	var destination netip.Addr
	if profile.awg {
		ip, err := netip.ParseAddr(destinationIP)
		if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() || tag != "" {
			return nil, engine.ErrConfig
		}
		destination = ip.Unmap()
	} else if tag == "" || destinationIP != "" {
		return nil, engine.ErrConfig
	}
	return startOfflineProbe(profile, link, tag, raw, destination, status, timeoutMs)
}

// NewOfflineRouteProbe measures an HTTPS request routed by a prepared Xray profile.
func NewOfflineRouteProbe(profile *Profile, link Link, raw string, status, timeoutMs int) (*Probe, error) {
	if profile == nil || profile.measure == nil || !validProbe(raw, status) || timeoutMs <= 0 || timeoutMs > 120000 {
		return nil, engine.ErrConfig
	}
	if profile.awg {
		return nil, engine.ErrUnsupported
	}
	if link == nil {
		return nil, engine.ErrNoNetwork
	}
	return startOfflineProbe(profile, link, "", raw, netip.Addr{}, status, timeoutMs)
}

func startOfflineProbe(profile *Profile, link Link, tag, raw string, destination netip.Addr, status, timeoutMs int) (*Probe, error) {
	owner.Lock()
	if owner.active {
		owner.Unlock()
		return nil, engine.ErrBusy
	}
	owner.active = true
	owner.Unlock()

	timeout := time.Duration(timeoutMs) * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	p := &Probe{cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(p.done)
		defer cancel()
		var refused atomic.Bool
		d, err := profile.measure(ctx, underlay{ctx, link, func() { refused.Store(true) }}, tag, raw, destination, status, timeout)
		owner.Lock()
		defer owner.Unlock()
		switch {
		case errors.Is(err, engine.ErrUnconfirmed):
			p.err = engine.ErrUnconfirmed
			return // Never admit a new engine when teardown failed.
		case errors.Is(ctx.Err(), context.Canceled):
			p.err = engine.ErrCancelled
		case errors.Is(ctx.Err(), context.DeadlineExceeded), errors.Is(err, engine.ErrTimeout):
			p.err = engine.ErrTimeout
		case err != nil && refused.Load():
			p.err = engine.ErrUnderlay
		case err != nil:
			p.err = publicError(err)
		default:
			p.result.LatencyMs = d.Milliseconds()
		}
		owner.active = false
	}()
	return p, nil
}
