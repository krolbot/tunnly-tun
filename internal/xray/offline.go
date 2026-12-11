// SPDX-License-Identifier: Apache-2.0
package xray

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/krolbot/tunnly-tun/internal/engine"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
)

// Measure performs one HTTPS request without creating a TUN interface or starting an inbound listener.
// An empty outboundTag uses the profile's routing and measures only the request.
func Measure(ctx context.Context, profile *Profile, underlay engine.Underlay, target string, status int, outboundTag string) (latency time.Duration, err error) {
	started := time.Now()
	runtime, err := startOffline(ctx, profile, underlay)
	if err != nil {
		return 0, err
	}
	defer func() {
		if closeErr := runtime.Close(); closeErr != nil {
			latency = 0
			err = errors.Join(err, closeErr)
		}
	}()
	if outboundTag == "" {
		return runtime.probe(ctx, "", target, status)
	}
	if _, err := runtime.Probe(ctx, outboundTag, target, status); err != nil {
		return 0, err
	}
	return time.Since(started), nil
}

func startOffline(ctx context.Context, profile *Profile, underlay engine.Underlay) (*Runtime, error) {
	if profile == nil || underlay == nil {
		return nil, configError("profile and underlay are required")
	}
	if err := ctx.Err(); err != nil {
		return nil, contextError(err)
	}
	if err := installController(); err != nil {
		return nil, err
	}

	runtimeCtx, cancel := context.WithCancel(ctx)
	runtime := &Runtime{profile: profile, port: offlinePort{}, underlay: underlay, inbound: profile.inbound, cancel: cancel}
	runtime.ctx = context.WithValue(runtimeCtx, runtimeContextKey{}, runtime)
	runtime.transports = newManagedTransportRegistry(runtime)
	if !owner.CompareAndSwap(nil, runtime) {
		cancel()
		return nil, engine.ErrBusy
	}
	if err := runtime.setAssets(profile.assets); err != nil {
		return runtime.startFailure(err)
	}

	config, err := core.LoadConfig("json", bytes.NewReader(profile.raw))
	if err != nil {
		return runtime.startFailure(configError("Xray configuration"))
	}
	if err := configureLogging(config); err != nil {
		return runtime.startFailure(err)
	}
	if err := prepareManagedTransports(config, true); err != nil {
		return runtime.startFailure(err)
	}
	runtime.instance, err = core.NewWithContext(runtime.ctx, config)
	if err != nil {
		return runtime.startFailure(fmt.Errorf("%w: Xray initialization", engine.ErrStart))
	}
	if err := guardLoopbacks(runtime.ctx, runtime.instance, config); err != nil {
		return runtime.startFailure(err)
	}
	resolver, ok := runtime.instance.GetFeature(dns.ClientType()).(interface{ MayUseSystemResolver() bool })
	if !ok || resolver.MayUseSystemResolver() {
		return runtime.startFailure(unsupported("Xray DNS can use the system resolver"))
	}
	if err := runtime.instance.Start(); err != nil {
		return runtime.startFailure(fmt.Errorf("%w: Xray start", engine.ErrStart))
	}
	return runtime, nil
}

type offlinePort struct{}

func (offlinePort) ReadPacket([]byte) (int, error) { return 0, engine.ErrStopped }
func (offlinePort) WritePacket([]byte) error       { return engine.ErrStopped }
func (offlinePort) Close() error                   { return nil }
