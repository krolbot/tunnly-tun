// SPDX-License-Identifier: Apache-2.0
package xray

import (
	"context"

	"github.com/krolbot/tunnly-tun/internal/diagnostics"
	"github.com/krolbot/tunnly-tun/internal/flowtrace"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	routingsession "github.com/xtls/xray-core/features/routing/session"
	"google.golang.org/protobuf/proto"
)

func init() {
	common.Must(common.RegisterConfig((*ObservedRouterConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		settings := new(router.Config)
		if err := proto.Unmarshal(config.(*ObservedRouterConfig).Router, settings); err != nil {
			return nil, err
		}
		feature, err := core.CreateObject(core.MustFromContext(ctx), settings)
		if err != nil {
			return nil, err
		}
		runtime, _ := ctx.Value(runtimeContextKey{}).(*Runtime)
		return &observedRouter{Router: feature.(*router.Router), runtime: runtime}, nil
	}))
}

func configureRouteObservation(config *core.Config) {
	routerType := serial.ToTypedMessage(&router.Config{}).Type
	for i, app := range config.App {
		if app.Type == routerType {
			config.App[i] = serial.ToTypedMessage(&ObservedRouterConfig{Router: app.Value})
			return
		}
	}
}

type observedRouter struct {
	*router.Router
	runtime *Runtime
}

// Observe the decision from the one real PickRoute call. Calling the router
// again for diagnostics could choose a different balancer member or fire hooks.
func (r *observedRouter) PickRoute(ctx routing.Context) (routing.Route, error) {
	route, err := r.Router.PickRoute(ctx)
	if r.runtime == nil || r.runtime.trace.Load() == nil {
		return route, err
	}
	input, ok := ctx.(*routingsession.Context)
	if !ok || input.Outbound == nil {
		return route, err
	}
	handle, ok := r.runtime.tracedOutbounds.Load(input.Outbound)
	if !ok {
		return route, err
	}
	flow := handle.(*flowtrace.Handle)
	if err != nil {
		if err != common.ErrNoClue {
			recordTraceFailure(flow, flowtrace.FailureRouting, err)
		}
	} else if route != nil {
		if tag := route.GetRuleTag(); flow.Rule(tag) {
			diagnostics.FromContext(r.runtime.ctx).EmitFlow("info", "route", int64(flow.ID()), tag)
		}
	}
	return route, err
}

func bindTraceOutbound(r *Runtime, outbound *session.Outbound, flow *flowtrace.Handle) func() {
	r.tracedOutbounds.Store(outbound, flow)
	return func() { r.tracedOutbounds.Delete(outbound) }
}
