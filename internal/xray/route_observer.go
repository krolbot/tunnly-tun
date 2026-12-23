// SPDX-License-Identifier: Apache-2.0
package xray

import (
	"context"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/krolbot/tunnly-tun/internal/diagnostics"
	"github.com/krolbot/tunnly-tun/internal/engine"
	"github.com/krolbot/tunnly-tun/internal/flowtrace"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common"
	xnet "github.com/xtls/xray-core/common/net"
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

type autoRouteObservation struct {
	balancer, host string
	port           xnet.Port
	members        []string
	allowed        bool
	conflicted     bool
	changed        chan struct{}
}

// ObserveAutoRoute arms only the domain whose original TUN destination cannot
// be reconstructed from a URL. An observation never substitutes for a probe.
func (r *Runtime) ObserveAutoRoute(balancer, rawURL string) (<-chan struct{}, func(), error) {
	if r.profile.managed != balancer || r.profile.managedFallback == "" || !r.profile.uncertainIP || !r.inbound.sniffing.Enabled || !r.inbound.sniffing.RouteOnly {
		return nil, nil, engine.ErrUnsupported
	}
	members, err := r.ManagedCandidates(balancer)
	if err != nil {
		return nil, nil, err
	}
	if len(members) < 2 {
		return nil, nil, engine.ErrUnsupported
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.Hostname() == "" {
		return nil, nil, engine.ErrUnsupported
	}
	if _, err := netip.ParseAddr(u.Hostname()); err == nil {
		return nil, nil, engine.ErrUnsupported
	}
	port := 443
	if u.Port() != "" {
		port, err = strconv.Atoi(u.Port())
		if err != nil || port < 1 || port > 65535 {
			return nil, nil, engine.ErrUnsupported
		}
	}
	o := &autoRouteObservation{balancer: balancer, host: u.Hostname(), port: xnet.Port(port), members: members, changed: make(chan struct{}, 1)}
	r.routeMu.Lock()
	defer r.routeMu.Unlock()
	if r.closed.Load() || r.autoRoute != nil {
		return nil, nil, engine.ErrBusy
	}
	r.autoRoute = o
	return o.changed, func() {
		r.routeMu.Lock()
		if r.autoRoute == o {
			r.autoRoute = nil
		}
		r.routeMu.Unlock()
	}, nil
}

func (r *Runtime) AutoRouteAllowed() bool {
	r.routeMu.Lock()
	defer r.routeMu.Unlock()
	return r.autoRoute != nil && r.autoRoute.allowed
}

func (r *Runtime) observeAutoRoute(ctx routing.Context, route routing.Route, err error) {
	input, ok := ctx.(*routingsession.Context)
	if !ok || input.Inbound == nil || input.Outbound == nil || input.Content == nil {
		return
	}
	r.routeMu.Lock()
	defer r.routeMu.Unlock()
	o := r.autoRoute
	accepted, _ := r.routeFlows.Load(input.Inbound)
	if o == nil || accepted != o || input.Inbound.Tag != r.inbound.tag || input.Inbound.Name != "tun" ||
		input.Outbound.Target.Network != xnet.Network_TCP || input.Outbound.Target.Port != o.port ||
		input.Outbound.Target.Address == nil || !input.Outbound.Target.Address.Family().IsIP() ||
		!input.Inbound.Source.IsValid() || input.Outbound.RouteTarget.Address == nil ||
		!input.Outbound.RouteTarget.Address.Family().IsDomain() || input.Outbound.RouteTarget.Port != o.port ||
		!strings.EqualFold(input.Outbound.RouteTarget.Address.Domain(), o.host) {
		return
	}
	// The actual sniffed protocol is part of the decision, not a URL assumption.
	allowed := err == nil && input.Content.Protocol == "tls" && route != nil &&
		(route.GetOutboundTag() == r.profile.managedFallback || slices.Contains(o.members, route.GetOutboundTag()))
	if !allowed {
		o.conflicted = true
	}
	allowed = allowed && !o.conflicted
	if o.allowed != allowed {
		o.allowed = allowed
		select {
		case o.changed <- struct{}{}:
		default:
		}
	}
}

// Observe the decision from the one real PickRoute call. Calling the router
// again for diagnostics could choose a different balancer member or fire hooks.
func (r *observedRouter) PickRoute(ctx routing.Context) (routing.Route, error) {
	route, err := r.Router.PickRoute(ctx)
	if r.runtime != nil {
		r.runtime.observeAutoRoute(ctx, route, err)
	}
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
