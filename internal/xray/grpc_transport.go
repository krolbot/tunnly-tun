// SPDX-License-Identifier: Apache-2.0
package xray

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"

	xnet "github.com/xtls/xray-core/common/net"
	xgrpc "github.com/xtls/xray-core/transport/internet/grpc"
	"github.com/xtls/xray-core/transport/internet/grpc/encoding"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// grpcTransport owns one HTTP/2 client connection for one SDK session.
type grpcTransport struct {
	conn   *grpc.ClientConn
	ctx    context.Context
	cancel context.CancelFunc
	cfg    *xgrpc.Config

	closeOnce sync.Once
	closeErr  error
}

func validateGRPCSettings(cfg *xgrpc.Config) error {
	if cfg == nil {
		return configError("gRPC settings missing")
	}
	if cfg.ServiceName == "" || strings.ContainsRune(cfg.ServiceName, '\x00') {
		return configError("gRPC service name")
	}
	service, tun, multi := grpcServiceNames(cfg.ServiceName)
	if service == "" || tun == "" || multi == "" || strings.Count(cfg.ServiceName[strings.LastIndex(cfg.ServiceName, "/")+1:], "|") > 1 {
		return configError("gRPC service name")
	}
	if strings.ContainsRune(cfg.Authority, '\x00') {
		return configError("gRPC authority")
	}
	return nil
}

func newGRPCTransport(cfg *xgrpc.Config, dest xnet.Destination, tlsConfig *tls.Config, dial func(context.Context) (net.Conn, error)) (*grpcTransport, error) {
	if err := validateGRPCSettings(cfg); err != nil {
		return nil, err
	}
	if tlsConfig == nil || dial == nil || dest.Network != xnet.Network_TCP || dest.Address == nil || dest.Port == 0 {
		return nil, configError("gRPC TLS destination and dialer required")
	}

	clientTLS := tlsConfig.Clone()
	if len(clientTLS.NextProtos) == 0 {
		clientTLS.NextProtos = []string{"h2"}
	} else {
		for _, protocol := range clientTLS.NextProtos {
			if protocol != "h2" {
				return nil, unsupported("gRPC TLS ALPN")
			}
		}
	}

	host := dest.Address.String()
	target := "passthrough:///" + net.JoinHostPort(host, dest.Port.String())
	authority := cfg.Authority
	if authority == "" {
		authority = clientTLS.ServerName
	}
	if authority == "" {
		authority = host
	}

	transportCtx, cancel := context.WithCancel(context.Background())
	conn, err := grpc.NewClient(target,
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return dialH2TLS(ctx, clientTLS, dial)
		}),
		grpc.WithNoProxy(),
		// TLS is completed by the owner-scoped dialer above so authority remains
		// the HTTP/2 authority and does not replace the configured TLS SNI.
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithAuthority(authority),
	)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("gRPC client: %w", err)
	}
	return &grpcTransport{conn: conn, ctx: transportCtx, cancel: cancel, cfg: cfg}, nil
}

// Dial opens one Tun or TunMulti stream without cancelling sibling streams.
func (t *grpcTransport) Dial(ctx context.Context) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := t.ctx.Err(); err != nil {
		return nil, err
	}

	streamCtx, cancel := context.WithCancel(ctx)
	stopTransport := context.AfterFunc(t.ctx, cancel)
	context.AfterFunc(streamCtx, func() { _ = stopTransport() })
	client := encoding.NewGRPCServiceClient(t.conn).(encoding.GRPCServiceClientX)
	service, tun, multi := grpcServiceNames(t.cfg.ServiceName)
	if t.cfg.MultiMode {
		stream, err := client.TunMultiCustomName(streamCtx, service, multi)
		if err != nil {
			stopTransport()
			cancel()
			return nil, err
		}
		return encoding.NewMultiHunkConn(multiHunkStream{stream}, cancel, nil), nil
	}
	stream, err := client.TunCustomName(streamCtx, service, tun)
	if err != nil {
		stopTransport()
		cancel()
		return nil, err
	}
	return encoding.NewHunkConn(hunkStream{stream}, cancel, nil), nil
}

// Expose only the framing interface. Xray otherwise calls CloseSend while a
// SendMsg can be in flight, which grpc-go forbids. Context cancellation closes
// the whole stream and interrupts both directions without CloseSend.
type hunkStream struct{ encoding.HunkConn }
type multiHunkStream struct{ encoding.MultiHunkConn }

// Close bounds shutdown to the ClientConn; each stream has its own cancellation.
func (t *grpcTransport) Close() error {
	t.closeOnce.Do(func() {
		t.cancel()
		t.closeErr = t.conn.Close()
	})
	return t.closeErr
}

func grpcServiceNames(serviceName string) (service, tun, multi string) {
	if !strings.HasPrefix(serviceName, "/") {
		return url.PathEscape(serviceName), "Tun", "TunMulti"
	}
	last := strings.LastIndex(serviceName, "/")
	if last < 1 {
		last = 1
	}
	parts := strings.Split(serviceName[1:last], "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	service = strings.Join(parts, "/")
	lastPart := serviceName[strings.LastIndex(serviceName, "/")+1:]
	streamNames := strings.Split(lastPart, "|")
	tun = url.PathEscape(streamNames[0])
	multi = tun
	if len(streamNames) > 1 {
		multi = url.PathEscape(streamNames[1])
	}
	return service, tun, multi
}
