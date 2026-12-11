// SPDX-License-Identifier: Apache-2.0
package xray

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"syscall"

	"github.com/krolbot/tunnly-tun/internal/engine"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/vless"
	vlessout "github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/transport/internet"
	xgrpc "github.com/xtls/xray-core/transport/internet/grpc"
	splithttp "github.com/xtls/xray-core/transport/internet/splithttp"
	"github.com/xtls/xray-core/transport/internet/stat"
	xraytls "github.com/xtls/xray-core/transport/internet/tls"
)

const (
	managedXHTTPProtocol = "tunnly-xhttp"
	managedGRPCProtocol  = "tunnly-grpc"
)

type runtimeContextKey struct{}

type managedTransport interface {
	Dial(context.Context) (net.Conn, error)
	Close() error
}

type transportKey struct {
	protocol string
	dest     string
	settings *internet.MemoryStreamConfig
}

// managedTransportRegistry owns every client and raw socket created by one runtime.
type managedTransportRegistry struct {
	runtime *Runtime

	mu        sync.Mutex
	closed    bool
	clients   map[transportKey]managedTransport
	sockets   map[*trackedSocket]struct{}
	dials     sync.WaitGroup
	closeOnce sync.Once
	closeErr  error
}

func newManagedTransportRegistry(runtime *Runtime) *managedTransportRegistry {
	return &managedTransportRegistry{
		runtime: runtime,
		clients: make(map[transportKey]managedTransport),
		sockets: make(map[*trackedSocket]struct{}),
	}
}

func (r *Runtime) requestContext(ctx context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancel(context.WithValue(ctx, runtimeContextKey{}, r))
	stop := context.AfterFunc(r.ctx, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

func runtimeFromManagedContext(ctx context.Context) *Runtime {
	runtime, _ := ctx.Value(runtimeContextKey{}).(*Runtime)
	if runtime == nil || runtime.closed.Load() || runtime.ctx.Err() != nil || owner.Load() != runtime {
		return nil
	}
	return runtime
}

func runtimeFromContext(ctx context.Context) *Runtime {
	runtime, scoped := ctx.Value(runtimeContextKey{}).(*Runtime)
	if !scoped {
		runtime = owner.Load()
	}
	if runtime == nil || runtime.closed.Load() || runtime.ctx.Err() != nil || owner.Load() != runtime {
		return nil
	}
	return runtime
}

func (m *managedTransportRegistry) dial(dest xnet.Destination) func(context.Context) (net.Conn, error) {
	return func(ctx context.Context) (net.Conn, error) {
		if m.runtime.closed.Load() || m.runtime.ctx.Err() != nil || owner.Load() != m.runtime {
			return nil, engine.ErrUnderlay
		}
		return m.dialDestination(ctx, dest)
	}
}

func (m *managedTransportRegistry) dialDestination(ctx context.Context, dest xnet.Destination) (net.Conn, error) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, engine.ErrUnderlay
	}
	m.dials.Add(1)
	m.mu.Unlock()
	defer m.dials.Done()

	dialCtx, stop := m.runtime.requestContext(ctx)
	defer stop()
	addresses, err := m.resolve(dialCtx, dest)
	if err != nil {
		return nil, err
	}
	var lastErr error = engine.ErrUnderlay
	for _, address := range addresses {
		if err := dialCtx.Err(); err != nil {
			return nil, contextError(err)
		}
		dialer := net.Dialer{ControlContext: func(_ context.Context, _ string, _ string, raw syscall.RawConn) error {
			var protectErr error
			if err := raw.Control(func(fd uintptr) { protectErr = m.runtime.underlay.Protect(int(fd)) }); err != nil {
				return fmt.Errorf("%w: socket control", engine.ErrUnderlay)
			}
			if protectErr != nil {
				return fmt.Errorf("%w: protect", engine.ErrUnderlay)
			}
			return nil
		}}
		connection, err := dialer.DialContext(dialCtx, "tcp", address)
		if err != nil {
			lastErr = err
			continue
		}
		tracked := &trackedSocket{Conn: connection, registry: m}
		m.mu.Lock()
		if m.closed || dialCtx.Err() != nil || m.runtime.closed.Load() || owner.Load() != m.runtime {
			m.mu.Unlock()
			_ = tracked.Close()
			if err := dialCtx.Err(); err != nil {
				return nil, contextError(err)
			}
			return nil, engine.ErrUnderlay
		}
		m.sockets[tracked] = struct{}{}
		m.mu.Unlock()
		return tracked, nil
	}
	return nil, lastErr
}

func (m *managedTransportRegistry) resolve(ctx context.Context, dest xnet.Destination) ([]string, error) {
	port := dest.Port.String()
	if dest.Address.Family().IsDomain() {
		addresses, err := m.runtime.underlay.Resolve(ctx, dest.Address.Domain())
		if err != nil || len(addresses) == 0 {
			return nil, engine.ErrUnderlay
		}
		resolved := make([]string, 0, len(addresses))
		for _, address := range addresses {
			if !address.IsValid() || address.Is4In6() || address.Zone() != "" {
				continue
			}
			resolved = append(resolved, net.JoinHostPort(address.String(), port))
		}
		if len(resolved) == 0 {
			return nil, engine.ErrUnderlay
		}
		return resolved, nil
	}
	if !dest.Address.Family().IsIPv4() && !dest.Address.Family().IsIPv6() {
		return nil, engine.ErrUnderlay
	}
	return []string{net.JoinHostPort(dest.Address.String(), port)}, nil
}

func (m *managedTransportRegistry) get(key transportKey, create func() (managedTransport, error)) (managedTransport, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, engine.ErrUnderlay
	}
	if client := m.clients[key]; client != nil {
		return client, nil
	}
	// Constructors allocate idle clients only. Serialize with shutdown.
	created, err := create()
	if err != nil {
		return nil, err
	}
	m.clients[key] = created
	return created, nil
}

func (m *managedTransportRegistry) remove(socket *trackedSocket) {
	m.mu.Lock()
	delete(m.sockets, socket)
	m.mu.Unlock()
}

func (m *managedTransportRegistry) Close() error {
	m.closeOnce.Do(func() {
		m.mu.Lock()
		m.closed = true
		clients := make([]managedTransport, 0, len(m.clients))
		for _, client := range m.clients {
			clients = append(clients, client)
		}
		m.clients = nil
		sockets := make([]*trackedSocket, 0, len(m.sockets))
		for socket := range m.sockets {
			sockets = append(sockets, socket)
		}
		m.mu.Unlock()

		var errs []error
		for _, socket := range sockets {
			errs = append(errs, socket.Close())
		}
		for _, client := range clients {
			errs = append(errs, client.Close())
		}
		m.dials.Wait()
		m.closeErr = errors.Join(errs...)
	})
	return m.closeErr
}

type trackedSocket struct {
	net.Conn
	registry *managedTransportRegistry
	once     sync.Once
	err      error
}

func (s *trackedSocket) Close() error {
	s.once.Do(func() {
		s.err = s.Conn.Close()
		s.registry.remove(s)
	})
	return s.err
}

func managedTLS(settings *internet.MemoryStreamConfig, dest xnet.Destination) (*tls.Config, error) {
	config := xraytls.ConfigFromStreamSettings(settings)
	if config == nil {
		return nil, unsupported("managed transport requires TLS")
	}
	client := config.GetTLSConfig(xraytls.WithDestination(dest), xraytls.WithNextProto("h2"))
	// Xray's default TLS ticket cache is process-wide. Do not retain client
	// session tickets from a different runtime or another outbound.
	client.ClientSessionCache = nil
	if config.EnableSessionResumption {
		client.ClientSessionCache = tls.NewLRUClientSessionCache(32)
	}
	return client, nil
}

func dialH2TLS(ctx context.Context, config *tls.Config, dial func(context.Context) (net.Conn, error)) (net.Conn, error) {
	return dialH2TLSClient(ctx, dial, func(raw net.Conn) net.Conn { return xraytls.Client(raw, config) })
}

func dialH2TLSClient(ctx context.Context, dial func(context.Context) (net.Conn, error), client func(net.Conn) net.Conn) (net.Conn, error) {
	conn, err := dial(ctx)
	if err != nil {
		return nil, err
	}
	secure := client(conn).(xraytls.Interface)
	if err := secure.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if secure.NegotiatedProtocol() != "h2" {
		_ = conn.Close()
		return nil, errors.New("TLS peer did not negotiate h2")
	}
	return secure, nil
}

func managedH2ALPN(protocols []string, xhttp bool) bool {
	if len(protocols) == 0 {
		return true
	}
	var h2, h1, h3 bool
	for _, protocol := range protocols {
		switch {
		case protocol == "h2" && !h2:
			h2 = true
		case protocol == "http/1.1" && xhttp && !h1:
			h1 = true
		case protocol == "h3" && xhttp && !h3:
			// Xray treats mixed ALPN as HTTP/2; h3 alone still requires QUIC.
			h3 = true
		default:
			return false
		}
	}
	return h2
}

func supportedXHTTPFingerprint(name string) bool {
	switch name {
	case "", "unsafe", "chrome", "firefox":
		return true
	default:
		return false
	}
}

func managedXHTTPDial(ctx context.Context, dest xnet.Destination, settings *internet.MemoryStreamConfig) (stat.Connection, error) {
	runtime := runtimeFromManagedContext(ctx)
	if runtime == nil || settings == nil {
		return nil, engine.ErrUnderlay
	}
	config, ok := settings.ProtocolSettings.(*splithttp.Config)
	if !ok {
		return nil, configError("XHTTP settings")
	}
	key := transportKey{protocol: managedXHTTPProtocol, dest: dest.String(), settings: settings}
	client, err := runtime.transports.get(key, func() (managedTransport, error) {
		tlsConfig, err := managedTLS(settings, dest)
		if err != nil {
			return nil, err
		}
		return newXHTTPTransport(config, dest, tlsConfig, runtime.transports.dial(dest), xraytls.ConfigFromStreamSettings(settings).Fingerprint)
	})
	if err != nil {
		return nil, err
	}
	return client.Dial(ctx)
}

func managedGRPCDial(ctx context.Context, dest xnet.Destination, settings *internet.MemoryStreamConfig) (stat.Connection, error) {
	runtime := runtimeFromManagedContext(ctx)
	if runtime == nil || settings == nil {
		return nil, engine.ErrUnderlay
	}
	config, ok := settings.ProtocolSettings.(*xgrpc.Config)
	if !ok {
		return nil, configError("gRPC settings")
	}
	key := transportKey{protocol: managedGRPCProtocol, dest: dest.String(), settings: settings}
	client, err := runtime.transports.get(key, func() (managedTransport, error) {
		tlsConfig, err := managedTLS(settings, dest)
		if err != nil {
			return nil, err
		}
		return newGRPCTransport(config, dest, tlsConfig, runtime.transports.dial(dest))
	})
	if err != nil {
		return nil, err
	}
	return client.Dial(ctx)
}

func validateManagedSender(sender *proxyman.SenderConfig) (string, error) {
	if sender == nil || sender.StreamSettings == nil {
		return "", configError("managed transport stream settings")
	}
	stream := sender.StreamSettings
	protocol := strings.ToLower(stream.ProtocolName)
	if protocol != "splithttp" && protocol != "grpc" {
		return "", nil
	}
	if stream.SocketSettings != nil && (stream.SocketSettings.DialerProxy != "" || stream.SocketSettings.Mark != 0 || stream.SocketSettings.Interface != "" || stream.SocketSettings.AddressPortStrategy != internet.AddressPortStrategy_None) {
		return "", unsupported("socket path override")
	}
	memory, err := internet.ToMemoryStreamConfig(stream)
	if err != nil {
		return "", configError("managed transport settings")
	}
	tlsSettings := xraytls.ConfigFromStreamSettings(memory)
	if tlsSettings == nil {
		return "", unsupported("managed transport requires TLS")
	}
	if !managedH2ALPN(tlsSettings.NextProtocol, protocol == "splithttp") {
		return "", unsupported("managed transport TLS ALPN")
	}
	if tlsSettings.MasterKeyLog != "" && tlsSettings.MasterKeyLog != "none" {
		return "", unsupported("TLS key logging")
	}
	if len(tlsSettings.EchConfigList) != 0 || len(tlsSettings.EchServerKeys) != 0 {
		return "", unsupported("managed transport ECH")
	}
	switch protocol {
	case "splithttp":
		fingerprint := tlsSettings.Fingerprint
		if !supportedXHTTPFingerprint(fingerprint) {
			return "", unsupported("TLS fingerprint")
		}
		// Xray's uTLS adapter does not carry these Go TLS settings across.
		if fingerprint != "" && fingerprint != "unsafe" && (tlsSettings.MinVersion != "" || tlsSettings.MaxVersion != "" ||
			tlsSettings.CipherSuites != "" || len(tlsSettings.CurvePreferences) != 0 || tlsSettings.EnableSessionResumption) {
			return "", unsupported("explicit XHTTP TLS settings with a ClientHello preset")
		}
		config, ok := memory.ProtocolSettings.(*splithttp.Config)
		if !ok {
			return "", configError("XHTTP settings")
		}
		if err := validateXHTTPSettings(config); err != nil {
			return "", err
		}
		return managedXHTTPProtocol, nil
	case "grpc":
		config, ok := memory.ProtocolSettings.(*xgrpc.Config)
		if !ok {
			return "", configError("gRPC settings")
		}
		if err := validateGRPCSettings(config); err != nil {
			return "", err
		}
		return managedGRPCProtocol, nil
	}
	return "", nil
}

func prepareManagedTransports(config *core.Config, rewrite bool) error {
	for _, outbound := range config.Outbound {
		if outbound.SenderSettings == nil {
			continue
		}
		message, err := outbound.SenderSettings.GetInstance()
		if err != nil {
			return configError("outbound sender settings")
		}
		sender, ok := message.(*proxyman.SenderConfig)
		if !ok {
			return configError("outbound sender settings")
		}
		if sender.StreamSettings == nil {
			continue
		}
		protocol, err := validateManagedSender(sender)
		if err != nil || protocol == "" {
			if err != nil {
				return err
			}
			continue
		}
		if err := validateManagedProxy(outbound.ProxySettings); err != nil {
			return err
		}
		if rewrite {
			original := sender.StreamSettings.ProtocolName
			sender.StreamSettings.ProtocolName = protocol
			for _, transport := range sender.StreamSettings.TransportSettings {
				if transport.ProtocolName == original {
					transport.ProtocolName = protocol
				}
			}
			outbound.SenderSettings = serial.ToTypedMessage(sender)
		}
	}
	return nil
}

func validateManagedProxy(settings *serial.TypedMessage) error {
	if settings == nil {
		return nil
	}
	message, err := settings.GetInstance()
	if err != nil {
		return configError("managed outbound proxy settings")
	}
	if cfg, ok := message.(*vlessout.Config); ok && cfg.GetVnext().GetUser().GetAccount() != nil {
		account, err := cfg.GetVnext().GetUser().GetAccount().GetInstance()
		if err != nil {
			return configError("VLESS account settings")
		}
		if v, ok := account.(*vless.Account); ok && (v.Testpre != 0 || v.Reverse != nil) {
			// These upstream workers can dial outside the incoming stream's
			// scope, so their shutdown would not be owned by this adapter.
			return unsupported("VLESS preconnect or reverse mode")
		}
	}
	return nil
}

func init() {
	common.Must(internet.RegisterTransportDialer(managedXHTTPProtocol, managedXHTTPDial))
	common.Must(internet.RegisterTransportDialer(managedGRPCProtocol, managedGRPCDial))
}
