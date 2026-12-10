// SPDX-License-Identifier: Apache-2.0
package awg

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	"github.com/krolbot/tunnly-tun/internal/engine"
)

// MeasureHTTPS starts a fresh AmneziaWG runtime and measures through response
// headers. It includes userspace-stack and AWG startup, handshake, TCP, TLS,
// and the request; it excludes cleanup. destination is a numeric tunnel target,
// while rawURL supplies the independent HTTPS host for SNI and Host.
func (p *Profile) MeasureHTTPS(ctx context.Context, underlay engine.Underlay, mtu int, rawURL string, destination netip.Addr, status int, timeout time.Duration) (time.Duration, error) {
	return p.measureHTTPS(ctx, underlay, mtu, rawURL, destination, status, timeout, nil)
}

func (p *Profile) measureHTTPS(ctx context.Context, underlay engine.Underlay, mtu int, rawURL string, destination netip.Addr, status int, timeout time.Duration, tlsConfig *tls.Config) (elapsed time.Duration, err error) {
	target, port, err := measureTarget(rawURL, status)
	if err != nil {
		return 0, err
	}
	if timeout <= 0 || !destination.IsValid() || destination.Zone() != "" || destination.IsUnspecified() || destination.IsMulticast() || underlay == nil {
		return 0, engine.ErrConfig
	}
	if err := ctx.Err(); err != nil {
		return 0, startContextError(err)
	}
	addresses, err := p.measureAddresses(destination)
	if err != nil {
		return 0, err
	}
	if mtu <= 0 {
		mtu = p.mtu
	}
	if mtu <= 0 {
		return 0, engine.ErrConfig
	}

	started := time.Now()
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	packets, err := newProbeStack(addresses, mtu)
	if err != nil {
		return 0, err
	}
	runtime, err := p.Start(probeCtx, packets, underlay, mtu)
	if err != nil {
		var cleanup error
		if runtime != nil {
			cleanup = runtime.Close()
		} else {
			cleanup = packets.Close()
		}
		if cleanup != nil {
			return 0, errors.Join(err, engine.ErrUnconfirmed, cleanup)
		}
		return 0, err
	}
	defer func() {
		if closeErr := runtime.Close(); closeErr != nil {
			elapsed = 0
			err = errors.Join(err, engine.ErrUnconfirmed, closeErr)
		}
	}()

	connection, err := packets.dial(probeCtx, netip.AddrPortFrom(destination.Unmap(), port))
	if err != nil {
		return 0, measureContextError(probeCtx)
	}
	defer connection.Close()
	stop := context.AfterFunc(probeCtx, func() { _ = connection.Close() })
	defer stop()

	if tlsConfig == nil {
		tlsConfig = &tls.Config{}
	} else {
		tlsConfig = tlsConfig.Clone()
	}
	if tlsConfig.ServerName == "" {
		tlsConfig.ServerName = target.Hostname()
	}
	if tlsConfig.MinVersion < tls.VersionTLS12 {
		tlsConfig.MinVersion = tls.VersionTLS12
	}
	tlsConnection := tls.Client(connection, tlsConfig)
	if err := tlsConnection.HandshakeContext(probeCtx); err != nil {
		return 0, measureContextError(probeCtx)
	}
	request := &http.Request{Method: http.MethodGet, URL: target, Host: target.Host, Close: true}
	if err := request.Write(tlsConnection); err != nil {
		return 0, measureContextError(probeCtx)
	}
	response, err := http.ReadResponse(bufio.NewReader(io.LimitReader(tlsConnection, 64<<10)), request)
	if err != nil {
		return 0, measureContextError(probeCtx)
	}
	elapsed = time.Since(started)
	_ = connection.Close() // Do not wait to drain a response body.
	_ = response.Body.Close()
	if probeCtx.Err() != nil {
		return 0, measureContextError(probeCtx)
	}
	if !measureStatus(response.StatusCode, status) {
		return 0, engine.ErrProbe
	}
	return elapsed, nil
}

func measureStatus(got, want int) bool { return got == want && got/100 != 3 }

func measureTarget(rawURL string, status int) (*url.URL, uint16, error) {
	target, err := url.Parse(rawURL)
	if err != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil || target.Fragment != "" {
		return nil, 0, engine.ErrConfig
	}
	if status < 100 || status > 599 {
		return nil, 0, engine.ErrConfig
	}
	port := uint64(443)
	if target.Port() != "" {
		port, err = strconv.ParseUint(target.Port(), 10, 16)
		if err != nil || port == 0 {
			return nil, 0, engine.ErrConfig
		}
	}
	return target, uint16(port), nil
}

func (p *Profile) measureAddresses(destination netip.Addr) ([]netip.Addr, error) {
	addresses := make([]netip.Addr, 0, len(p.addresses))
	for _, raw := range p.addresses {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, engine.ErrConfig
		}
		address := prefix.Addr().Unmap()
		addresses = append(addresses, address)
	}
	for _, address := range addresses {
		if address.Is4() == destination.Unmap().Is4() {
			return addresses, nil
		}
	}
	return nil, engine.ErrConfig
}

func measureContextError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return startContextError(err)
	}
	return engine.ErrProbe
}
