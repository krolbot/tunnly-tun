// SPDX-License-Identifier: Apache-2.0
package xray

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/krolbot/tunnly-tun/internal/engine"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	"github.com/xtls/xray-core/transport/internet/stat"
	xraytls "github.com/xtls/xray-core/transport/internet/tls"
)

func TestXHTTPTransportTLSH2Modes(t *testing.T) {
	certificate, _ := cert.MustGenerate(nil, cert.CommonName("xhttp.test"), cert.DNSNames("xhttp.test"))
	certPEM, keyPEM := certificate.ToPEM()
	port := tcp.PickPort()
	listener, err := splithttp.ListenXH(context.Background(), xnet.LocalHostIP, port, &internet.MemoryStreamConfig{
		ProtocolName: "splithttp",
		ProtocolSettings: &splithttp.Config{
			Host: "xhttp.test", Path: "/xhttp", Mode: "auto", UplinkDataPlacement: "auto",
		},
		SecurityType: "tls",
		SecuritySettings: &xraytls.Config{
			Certificate:      []*xraytls.Certificate{{Certificate: certPEM, Key: keyPEM, OneTimeLoading: true}},
			NextProtocol:     []string{"h2"},
			RejectUnknownSni: true,
		},
	}, func(conn stat.Connection) {
		go func() {
			defer conn.Close()
			buffer := make([]byte, 256)
			for {
				n, err := conn.Read(buffer)
				if n > 0 {
					if _, writeErr := conn.Write(append([]byte("reply:"), buffer[:n]...)); writeErr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}()
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	roots := x509.NewCertPool()
	parsed, err := x509.ParseCertificate(certificate.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(parsed)
	clientTLS := &tls.Config{RootCAs: roots, ServerName: "xhttp.test", NextProtos: []string{"h2", "http/1.1"}}
	destination := xnet.TCPDestination(xnet.LocalHostIP, port)

	for _, test := range []struct{ mode, placement string }{
		{mode: "auto"},
		{mode: "packet-up"},
		{mode: "packet-up", placement: "header"},
		{mode: "packet-up", placement: "cookie"},
		{mode: "stream-up"},
		{mode: "stream-one"},
	} {
		name := test.mode
		if test.placement != "" {
			name += "-" + test.placement
		}
		t.Run(name, func(t *testing.T) {
			var dials atomic.Int32
			transport, err := newXHTTPTransport(&splithttp.Config{Host: "xhttp.test", Path: "/xhttp", Mode: test.mode, UplinkDataPlacement: test.placement, Xmux: &splithttp.XmuxConfig{HMaxRequestTimes: &splithttp.RangeConfig{From: 1, To: 1}}}, destination, clientTLS, func(ctx context.Context) (net.Conn, error) {
				dials.Add(1)
				return (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
			}, "firefox")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = transport.Close() })

			first, err := transport.Dial(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			second, err := transport.Dial(context.Background())
			if err != nil {
				_ = first.Close()
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = first.Close(); _ = second.Close() })
			if _, err := first.Write([]byte("first")); err != nil {
				t.Fatal(err)
			}
			if _, err := second.Write([]byte("second")); err != nil {
				t.Fatal(err)
			}
			if err := first.Close(); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len("reply:second"))
			read := make(chan error, 1)
			go func() { _, err := io.ReadFull(second, got); read <- err }()
			select {
			case err := <-read:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("second HTTP/2 stream did not survive sibling cancellation")
			}
			if string(got) != "reply:second" {
				t.Fatalf("response = %q", got)
			}
			if dials.Load() < 2 {
				t.Fatal("XMUX request budget did not rotate the protected connections")
			}
			if err := transport.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := transport.Dial(context.Background()); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("Dial after Close = %v", err)
			}
		})
	}
}

func TestXHTTPTransportRejectsUnsupportedBeforeDial(t *testing.T) {
	destination := xnet.TCPDestination(xnet.LocalHostIP, 443)
	for _, cfg := range []*splithttp.Config{
		{Mode: "h2c"},
		{Mode: "packet-up", DownloadSettings: &internet.StreamConfig{}},
		{Mode: "packet-up", ScMaxEachPostBytes: &splithttp.RangeConfig{From: 0, To: 1}},
		{Mode: "packet-up", ScMaxEachPostBytes: &splithttp.RangeConfig{From: 1, To: 17 << 20}},
		{Mode: "packet-up", ScMinPostsIntervalMs: &splithttp.RangeConfig{From: 12, To: 4}},
		{Mode: "packet-up", H2Params: []byte(`{"unsupported":1}`)},
	} {
		called := false
		_, err := newXHTTPTransport(cfg, destination, &tls.Config{}, func(context.Context) (net.Conn, error) {
			called = true
			return nil, errors.New("unexpected dial")
		}, "")
		if !errors.Is(err, engine.ErrUnsupported) || called {
			t.Fatalf("cfg %#v: err=%v dial=%t", cfg, err, called)
		}
	}
	_, err := newXHTTPTransport(&splithttp.Config{Mode: "packet-up"}, destination, &tls.Config{NextProtos: []string{"http/1.1"}}, func(context.Context) (net.Conn, error) {
		return nil, errors.New("unexpected dial")
	}, "")
	if !errors.Is(err, engine.ErrUnsupported) {
		t.Fatalf("HTTP/1.1 ALPN: %v", err)
	}
}

func BenchmarkXHTTPPacketRequestBuffer(b *testing.B) {
	data := make([]byte, 64<<10)
	cfg := &splithttp.Config{Mode: "packet-up", UplinkDataPlacement: "body"}
	for _, variant := range []struct {
		name    string
		payload func() buf.MultiBuffer
	}{
		{name: "previous-merge", payload: func() buf.MultiBuffer { return buf.MergeBytes(nil, data) }},
		{name: "unmanaged-source", payload: func() buf.MultiBuffer { return buf.MultiBuffer{buf.FromBytes(data)} }},
	} {
		b.Run(variant.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				request := &http.Request{URL: &url.URL{Path: "/xhttp"}}
				if err := cfg.FillPacketRequest(request, "session", "1", variant.payload()); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestXHTTPPacketIntervalCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	conn := &xhttpConn{ctx: ctx, transport: &xhttpTransport{cfg: &splithttp.Config{
		ScMinPostsIntervalMs: &splithttp.RangeConfig{From: 60000, To: 60000},
	}}}
	if err := conn.waitPacketInterval(); err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	go func() { finished <- conn.waitPacketInterval() }()
	cancel()
	select {
	case err := <-finished:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("packet interval: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("packet interval did not stop on context cancellation")
	}
}
