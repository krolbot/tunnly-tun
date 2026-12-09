// SPDX-License-Identifier: Apache-2.0
package xray

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	xgrpc "github.com/xtls/xray-core/transport/internet/grpc"
	"github.com/xtls/xray-core/transport/internet/grpc/encoding"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
)

func TestGRPCTransportUsesOwnedTLSHTTP2Connection(t *testing.T) {
	listener, roots, observed := grpcTransportServer(t)
	port := listener.Addr().(*net.TCPAddr).Port
	destination := xnet.TCPDestination(xnet.DomainAddress("unresolved.invalid"), xnet.Port(port))
	var dials atomic.Int32
	dial := func(ctx context.Context) (net.Conn, error) {
		dials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
	}
	newTransport := func(multi bool) *grpcTransport {
		t.Helper()
		transport, err := newGRPCTransport(&xgrpc.Config{
			Authority:   "authority.test",
			ServiceName: "/edge/service/tun|multi",
			MultiMode:   multi,
		}, destination, &tls.Config{RootCAs: roots, ServerName: "grpc.test"}, dial)
		if err != nil {
			t.Fatal(err)
		}
		return transport
	}

	normal := newTransport(false)
	first, err := normal.Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	assertGRPCEcho(t, first, "normal")
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	// Closing one flow must cancel only its stream, not the shared ClientConn.
	cancelled, err := normal.Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	live, err := normal.Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := cancelled.Close(); err != nil {
		t.Fatal(err)
	}
	assertGRPCEcho(t, live, "sibling")
	if err := live.Close(); err != nil {
		t.Fatal(err)
	}
	closeGRPCTransport(t, normal)

	multi := newTransport(true)
	connection, err := multi.Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	assertGRPCEcho(t, connection, "multi")
	if err := connection.Close(); err != nil {
		t.Fatal(err)
	}
	closeGRPCTransport(t, multi)

	if got := dials.Load(); got != 2 {
		t.Fatalf("raw dialer calls = %d, want one per transport", got)
	}
	observed.assert(t, 4)
}

func TestGRPCTransportRejectsInvalidSettingsBeforeDial(t *testing.T) {
	destination := xnet.TCPDestination(xnet.DomainAddress("example.invalid"), 443)
	dial := func(context.Context) (net.Conn, error) { t.Fatal("dial called"); return nil, nil }
	if err := validateGRPCSettings(nil); err == nil {
		t.Fatal("nil settings accepted")
	}
	if _, err := newGRPCTransport(&xgrpc.Config{}, destination, &tls.Config{}, dial); err == nil {
		t.Fatal("empty service name accepted")
	}
	if _, err := newGRPCTransport(&xgrpc.Config{ServiceName: "tunnel"}, destination, &tls.Config{NextProtos: []string{"http/1.1"}}, dial); err == nil {
		t.Fatal("non-HTTP/2 ALPN accepted")
	}
}

func closeGRPCTransport(t *testing.T, transport *grpcTransport) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- transport.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("gRPC ClientConn.Close did not return")
	}
}

func assertGRPCEcho(t *testing.T, connection net.Conn, payload string) {
	t.Helper()
	if _, err := connection.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, len(payload))
	if _, err := io.ReadFull(connection, response); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(response, []byte(payload)) {
		t.Fatalf("response = %q, want %q", response, payload)
	}
}

type grpcTransportObserver struct {
	encoding.UnimplementedGRPCServiceServer
	mu      sync.Mutex
	entries []grpcTransportEntry
}

type grpcTransportEntry struct {
	authority string
	sni       string
	alpn      string
}

func (s *grpcTransportObserver) Tun(stream encoding.GRPCService_TunServer) error {
	s.record(stream.Context())
	for {
		hunk, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if err := stream.Send(&encoding.Hunk{Data: hunk.Data}); err != nil {
			return err
		}
	}
}

func (s *grpcTransportObserver) TunMulti(stream encoding.GRPCService_TunMultiServer) error {
	s.record(stream.Context())
	for {
		hunk, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if err := stream.Send(&encoding.MultiHunk{Data: hunk.Data}); err != nil {
			return err
		}
	}
}

func (s *grpcTransportObserver) record(ctx context.Context) {
	entry := grpcTransportEntry{}
	if values, ok := metadata.FromIncomingContext(ctx); ok {
		entry.authority = values.Get(":authority")[0]
	}
	if peer, ok := peer.FromContext(ctx); ok {
		if info, ok := peer.AuthInfo.(credentials.TLSInfo); ok {
			entry.sni = info.State.ServerName
			entry.alpn = info.State.NegotiatedProtocol
		}
	}
	s.mu.Lock()
	s.entries = append(s.entries, entry)
	s.mu.Unlock()
}

func (s *grpcTransportObserver) assert(t *testing.T, minimum int) {
	t.Helper()
	s.mu.Lock()
	entries := append([]grpcTransportEntry(nil), s.entries...)
	s.mu.Unlock()
	if len(entries) < minimum {
		t.Fatalf("streams = %d, want at least %d", len(entries), minimum)
	}
	for _, entry := range entries {
		if entry.authority != "authority.test" || entry.sni != "grpc.test" || entry.alpn != "h2" {
			t.Fatalf("authority/SNI/ALPN = %q/%q/%q", entry.authority, entry.sni, entry.alpn)
		}
	}
}

func grpcTransportServer(t *testing.T) (net.Listener, *x509.CertPool, *grpcTransportObserver) {
	t.Helper()
	certificate, roots := grpcTransportCertificate(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	observer := &grpcTransportObserver{}
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{"h2"}})))
	encoding.RegisterGRPCServiceServerX(server, observer, "edge/service", "tun", "multi")
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		_ = listener.Close()
	})
	return listener, roots, observer
}

func grpcTransportCertificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "grpc.test"},
		DNSNames:              []string{"grpc.test"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	return certificate, roots
}
