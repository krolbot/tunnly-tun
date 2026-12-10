// SPDX-License-Identifier: Apache-2.0
package awg

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/krolbot/tunnly-tun/internal/engine"
	"golang.org/x/crypto/curve25519"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

const testProfile = `[Interface]
PrivateKey = AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=
Address = 10.7.0.2/24, fd00::2/64
DNS = 1.1.1.1, 2606:4700:4700::1111
MTU = 1400
Jc = 5
Jmin = 10
Jmax = 20
S1 = 15
H1 = 100-101

[Peer]
PublicKey = ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0A=
Endpoint = gateway.example:51820
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25

[Peer]
PublicKey = AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=
Endpoint = [2001:db8::1]:51821
AllowedIPs = fd00::/8`

func TestPreparePlanAndUAPI(t *testing.T) {
	profile, err := Prepare(testProfile)
	if err != nil {
		t.Fatal(err)
	}
	plan := profile.Plan()
	if got, want := strings.Join(plan.Addresses, ","), "10.7.0.2/24,fd00::2/64"; got != want {
		t.Fatalf("addresses = %q, want %q", got, want)
	}
	if got, want := strings.Join(plan.Routes, ","), "0.0.0.0/0,fd00::/8"; got != want {
		t.Fatalf("routes = %q, want %q", got, want)
	}
	if plan.MTU != 1400 || strings.Contains(strings.Join(append(plan.Addresses, plan.Routes...), ","), "AQID") {
		t.Fatal("network plan leaked a key or lost MTU")
	}
	uapi, _, err := profile.uapi(context.Background(), fakeUnderlay{})
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"jc=5", "jmin=10", "h1=100-101", "endpoint=203.0.113.10:51820", "allowed_ip=fd00::/8"} {
		if !strings.Contains(uapi, field) {
			t.Fatalf("UAPI missing %q:\n%s", field, uapi)
		}
	}
}

func TestPrepareRejectsInvalidFields(t *testing.T) {
	for _, replacement := range []string{
		"MTU = 1400\nMTU = 1300", "Unknown = x", "Address = invalid", "AllowedIPs = invalid",
	} {
		raw := strings.Replace(testProfile, "MTU = 1400", replacement, 1)
		if strings.Contains(replacement, "AllowedIPs") {
			raw = strings.Replace(testProfile, "AllowedIPs = 0.0.0.0/0", replacement, 1)
		}
		if _, err := Prepare(raw); !errors.Is(err, engine.ErrConfig) {
			t.Fatalf("Prepare(%q) error = %v", replacement, err)
		}
	}
}

func TestBindSecondSocketFailureClosesFirst(t *testing.T) {
	first, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	bind := &protectedBind{listen: func(_ string, _ int) (*net.UDPConn, int, error) {
		calls++
		if calls == 1 {
			return first, first.LocalAddr().(*net.UDPAddr).Port, nil
		}
		return nil, 0, errors.New("second socket failed")
	}}
	if _, _, err := bind.Open(0); err == nil {
		t.Fatal("Open succeeded")
	}
	_, _, err = first.ReadFromUDP(make([]byte, 1))
	if !errors.Is(err, net.ErrClosed) {
		t.Fatalf("first socket was not closed: %v", err)
	}
}

func TestStartBindFailureClosesAttemptPort(t *testing.T) {
	profile, err := Prepare(testProfile)
	if err != nil {
		t.Fatal(err)
	}
	port := &fakePort{closed: make(chan struct{})}
	bind := &fakeBind{openErr: errors.New("bind failed")}
	runtime, err := profile.start(context.Background(), port, fakeUnderlay{}, 0, bind)
	if runtime != nil || !errors.Is(err, engine.ErrStart) {
		t.Fatalf("Start = (%v, %v)", runtime, err)
	}
	select {
	case <-port.closed:
	default:
		t.Fatal("attempt port was not closed")
	}
	if bind.closed == 0 {
		t.Fatal("failed bind was not closed")
	}
}

func TestRuntimeReturnsPacketFromControlPeer(t *testing.T) {
	clientPrivate := testKey(1)
	serverPrivate := testKey(33)
	clientPublic := testPublicKey(t, clientPrivate)
	serverPublic := testPublicKey(t, serverPrivate)

	serverPort := newWireTestPort()
	serverBind := &protectedBind{underlay: fakeUnderlay{}}
	serverTun := &portTUN{port: serverPort, mtu: 1500, events: make(chan tun.Event)}
	server := device.NewDevice(serverTun, serverBind, &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf})
	defer server.Close()
	if err := server.IpcSet("private_key=" + testKeyHex(t, serverPrivate) + "\npublic_key=" + testKeyHex(t, clientPublic) + "\nallowed_ip=10.7.0.2/32\n\n"); err != nil {
		t.Fatal(err)
	}
	if err := server.Up(); err != nil {
		t.Fatal(err)
	}
	if serverBind.v4 == nil {
		t.Fatal("control peer did not open IPv4")
	}

	profile, err := Prepare(fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.7.0.2/24
MTU = 1500

[Peer]
PublicKey = %s
Endpoint = %s
AllowedIPs = 10.7.0.1/32`, clientPrivate, serverPublic, serverBind.v4.LocalAddr()))
	if err != nil {
		t.Fatal(err)
	}
	clientPort := newWireTestPort()
	runtime, err := profile.Start(context.Background(), clientPort, fakeUnderlay{}, 1500)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()

	request := testIPv4Packet(10, 7, 0, 2, 10, 7, 0, 1)
	clientPort.in <- request
	if got := waitWirePacket(t, serverPort.out); string(got) != string(request) {
		t.Fatalf("control peer received %x, want %x", got, request)
	}
	response := testIPv4Packet(10, 7, 0, 1, 10, 7, 0, 2)
	serverPort.in <- response
	if got := waitWirePacket(t, clientPort.out); string(got) != string(response) {
		t.Fatalf("client received %x, want %x", got, response)
	}
}

func TestRuntimeFailsOverToSecondResolvedAddress(t *testing.T) {
	clientPrivate := testKey(1)
	serverPrivate := testKey(33)
	clientPublic := testPublicKey(t, clientPrivate)
	serverPublic := testPublicKey(t, serverPrivate)

	serverPort := newWireTestPort()
	serverBind := &protectedBind{underlay: fakeUnderlay{}, listen: listenTestAddress(netip.MustParseAddr("127.0.0.2"))}
	serverTun := &portTUN{port: serverPort, mtu: 1500, events: make(chan tun.Event)}
	server := device.NewDevice(serverTun, serverBind, &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf})
	defer server.Close()
	if err := server.IpcSet("private_key=" + testKeyHex(t, serverPrivate) + "\npublic_key=" + testKeyHex(t, clientPublic) + "\nallowed_ip=10.7.0.2/32\n\n"); err != nil {
		t.Fatal(err)
	}
	if err := server.Up(); err != nil {
		t.Fatal(err)
	}
	serverAddress := serverBind.v4.LocalAddr().(*net.UDPAddr).AddrPort()

	profile, err := Prepare(fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.7.0.2/24
MTU = 1500
RekeyTimeout = 1

[Peer]
PublicKey = %s
Endpoint = gateway.example:%d
AllowedIPs = 10.7.0.1/32`, clientPrivate, serverPublic, serverAddress.Port()))
	if err != nil {
		t.Fatal(err)
	}
	clientPort := newWireTestPort()
	runtime, err := profile.Start(context.Background(), clientPort, addressesUnderlay{netip.MustParseAddr("127.0.0.1"), serverAddress.Addr()}, 1500)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()

	request := testIPv4Packet(10, 7, 0, 2, 10, 7, 0, 1)
	clientPort.in <- request
	select {
	case <-serverPort.out:
		t.Fatal("first handshake reached the second address")
	case <-time.After(500 * time.Millisecond):
	}
	if got := waitWirePacket(t, serverPort.out); string(got) != string(request) {
		t.Fatalf("failover peer received %x, want %x", got, request)
	}
	response := testIPv4Packet(10, 7, 0, 1, 10, 7, 0, 2)
	serverPort.in <- response
	if got := waitWirePacket(t, clientPort.out); string(got) != string(response) {
		t.Fatalf("failover client received %x, want %x", got, response)
	}
}

func TestMeasureHTTPSUsesFreshAWGAndUserspaceStack(t *testing.T) {
	clientPrivate := testKey(1)
	serverPrivate := testKey(33)
	clientPublic := testPublicKey(t, clientPrivate)
	serverPublic := testPublicKey(t, serverPrivate)

	serverPort, err := newProbeStack([]netip.Addr{netip.MustParseAddr("10.7.0.1")}, 1500)
	if err != nil {
		t.Fatal(err)
	}
	serverBind := &protectedBind{underlay: fakeUnderlay{}}
	serverTun := &portTUN{port: serverPort, mtu: 1500, events: make(chan tun.Event)}
	server := device.NewDevice(serverTun, serverBind, &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf})
	defer server.Close()
	if err := server.IpcSet("private_key=" + testKeyHex(t, serverPrivate) + "\npublic_key=" + testKeyHex(t, clientPublic) + "\nallowed_ip=10.7.0.2/32\n\n"); err != nil {
		t.Fatal(err)
	}
	if err := server.Up(); err != nil {
		t.Fatal(err)
	}

	local := netip.MustParseAddrPort("10.7.0.1:8443")
	listener, err := gonet.ListenTCP(serverPort.stack, probeAddress(local), probeProtocol(local.Addr()))
	if err != nil {
		t.Fatal(err)
	}
	certificate, roots := testCertificate(t, "probe.test")
	httpsServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/ok", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})}
	defer httpsServer.Close()
	serverTLSConfig := &tls.Config{Certificates: []tls.Certificate{certificate}}
	go func() { _ = httpsServer.Serve(tls.NewListener(listener, serverTLSConfig)) }()

	profile, err := Prepare(fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.7.0.2/24
MTU = 1500

[Peer]
PublicKey = %s
Endpoint = %s
AllowedIPs = 0.0.0.0/0`, clientPrivate, serverPublic, serverBind.v4.LocalAddr()))
	if err != nil {
		t.Fatal(err)
	}
	config := &tls.Config{RootCAs: roots}
	if elapsed, err := profile.measureHTTPS(context.Background(), fakeUnderlay{}, 1500, "https://probe.test:8443/ok", netip.MustParseAddr("10.7.0.1"), http.StatusNoContent, 3*time.Second, config); err != nil || elapsed <= 0 {
		t.Fatalf("MeasureHTTPS = (%v, %v)", elapsed, err)
	}
	// This fresh client uses the same peer identity. Let the server's
	// per-peer initiation flood window elapse before testing the HTTP status.
	time.Sleep(2 * device.HandshakeInitationRate)
	if _, err := profile.measureHTTPS(context.Background(), fakeUnderlay{}, 1500, "https://probe.test:8443/redirect", netip.MustParseAddr("10.7.0.1"), http.StatusNoContent, 3*time.Second, config); !errors.Is(err, engine.ErrProbe) {
		t.Fatalf("redirect was not rejected: %v", err)
	}
}

func testCertificate(t *testing.T, name string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		DNSNames:              []string{name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privateKey}))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	return certificate, roots
}

func testKey(first byte) string {
	key := make([]byte, 32)
	for i := range key {
		key[i] = first + byte(i)
	}
	return base64.StdEncoding.EncodeToString(key)
}

func testPublicKey(t *testing.T, private string) string {
	t.Helper()
	key, err := base64.StdEncoding.DecodeString(private)
	if err != nil {
		t.Fatal(err)
	}
	public, err := curve25519.X25519(key, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(public)
}

func testKeyHex(t *testing.T, key string) string {
	t.Helper()
	hex, err := keyHex(key)
	if err != nil {
		t.Fatal(err)
	}
	return hex
}

type wireTestPort struct {
	in, out chan []byte
	done    chan struct{}
	once    sync.Once
}

func newWireTestPort() *wireTestPort {
	return &wireTestPort{in: make(chan []byte, 4), out: make(chan []byte, 4), done: make(chan struct{})}
}
func (p *wireTestPort) ReadPacket(buffer []byte) (int, error) {
	select {
	case <-p.done:
		return 0, io.EOF
	case packet := <-p.in:
		return copy(buffer, packet), nil
	}
}
func (p *wireTestPort) WritePacket(packet []byte) error {
	select {
	case <-p.done:
		return io.EOF
	case p.out <- append([]byte(nil), packet...):
		return nil
	}
}
func (p *wireTestPort) Close() error { p.once.Do(func() { close(p.done) }); return nil }

func waitWirePacket(t *testing.T, packets <-chan []byte) []byte {
	t.Helper()
	select {
	case packet := <-packets:
		return packet
	case <-time.After(5 * time.Second):
		t.Fatal("packet did not return through AmneziaWG")
		return nil
	}
}

func testIPv4Packet(sourceA, sourceB, sourceC, sourceD, destinationA, destinationB, destinationC, destinationD byte) []byte {
	return []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, sourceA, sourceB, sourceC, sourceD, destinationA, destinationB, destinationC, destinationD}
}

type fakeUnderlay struct{}

func (fakeUnderlay) Protect(int) error { return nil }
func (fakeUnderlay) Resolve(context.Context, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
}

type addressesUnderlay []netip.Addr

func (addressesUnderlay) Protect(int) error { return nil }
func (u addressesUnderlay) Resolve(context.Context, string) ([]netip.Addr, error) {
	return u, nil
}

func listenTestAddress(address netip.Addr) func(string, int) (*net.UDPConn, int, error) {
	return func(network string, port int) (*net.UDPConn, int, error) {
		if network == "udp6" {
			return nil, 0, syscall.EAFNOSUPPORT
		}
		socket, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(netip.AddrPortFrom(address, uint16(port))))
		if err != nil {
			return nil, 0, err
		}
		return socket, socket.LocalAddr().(*net.UDPAddr).Port, nil
	}
}

type fakePort struct {
	closed chan struct{}
	once   sync.Once
}

func (p *fakePort) ReadPacket([]byte) (int, error) { <-p.closed; return 0, net.ErrClosed }
func (*fakePort) WritePacket([]byte) error         { return nil }
func (p *fakePort) Close() error                   { p.once.Do(func() { close(p.closed) }); return nil }

type fakeBind struct {
	openErr error
	closed  int
}

func (b *fakeBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) { return nil, 0, b.openErr }
func (b *fakeBind) Close() error                                    { b.closed++; return nil }
func (*fakeBind) SetMark(uint32) error                              { return nil }
func (*fakeBind) Send([][]byte, conn.Endpoint) error                { return nil }
func (*fakeBind) ParseEndpoint(string) (conn.Endpoint, error)       { return protectedEndpoint{}, nil }
func (*fakeBind) BatchSize() int                                    { return 1 }
