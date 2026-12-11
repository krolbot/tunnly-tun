// SPDX-License-Identifier: Apache-2.0
package xray

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/krolbot/tunnly-tun/internal/engine"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/transport/pipe"
	"golang.org/x/net/dns/dnsmessage"
)

func TestPrepareStartProbeAndOverride(t *testing.T) {
	caFile, certificate := testCertificate(t)
	t.Setenv("SSL_CERT_FILE", caFile)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certificate}})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	other := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	other.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}}
	other.StartTLS()
	defer other.Close()
	holding, released := make(chan struct{}, 2), make(chan struct{}, 2)
	aReady, aResume := make(chan struct{}), make(chan struct{})
	resumeA := sync.OnceFunc(func() { close(aResume) })
	defer resumeA()
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer connection.Close()
				request, err := http.ReadRequest(bufio.NewReader(connection))
				if err == nil {
					_ = request.Body.Close()
					if request.URL.Path == "/continuity" {
						close(aReady)
						<-aResume
					}
					if request.URL.Path == "/hold" {
						holding <- struct{}{}
						_, _ = io.Copy(io.Discard, connection)
						released <- struct{}{}
						return
					}
					if request.URL.Path == "/redirect" {
						_, _ = io.WriteString(connection, "HTTP/1.1 302 Found\r\nLocation: /probe\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
						return
					}
					_, _ = io.WriteString(connection, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
				}
			}()
		}
	}()

	profile, err := Prepare(testProfile(other.Listener.Addr().String()), "")
	if err != nil {
		t.Fatal(err)
	}
	port := &testPort{closed: make(chan struct{})}
	underlay := &testUnderlay{}
	runtime, err := profile.Start(context.Background(), port, underlay, 1500)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()

	candidates, err := runtime.Candidates("balance")
	if err != nil {
		t.Fatal(err)
	}
	if len(candidates) != 2 || candidates[0] != "out-a" || candidates[1] != "out-b" {
		t.Fatalf("unexpected candidates: %v", candidates)
	}
	if err := runtime.Override("balance", "out-b"); err != nil {
		t.Fatal(err)
	}
	if err := runtime.Override("balance", ""); err != nil {
		t.Fatal(err)
	}

	url := "https://" + listener.Addr().String() + "/probe"
	latency, err := runtime.Probe(context.Background(), "direct", url, http.StatusNoContent)
	if err != nil {
		t.Fatal(err)
	}
	if latency < 0 {
		t.Fatalf("negative latency: %v", latency)
	}
	// The URL targets A. Only B redirects to the server returning 202.
	if _, err := runtime.Probe(context.Background(), "out-a", url, http.StatusAccepted); !errors.Is(err, engine.ErrProbe) {
		t.Fatalf("A unexpectedly reached B: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	aDone := make(chan error, 1)
	go func() {
		_, err := runtime.Probe(ctx, "out-a", "https://"+listener.Addr().String()+"/continuity", http.StatusNoContent)
		aDone <- err
	}()
	select {
	case <-aReady:
	case <-ctx.Done():
		t.Fatal("A did not establish its connection")
	}
	if _, err := runtime.Probe(ctx, "out-b", url, http.StatusAccepted); err != nil {
		t.Fatalf("B did not reach its own server: %v", err)
	}
	resumeA()
	if err := <-aDone; err != nil {
		t.Fatalf("A did not complete on its existing connection after probing B: %v", err)
	}
	if _, err := runtime.Probe(context.Background(), "out-b", "https://127.0.0.2/probe", http.StatusAccepted); !errors.Is(err, engine.ErrProbe) {
		t.Fatalf("redirected socket accepted a certificate for the wrong IP: %v", err)
	}
	if _, err := runtime.Probe(context.Background(), "blocked", url, http.StatusNoContent); !errors.Is(err, engine.ErrProbe) {
		t.Fatalf("blocked outbound fell back: %v", err)
	}
	if _, err := runtime.Probe(context.Background(), "absent", url, 204); !errors.Is(err, engine.ErrNoCandidate) {
		t.Fatalf("unknown outbound: %v", err)
	}
	if _, err := runtime.Probe(context.Background(), "direct", url, 200); !errors.Is(err, engine.ErrProbe) {
		t.Fatalf("wrong HTTP status: %v", err)
	}
	holdURL := "https://" + listener.Addr().String() + "/hold"
	redirectURL := "https://" + listener.Addr().String() + "/redirect"
	if _, err := runtime.Probe(context.Background(), "direct", redirectURL, 204); !errors.Is(err, engine.ErrProbe) {
		t.Fatalf("redirect was followed: %v", err)
	}
	for _, want := range []error{engine.ErrCancelled, engine.ErrTimeout} {
		limit := 2 * time.Second
		if want == engine.ErrTimeout {
			limit = 250 * time.Millisecond
		}
		probeCtx, cancel := context.WithTimeout(context.Background(), limit)
		done := make(chan error, 1)
		go func() {
			_, err := runtime.Probe(probeCtx, "direct", holdURL, 204)
			done <- err
		}()
		select {
		case <-holding:
		case <-probeCtx.Done():
			cancel()
			t.Fatal("probe did not reach blocked read")
		}
		if want == engine.ErrCancelled {
			cancel()
		}
		if err := <-done; !errors.Is(err, want) {
			cancel()
			t.Fatalf("got %v, want %v", err, want)
		}
		cancel()
		select {
		case <-released:
		case <-time.After(2 * time.Second):
			t.Fatal("stalled probe left the outbound socket open")
		}
	}
	if _, err := runtime.Probe(context.Background(), "direct", url, 204); err != nil {
		t.Fatalf("core unusable after cancelled probes: %v", err)
	}
	underlay.mu.Lock()
	protected := underlay.protected
	underlay.mu.Unlock()
	if protected == 0 {
		t.Fatal("probe socket was not protected")
	}
}

func TestProbeInterruptsStalledXrayWrite(t *testing.T) {
	for _, want := range []error{engine.ErrCancelled, engine.ErrTimeout} {
		t.Run(want.Error(), func(t *testing.T) {
			// Use the same connection and pipe types as core.Dial. Fill the
			// uplink and leave the other end unread so ClientHello blocks.
			uplink, writer := pipe.New(pipe.WithSizeLimit(0))
			defer uplink.Interrupt()
			downlink, _ := pipe.New()
			conn := &writeObservedConn{
				Conn:    cnc.NewConnection(cnc.ConnectionInputMulti(writer), cnc.ConnectionOutputMulti(downlink)),
				started: make(chan struct{}),
			}
			if _, err := conn.Conn.Write([]byte("queued")); err != nil {
				t.Fatal(err)
			}
			limit := 2 * time.Second
			if want == engine.ErrTimeout {
				limit = 250 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), limit)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				done <- probeHTTPS(ctx, conn, &url.URL{Scheme: "https", Host: "probe.test"}, 204)
			}()
			select {
			case <-conn.started:
			case <-ctx.Done():
				t.Fatal("probe did not start writing")
			}
			if want == engine.ErrCancelled {
				cancel()
			}
			select {
			case err := <-done:
				if !errors.Is(err, want) {
					t.Fatalf("got %v, want %v", err, want)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("probe did not return after cancellation")
			}
			if _, err := conn.Conn.Write([]byte("closed")); !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("probe left the connection open: %v", err)
			}
		})
	}
}

type writeObservedConn struct {
	net.Conn
	started chan struct{}
	once    sync.Once
}

func (c *writeObservedConn) Write(data []byte) (int, error) {
	c.once.Do(func() { close(c.started) })
	return c.Conn.Write(data)
}

func TestPrepareRejectsUnsupportedTunMetadata(t *testing.T) {
	_, err := Prepare(`{"dns":{"servers":["192.0.2.53"]},"inbounds":[{"protocol":"tun","tag":"tun","settings":{"gateway":["10.0.0.1"]},"sniffing":{"domainsExcluded":["domain:example.com"]}}],"outbounds":[{"protocol":"freedom"}]}`, "")
	if !errors.Is(err, engine.ErrUnsupported) {
		t.Fatalf("got %v, want unsupported", err)
	}
}

func TestPacketStackRoutesTaggedTCPAndUDP(t *testing.T) {
	destination := testHostAddress(t)
	a := udpEcho(t, destination, "A:")
	b := udpEcho(t, destination, "B:")

	tcp, err := net.Listen("tcp4", net.JoinHostPort(destination.String(), "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	go func() {
		connection, err := tcp.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		request, err := http.ReadRequest(bufio.NewReader(connection))
		if err == nil {
			_ = request.Body.Close()
			_, _ = io.WriteString(connection, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
		}
	}()

	raw := strings.Replace(packetProfile(b.String()), `"settings":{"gateway":["10.0.0.1"]}`,
		`"settings":{"gateway":["10.0.0.1"]},"sniffing":{"enabled":true,"destOverride":["http"],"routeOnly":true}`, 1)
	raw = strings.Replace(raw, `"rules":[`, `"rules":[{"type":"field","inboundTag":["required-tun-tag"],"network":"tcp","domain":["full:packet.test"],"outboundTag":"packet-a"},`, 1)
	raw = strings.Replace(raw, `"balancerTag":"balance"`, `"network":"udp","balancerTag":"balance"`, 1)
	profile, err := Prepare(raw, "")
	if err != nil {
		t.Fatal(err)
	}
	port := newPacketTestPort()
	runtime, err := profile.Start(context.Background(), port, &testUnderlay{}, 1500)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	if err := runtime.Override("balance", "packet-a"); err != nil {
		t.Fatal(err)
	}

	source := netip.MustParseAddr("10.0.0.2")
	loopback := destination
	assertUDP := func(clientPort uint16, want string) {
		t.Helper()
		port.in <- ipv4Packet(source, loopback, 17, udpSegment(clientPort, a.Port(), []byte("request")))
		packet := waitPacket(t, port, func(packet []byte) bool {
			protocol, payload, ok := ipv4Payload(packet)
			return ok && protocol == 17 && len(payload) >= 8 && binary.BigEndian.Uint16(payload[2:4]) == clientPort
		})
		_, payload, _ := ipv4Payload(packet)
		if string(payload[8:]) != want || binary.BigEndian.Uint16(payload[0:2]) != a.Port() {
			t.Fatalf("UDP response %q from port %d, want %q from %d", payload[8:], binary.BigEndian.Uint16(payload[0:2]), want, a.Port())
		}
	}
	assertUDP(43001, "A:request")

	tcpAddress := tcp.Addr().(*net.TCPAddr)
	clientPort, clientSequence := uint16(43002), uint32(100)
	port.in <- ipv4Packet(source, loopback, 6, tcpSegment(source, loopback, clientPort, uint16(tcpAddress.Port), clientSequence, 0, 0x02, nil))
	packet := waitPacket(t, port, func(packet []byte) bool {
		protocol, payload, ok := ipv4Payload(packet)
		return ok && protocol == 6 && len(payload) >= 20 && binary.BigEndian.Uint16(payload[2:4]) == clientPort && payload[13]&0x12 == 0x12
	})
	_, payload, _ := ipv4Payload(packet)
	serverSequence := binary.BigEndian.Uint32(payload[4:8])
	port.in <- ipv4Packet(source, loopback, 6, tcpSegment(source, loopback, clientPort, uint16(tcpAddress.Port), clientSequence+1, serverSequence+1, 0x10, nil))
	port.in <- ipv4Packet(source, loopback, 6, tcpSegment(source, loopback, clientPort, uint16(tcpAddress.Port), clientSequence+1, serverSequence+1, 0x18, []byte("GET / HTTP/1.1\r\nHost: packet.test\r\nConnection: close\r\n\r\n")))

	var response bytes.Buffer
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	for !bytes.Contains(response.Bytes(), []byte("HTTP/1.1 200 OK")) {
		select {
		case packet := <-port.out:
			protocol, payload, ok := ipv4Payload(packet)
			if ok && protocol == 6 && len(payload) >= 20 && binary.BigEndian.Uint16(payload[2:4]) == clientPort {
				offset := int(payload[12]>>4) * 4
				if offset <= len(payload) {
					response.Write(payload[offset:])
				}
			}
		case <-deadline.C:
			t.Fatalf("TCP response did not return through tagged TUN: %q", response.Bytes())
		}
	}
	if err := runtime.Override("balance", "packet-b"); err != nil {
		t.Fatal(err)
	}
	assertUDP(43003, "B:request")
}

func TestPacketStackUsesRoutingScript(t *testing.T) {
	address := testHostAddress(t)
	echo := udpEcho(t, address, "script:")
	assets := t.TempDir()
	path := filepath.Join(assets, "route.lua")
	if err := os.WriteFile(path, []byte(`
function HandleRoute(ctx, inboundTag)
    if inboundTag == "required-tun-tag" then return "packet-b" end
end`), 0600); err != nil {
		t.Fatal(err)
	}
	raw, _, _ := strings.Cut(packetProfile(echo.String()), `"routing":`)
	profile, err := Prepare(raw+fmt.Sprintf(`"routing":{"script":%q}}`, path), assets)
	if err != nil {
		t.Fatal(err)
	}
	port := newPacketTestPort()
	runtime, err := profile.Start(context.Background(), port, &testUnderlay{}, 1500)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	const clientPort = 43004
	port.in <- ipv4Packet(netip.MustParseAddr("10.0.0.2"), address, 17, udpSegment(clientPort, 53, []byte("request")))
	packet := waitPacket(t, port, func(packet []byte) bool {
		protocol, payload, ok := ipv4Payload(packet)
		return ok && protocol == 17 && len(payload) >= 8 && binary.BigEndian.Uint16(payload[2:4]) == clientPort
	})
	_, payload, _ := ipv4Payload(packet)
	if string(payload[8:]) != "script:request" {
		t.Fatalf("unexpected scripted route: %q", payload[8:])
	}
}

func TestXrayRoutedDNS(t *testing.T) {
	server, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(testHostAddress(t), 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	const domain = "test.invalid"
	want := [4]byte{198, 51, 100, 17}
	go func() {
		var b [512]byte
		n, from, err := server.ReadFromUDPAddrPort(b[:])
		var msg dnsmessage.Message
		if err != nil || msg.Unpack(b[:n]) != nil || len(msg.Questions) != 1 || msg.Questions[0].Name.String() != domain+"." {
			return
		}
		q := msg.Questions[0]
		msg.Response, msg.RecursionAvailable = true, true
		msg.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 30}, Body: &dnsmessage.AResource{A: want}}}
		if response, err := msg.Pack(); err == nil {
			_, _ = server.WriteToUDPAddrPort(response, from)
		}
	}()
	// The resolver's configured IP is unreachable; its own inbound tag redirects it to the fixture.
	raw := strings.Replace(packetProfile(server.LocalAddr().String()), `"servers":["192.0.2.53"]`, `"servers":["192.0.2.53"],"tag":"test-dns"`, 1)
	raw = strings.Replace(raw, `"rules":[`, `"rules":[{"type":"field","inboundTag":["test-dns"],"outboundTag":"packet-b"},`, 1)
	p, err := Prepare(raw, "")
	if err != nil {
		t.Fatal(err)
	}
	r, err := p.Start(context.Background(), newPacketTestPort(), &testUnderlay{}, 1500)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	ips, _, err := r.instance.GetFeature(dns.ClientType()).(dns.Client).LookupIP(domain, dns.IPOption{IPv4Enable: true})
	if err != nil || len(ips) != 1 || !bytes.Equal(ips[0].To4(), want[:]) {
		t.Fatalf("routed DNS response: %v, %v", ips, err)
	}
}

func TestXrayRoutedDNSWithStaticBootstrap(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(netip.AddrPortFrom(testHostAddress(t), 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	const resolver, domain = "resolver.invalid", "request.invalid"
	want := [4]byte{198, 51, 100, 17}
	go func() {
		conn, err := listener.AcceptTCP()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		var size uint16
		if binary.Read(conn, binary.BigEndian, &size) != nil {
			return
		}
		wire := make([]byte, size)
		var msg dnsmessage.Message
		if _, err = io.ReadFull(conn, wire); err != nil || msg.Unpack(wire) != nil || len(msg.Questions) != 1 || msg.Questions[0].Name.String() != domain+"." {
			return
		}
		msg.Response = true
		msg.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: msg.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 30}, Body: &dnsmessage.AResource{A: want}}}
		if response, err := msg.Pack(); err == nil {
			_, _ = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(response))), response...))
		}
	}()
	addr := listener.Addr().(*net.TCPAddr).AddrPort()
	raw := strings.Replace(packetProfile(addr.String()), `"servers":["192.0.2.53"]`, fmt.Sprintf(`"servers":["tcp://%s:%d"],"hosts":{"%s":[%q]},"tag":"test-dns"`, resolver, addr.Port(), resolver, addr.Addr()), 1)
	raw = strings.Replace(raw, `"rules":[`, `"rules":[{"type":"field","inboundTag":["test-dns"],"domain":["full:resolver.invalid"],"outboundTag":"packet-a"},`, 1)
	p, err := Prepare(raw, "")
	if err != nil {
		t.Fatal(err)
	}
	r, err := p.Start(context.Background(), newPacketTestPort(), &testUnderlay{}, 1500)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	ips, _, err := r.instance.GetFeature(dns.ClientType()).(dns.Client).LookupIP(domain, dns.IPOption{IPv4Enable: true})
	if err != nil || len(ips) != 1 || !bytes.Equal(ips[0].To4(), want[:]) {
		t.Fatalf("routed DNS response: %v, %v", ips, err)
	}
}

func udpEcho(t *testing.T, address netip.Addr, label string) netip.AddrPort {
	t.Helper()
	socket, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(address, 0)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	go func() {
		buffer := make([]byte, 128)
		if n, peer, err := socket.ReadFromUDPAddrPort(buffer); err == nil {
			_, _ = socket.WriteToUDPAddrPort(append([]byte(label), buffer[:n]...), peer)
		}
	}()
	return socket.LocalAddr().(*net.UDPAddr).AddrPort()
}

func testHostAddress(t *testing.T) netip.Addr {
	t.Helper()
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err == nil && prefix.Addr().Is4() && !prefix.Addr().IsLoopback() && !prefix.Addr().IsLinkLocalUnicast() {
				return prefix.Addr()
			}
		}
	}
	t.Skip("no non-loopback IPv4 fixture address")
	return netip.Addr{}
}

func packetProfile(redirect string) string {
	return fmt.Sprintf(`{
		"dns":{"servers":["192.0.2.53"]},
		"inbounds":[{"protocol":"tun","tag":"required-tun-tag","settings":{"gateway":["10.0.0.1"]}}],
		"outbounds":[{"protocol":"blackhole","tag":"default-blocked"},{"protocol":"freedom","tag":"packet-a"},
			{"protocol":"freedom","tag":"packet-b","settings":{"redirect":%q}}],
		"routing":{"balancers":[{"tag":"balance","selector":["packet-"]}],
			"rules":[{"type":"field","inboundTag":["required-tun-tag"],"balancerTag":"balance"}]}
	}`, redirect)
}

type packetTestPort struct {
	in, out chan []byte
	closed  chan struct{}
	once    sync.Once
}

func newPacketTestPort() *packetTestPort {
	return &packetTestPort{in: make(chan []byte, 8), out: make(chan []byte, 32), closed: make(chan struct{})}
}
func (p *packetTestPort) ReadPacket(buffer []byte) (int, error) {
	select {
	case <-p.closed:
		return 0, io.EOF
	case packet := <-p.in:
		return copy(buffer, packet), nil
	}
}
func (p *packetTestPort) WritePacket(packet []byte) error {
	select {
	case <-p.closed:
		return io.EOF
	case p.out <- append([]byte(nil), packet...):
		return nil
	}
}
func (p *packetTestPort) Close() error { p.once.Do(func() { close(p.closed) }); return nil }

func waitPacket(t *testing.T, port *packetTestPort, matches func([]byte) bool) []byte {
	t.Helper()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for {
		select {
		case packet := <-port.out:
			if matches(packet) {
				return packet
			}
		case <-timer.C:
			t.Fatal("expected packet did not return through TUN")
		}
	}
}

func ipv4Packet(source, destination netip.Addr, protocol byte, payload []byte) []byte {
	packet := make([]byte, 20+len(payload))
	packet[0], packet[8], packet[9] = 0x45, 64, protocol
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	copy(packet[12:16], source.AsSlice())
	copy(packet[16:20], destination.AsSlice())
	binary.BigEndian.PutUint16(packet[10:12], checksum(packet[:20]))
	copy(packet[20:], payload)
	return packet
}

func ipv4Payload(packet []byte) (byte, []byte, bool) {
	if len(packet) < 20 || packet[0]>>4 != 4 {
		return 0, nil, false
	}
	header := int(packet[0]&0x0f) * 4
	length := int(binary.BigEndian.Uint16(packet[2:4]))
	if header < 20 || header > length || length > len(packet) {
		return 0, nil, false
	}
	return packet[9], packet[header:length], true
}

func udpSegment(source, destination uint16, payload []byte) []byte {
	segment := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(segment[0:2], source)
	binary.BigEndian.PutUint16(segment[2:4], destination)
	binary.BigEndian.PutUint16(segment[4:6], uint16(len(segment)))
	copy(segment[8:], payload)
	return segment
}

func tcpSegment(source, destination netip.Addr, sourcePort, destinationPort uint16, sequence, acknowledgement uint32, flags byte, payload []byte) []byte {
	segment := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(segment[0:2], sourcePort)
	binary.BigEndian.PutUint16(segment[2:4], destinationPort)
	binary.BigEndian.PutUint32(segment[4:8], sequence)
	binary.BigEndian.PutUint32(segment[8:12], acknowledgement)
	segment[12], segment[13] = 0x50, flags
	binary.BigEndian.PutUint16(segment[14:16], 65535)
	copy(segment[20:], payload)
	pseudo := make([]byte, 12+len(segment))
	copy(pseudo[0:4], source.AsSlice())
	copy(pseudo[4:8], destination.AsSlice())
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(segment)))
	copy(pseudo[12:], segment)
	binary.BigEndian.PutUint16(segment[16:18], checksum(pseudo))
	return segment
}

func checksum(data []byte) uint16 {
	var sum uint32
	for len(data) > 1 {
		sum += uint32(binary.BigEndian.Uint16(data[:2]))
		data = data[2:]
	}
	if len(data) == 1 {
		sum += uint32(data[0]) << 8
	}
	for sum>>16 != 0 {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

type testPort struct {
	closed chan struct{}
	once   sync.Once
}

func (p *testPort) ReadPacket([]byte) (int, error) {
	<-p.closed
	return 0, io.EOF
}
func (*testPort) WritePacket([]byte) error { return nil }
func (p *testPort) Close() error {
	p.once.Do(func() { close(p.closed) })
	return nil
}

type testUnderlay struct {
	mu        sync.Mutex
	protected int
}

func (u *testUnderlay) Protect(int) error {
	u.mu.Lock()
	u.protected++
	u.mu.Unlock()
	return nil
}
func (*testUnderlay) Resolve(context.Context, string) ([]netip.Addr, error) { return nil, nil }

func testProfile(redirect string) string {
	return fmt.Sprintf(`{
		"dns":{"servers":["192.0.2.53"]},
		"inbounds":[{"protocol":"tun","tag":"tun","settings":{"gateway":["10.0.0.1"]}}],
		"outbounds":[
			{"protocol":"freedom","tag":"direct"},
			{"protocol":"freedom","tag":"out-a"},
			{"protocol":"freedom","tag":"out-b","settings":{"redirect":%q}},
			{"protocol":"blackhole","tag":"blocked"}
		],
		"routing":{
			"balancers":[{"tag":"balance","selector":["out-"]}],
			"rules":[{"type":"field","inboundTag":["tun"],"balancerTag":"balance"}]
		}
	}`, redirect)
}

func testCertificate(t *testing.T) (string, tls.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return caFile, certificate
}
