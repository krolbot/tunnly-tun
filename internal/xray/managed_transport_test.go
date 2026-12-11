// SPDX-License-Identifier: Apache-2.0
package xray

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/krolbot/tunnly-tun/internal/engine"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/testing/servers/tcp"
	"golang.org/x/net/dns/dnsmessage"
)

func TestManagedNativeProfileTrafficAndRestart(t *testing.T) {
	host := testHostAddress(t)
	for _, tc := range []struct{ network, settings, serverSettings string }{
		{"xhttp", `{"host":"gateway.invalid","path":"/edge","mode":"auto"}`, `{"host":"gateway.invalid","path":"/edge"}`},
		{"splithttp", `{"host":"gateway.invalid","path":"/edge","mode":"packet-up","extra":{"xmux":{"hMaxRequestTimes":1},"noSSEHeader":false,"scStreamUpServerSecs":"20-80","scMaxEachPostBytes":"1536-6144","scMinPostsIntervalMs":"4-18","scMaxBufferedPosts":32,"serverMaxHeaderBytes":32768,"sessionIDTable":"Base62","sessionIDLength":"16-32","sessionIDPlacement":"cookie","seqPlacement":"query"}}`, `{"host":"gateway.invalid","path":"/edge","sessionIDPlacement":"cookie","seqPlacement":"query"}`},
		{"xhttp", `{"host":"gateway.invalid","path":"/edge","mode":"stream-up"}`, `{"host":"gateway.invalid","path":"/edge"}`},
		{"xhttp", `{"host":"gateway.invalid","path":"/edge","mode":"stream-one"}`, `{"host":"gateway.invalid","path":"/edge"}`},
		{"grpc", `{"serviceName":"/edge/pipe|batch","authority":"gateway.invalid"}`, `{"serviceName":"/edge/pipe|batch"}`},
		{"grpc", `{"serviceName":"/edge/pipe|batch","authority":"gateway.invalid","multiMode":true}`, `{"serviceName":"/edge/pipe|batch"}`},
	} {
		t.Run(tc.network+"/"+tc.settings, func(t *testing.T) {
			profile := nativeManagedProfile(t, host, tc.network, tc.settings, tc.serverSettings)
			var previous *nativeTestUnderlay
			var oldCalls int32
			for range 2 {
				underlay := &nativeTestUnderlay{}
				packets := newPacketTestPort()
				runtime, err := profile.Start(context.Background(), packets, underlay, 1500)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = runtime.Close() })
				assertManagedTCP(t, host, runtime)
				assertManagedDNS(t, host, packets)
				if previous == nil {
					assertManagedProbeCancellation(t, host, runtime)
				}
				if underlay.lookups.Load() == 0 {
					t.Fatal("gateway lookup did not use this runtime's underlay")
				}
				if err := runtime.Close(); err != nil {
					t.Fatal(err)
				}
				if len(runtime.transports.clients) != 0 || len(runtime.transports.sockets) != 0 {
					t.Fatal("runtime retained clients or sockets after Close")
				}
				if previous != nil && previous.lookups.Load() != oldCalls {
					t.Fatal("stopped runtime made a new gateway lookup during restart")
				}
				previous, oldCalls = underlay, underlay.lookups.Load()
			}
		})
	}
}

func nativeManagedProfile(t *testing.T, host netip.Addr, network, settings, serverSettings string) *Profile {
	t.Helper()
	// Use a disposable stock Xray VLESS server and an in-memory certificate.
	const id = "d4580bbc-fbce-480f-a5e2-d4401b7ed9f1"
	leaf, _ := cert.MustGenerate(nil, cert.CommonName("gateway.invalid"), cert.DNSNames("gateway.invalid"))
	certPEM, keyPEM := leaf.ToPEM()
	lines := func(data []byte) []string { return strings.Split(strings.TrimSpace(string(data)), "\n") }
	certificate, err := json.Marshal(lines(certPEM))
	if err != nil {
		t.Fatal(err)
	}
	key, err := json.Marshal(lines(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	port := tcp.PickPort()
	server := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"port":%d,"listen":"127.0.0.1","protocol":"vless","settings":{"clients":[{"id":%q}],"decryption":"none"},"streamSettings":{"network":%q,"security":"tls",%q:%s,"tlsSettings":{"alpn":["h2"],"rejectUnknownSni":true,"certificates":[{"certificate":%s,"key":%s,"oneTimeLoading":true}]}}}],"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":[%q]},{"action":"block"}]}}]}`, port, id, network, network+"Settings", serverSettings, certificate, key, host.String()+"/32")
	instance, err := core.StartInstance("json", []byte(server))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	tlsOptions := `"alpn":["h2"]`
	if network == "splithttp" {
		tlsOptions = `"alpn":["h3","h2","http/1.1"],"fingerprint":"firefox"`
	}
	client := fmt.Sprintf(`{"dns":{"servers":["192.0.2.53"]},"inbounds":[{"protocol":"tun","tag":"tun","settings":{"gateway":["10.0.0.1"]}}],"outbounds":[{"protocol":"blackhole","tag":"fail-closed"},{"tag":"protected","protocol":"vless","settings":{"address":"gateway.invalid","port":%d,"id":%q,"encryption":"none"},"streamSettings":{"network":%q,"security":"tls",%q:%s,"tlsSettings":{"serverName":"gateway.invalid",%s,"certificates":[{"usage":"verify","certificate":%s}]}}}],"routing":{"rules":[{"type":"field","inboundTag":["tun"],"outboundTag":"protected"}]}}`, port, id, network, network+"Settings", settings, tlsOptions, certificate)
	profile, err := Prepare(client, "")
	if err != nil {
		t.Fatal(err)
	}
	return profile
}

func assertManagedTCP(t *testing.T, host netip.Addr, runtime *Runtime) {
	t.Helper()
	conn, closeConn := openManagedTCP(t, host, runtime)
	defer closeConn()
	assertManagedTCPEcho(t, conn)
}

func openManagedTCP(t *testing.T, host netip.Addr, runtime *Runtime) (net.Conn, func()) {
	t.Helper()
	listener, err := net.Listen("tcp4", net.JoinHostPort(host.String(), "0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		c, err := listener.Accept()
		if err == nil {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(8 * time.Second))
			var b [4]byte
			for {
				if _, err := io.ReadFull(c, b[:]); err != nil || string(b[:]) != "ping" {
					return
				}
				if _, err := io.WriteString(c, "pong"); err != nil {
					return
				}
			}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	t.Cleanup(cancel)
	ctx, release := runtime.requestContext(ctx)
	t.Cleanup(release)
	c, err := core.Dial(session.SetForcedOutboundTagToContext(ctx, "protected"), runtime.instance, xnet.TCPDestination(xnet.IPAddress(host.AsSlice()), xnet.Port(listener.Addr().(*net.TCPAddr).Port)))
	if err != nil {
		t.Fatal(err)
	}
	context.AfterFunc(ctx, func() { _ = c.Close() })
	return c, func() {
		_ = c.Close()
		release()
		cancel()
	}
}

func assertManagedTCPEcho(t *testing.T, c net.Conn) {
	t.Helper()
	if _, err := io.WriteString(c, "ping"); err != nil {
		t.Fatal(err)
	}
	var response [4]byte
	if _, err := io.ReadFull(c, response[:]); err != nil || string(response[:]) != "pong" {
		t.Fatalf("VLESS TCP response = %q, err=%v", response, err)
	}
}

func assertManagedProbeCancellation(t *testing.T, host netip.Addr, runtime *Runtime) {
	t.Helper()
	live, closeLive := openManagedTCP(t, host, runtime)
	defer closeLive()
	assertManagedTCPEcho(t, live)
	listener, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(netip.AddrPortFrom(host, 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	deadline := time.Now().Add(5 * time.Second)
	if err := listener.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := runtime.Probe(ctx, "protected", "https://"+listener.Addr().String()+"/hold", 204)
		result <- err
	}()
	peer, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if err := peer.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	// Receive the TLS record header without answering, leaving the probe
	// blocked on a real tunneled connection rather than on a fake dialer.
	var header [5]byte
	if _, err := io.ReadFull(peer, header[:]); err != nil || header[0] != 22 {
		t.Fatalf("no TLS handshake at the tunneled peer: %v", err)
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, engine.ErrCancelled) {
			t.Fatalf("probe cancellation returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("probe was still blocked after cancellation")
	}
	if _, err := io.Copy(io.Discard, peer); err != nil {
		t.Fatalf("probe did not close the peer's read side: %v", err)
	}
	assertManagedTCPEcho(t, live)
}

func assertManagedDNS(t *testing.T, host netip.Addr, packets *packetTestPort) {
	t.Helper()
	server, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(host, 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	question := dnsmessage.Question{Name: dnsmessage.MustNewName("managed.invalid."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	request := dnsmessage.Message{Header: dnsmessage.Header{ID: 812, RecursionDesired: true}, Questions: []dnsmessage.Question{question}}
	response := dnsmessage.Message{Header: dnsmessage.Header{ID: 812, Response: true}, Questions: request.Questions, Answers: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: question.Name, Class: question.Class, TTL: 30}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}}}}
	query, err := request.Pack()
	if err != nil {
		t.Fatal(err)
	}
	answer, err := response.Pack()
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		var buffer [512]byte
		n, peer, err := server.ReadFromUDPAddrPort(buffer[:])
		if err == nil && bytes.Equal(buffer[:n], query) {
			_, _ = server.WriteToUDPAddrPort(answer, peer)
		}
	}()
	const src = 43191
	port := server.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	packets.in <- ipv4Packet(netip.MustParseAddr("10.0.0.2"), host, 17, udpSegment(src, port, query))
	packet := waitPacket(t, packets, func(packet []byte) bool {
		protocol, payload, ok := ipv4Payload(packet)
		return ok && protocol == 17 && len(payload) >= 8 && binary.BigEndian.Uint16(payload[2:4]) == src
	})
	_, payload, _ := ipv4Payload(packet)
	if binary.BigEndian.Uint16(payload[:2]) != port || !bytes.Equal(payload[8:], answer) {
		t.Fatal("UDP response did not match the DNS fixture")
	}
}

type nativeTestUnderlay struct {
	testUnderlay
	lookups atomic.Int32
}

func (u *nativeTestUnderlay) Resolve(_ context.Context, name string) ([]netip.Addr, error) {
	if name != "gateway.invalid" {
		return nil, errors.New("unexpected gateway lookup")
	}
	u.lookups.Add(1)
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

var _ engine.Underlay = (*nativeTestUnderlay)(nil)
