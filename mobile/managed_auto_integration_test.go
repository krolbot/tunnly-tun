// SPDX-License-Identifier: Apache-2.0
package mobile

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/krolbot/tunnly-tun/internal/engine"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/testing/servers/tcp"
)

const managedAutoID = "d4580bbc-fbce-480f-a5e2-d4401b7ed9f1"

type managedAutoLink struct {
	allow bool
	calls atomic.Int32
}

func (l *managedAutoLink) Protect(int) bool { l.calls.Add(1); return l.allow }
func (*managedAutoLink) Resolve(host string) string {
	if host == "gateway.invalid" {
		return "127.0.0.1"
	}
	return ""
}

func TestAutoSelectionSwitchesManagedXHTTPToGRPCWithoutRestart(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("this fixture uses the Linux SSL_CERT_FILE trust store")
	}
	// Go caches system roots process-wide. Give the fixture its own process so
	// neither earlier TLS tests nor repeated runs can contaminate its roots.
	const child = "TUNNLY_TEST_MANAGED_AUTO_CHILD"
	if os.Getenv(child) != "1" {
		ctx, cancel := context.WithTimeout(t.Context(), 58*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestAutoSelectionSwitchesManagedXHTTPToGRPCWithoutRestart$", "-test.timeout=55s")
		cmd.Env = append(os.Environ(), child+"=1")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("isolated TLS fixture: %v\n%s", err, output)
		}
		return
	}
	caFile, certificate := managedAutoCertificate(t)
	t.Setenv("SSL_CERT_FILE", caFile)
	var xhttpStatus, grpcStatus atomic.Int32
	xhttpStatus.Store(http.StatusNoContent)
	grpcStatus.Store(http.StatusNoContent)
	gate := &managedAutoGate{release: make(chan struct{})}
	xhttpBackend, xhttpRequests := managedAutoHTTPS(t, certificate, &xhttpStatus, gate)
	grpcBackend, grpcRequests := managedAutoHTTPS(t, certificate, &grpcStatus, nil)
	gatewayCertPEM, gatewayKeyPEM := managedGatewayCertificate(t)
	xhttpPort, _ := managedAutoPeer(t, "xhttp", `{"host":"gateway.invalid","path":"/edge","mode":"auto"}`, xhttpBackend.String(), gatewayCertPEM, gatewayKeyPEM)
	grpcPort, _ := managedAutoPeer(t, "grpc", `{"serviceName":"/edge/pipe|batch","authority":"gateway.invalid"}`, grpcBackend.String(), gatewayCertPEM, gatewayKeyPEM)
	raw := managedAutoProfile(xhttpPort, grpcPort, gatewayCertPEM)
	profile, err := Prepare("xray", raw, "")
	if err != nil {
		t.Fatal(err)
	}
	link := &managedAutoLink{allow: true}
	// This destination has no listener. Each proxy peer redirects it to its
	// own HTTPS server, so a direct fallback cannot produce a passing result.
	for _, tag := range []string{"out-a-xhttp", "out-b-grpc"} {
		probe, err := NewOfflineProbe(profile, link, tag, "https://127.0.0.1:1/probe", "", http.StatusNoContent, 5000)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := probe.AwaitResult(); err != nil {
			t.Fatalf("offline %s: %v", tag, err)
		}
	}
	if xhttpRequests.Load() != 1 || grpcRequests.Load() != 1 {
		t.Fatal("offline probes did not reach their respective peers")
	}
	t.Run("offline routing", func(t *testing.T) {
		// Only the matching inbound and destination port reach the gRPC peer.
		// The same denied request still succeeds with an explicit outbound tag.
		document := strings.Replace(raw, `"protocol":"tun","tag":"tun"`, `"protocol":"tun","tag":"custom-inbound"`, 1)
		routed, err := Prepare("xray", strings.Replace(document,
			`"routing":{"balancers":[{"tag":"balance","selector":["out-"]}],"rules":[{"type":"field","inboundTag":["tun"],"balancerTag":"balance"}]}`,
			`"routing":{"balancers":[{"tag":"test-route","selector":["out-b-grpc"]}],"rules":[{"type":"field","inboundTag":["custom-inbound"],"port":"1","balancerTag":"test-route"},{"type":"field","network":"tcp","outboundTag":"fail-closed"}]}`, 1), "")
		if err != nil {
			t.Fatal(err)
		}
		const allowed, denied = "https://127.0.0.1:1/probe", "https://127.0.0.1:2/probe"
		probe, err := NewOfflineRouteProbe(routed, link, allowed, http.StatusNoContent, 5000)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := probe.AwaitResult(); err != nil {
			t.Fatalf("routed HTTPS: %v", err)
		}
		probe, err = NewOfflineRouteProbe(routed, link, denied, http.StatusNoContent, 5000)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := probe.AwaitResult(); !errors.Is(err, engine.ErrProbe) {
			t.Fatalf("blocked route: %v", err)
		}
		if xhttpRequests.Load() != 1 || grpcRequests.Load() != 2 {
			t.Fatal("routed probes did not honor the selected route and the block rule")
		}
		probe, err = NewOfflineProbe(routed, link, "out-b-grpc", denied, "", http.StatusNoContent, 5000)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := probe.AwaitResult(); err != nil || grpcRequests.Load() != 3 {
			t.Fatalf("explicit outbound did not reach the gRPC peer: %v", err)
		}
	})
	xhttpRequests.Store(0)
	grpcRequests.Store(0)
	grpcStatus.Store(http.StatusServiceUnavailable) // Start with A as the only 204.
	link.calls.Store(0)
	pipe, err := NewPacketPipe(1500)
	if err != nil {
		t.Fatal(err)
	}
	defer pipe.Close()
	session, err := Start(profile, pipe, link)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Stop(1000)
	waitState(t, session, "running")
	probeURL := "https://" + grpcBackend.String() + "/probe"
	if err := session.StartAuto("balance", probeURL, http.StatusNoContent); err != nil {
		t.Fatal(err)
	}
	before := waitManagedAutoSelected(t, session, "out-a-xhttp", 5*time.Second, &link.calls, xhttpRequests)
	grpcStatus.Store(http.StatusNoContent)
	// Force a scheduled pass into an unresponsive A. The host signal must
	// cancel it and select B within its own six-second window, not 12+6.
	gate.block.Store(true)
	session.mu.Lock()
	session.auto.wake <- struct{}{}
	session.mu.Unlock()
	deadline := time.After(5 * time.Second)
	for xhttpRequests.Load() < 2 {
		select {
		case <-deadline:
			t.Fatal("scheduled A probe did not enter the fixture")
		case <-time.After(10 * time.Millisecond):
		}
	}
	started := time.Now()
	result, err := session.SignalAuto(before.Epoch, 20000)
	if err != nil || result.Outcome != autoSelected || result.SelectedOutbound != "out-b-grpc" || time.Since(started) >= 6*time.Second {
		t.Fatalf("overlapping host failure: result=%+v err=%v elapsed=%s", result, err, time.Since(started))
	}
	after := waitManagedAutoSelected(t, session, "out-b-grpc", time.Second, &link.calls, xhttpRequests)
	oldSelection := result.SelectionGeneration
	// The old handler can now return 204. Its cancelled generation cannot
	// restore A or write a late selection after B has been pinned.
	gate.block.Store(false)
	close(gate.release)
	time.Sleep(100 * time.Millisecond)
	if got := session.State(); !strings.Contains(got, `"selectedOutbound":"out-b-grpc"`) {
		t.Fatalf("late A overwrote B: %s", got)
	}
	// Signal while the same coordinator is sleeping after B, without
	// waiting for its 30-second periodic timer.
	grpcStatus.Store(http.StatusServiceUnavailable)
	xhttpStatus.Store(http.StatusNoContent)
	started = time.Now()
	result, err = session.SignalAuto(after.Epoch, 15500)
	if err != nil || result.Outcome != autoSelected || result.SelectedOutbound != "out-a-xhttp" || time.Since(started) >= 1500*time.Millisecond {
		t.Fatalf("sleeping host failure: result=%+v err=%v elapsed=%s", result, err, time.Since(started))
	}
	waitManagedAutoSelected(t, session, "out-a-xhttp", time.Second, &link.calls, xhttpRequests)
	if err := session.StopAutoForSelection(after.Epoch, after.Engine, oldSelection); !errors.Is(err, engine.ErrCancelled) {
		t.Fatalf("late stop from B cleared A: %v", err)
	}
	if before.Engine != after.Engine || after.Status != running {
		t.Fatalf("automatic switch restarted engine: before=%+v after=%+v", before, after)
	}
	if xhttpRequests.Load() < 3 || grpcRequests.Load() == 0 || link.calls.Load() == 0 {
		t.Fatalf("real selected probes did not traverse both peers: xhttp=%d grpc=%d protected=%d", xhttpRequests.Load(), grpcRequests.Load(), link.calls.Load())
	}
	if err := session.StopAutoForSelection(after.Epoch, after.Engine, result.SelectionGeneration); err != nil {
		t.Fatal(err)
	}
	var stopped sessionState
	if err := json.Unmarshal([]byte(session.State()), &stopped); err != nil || stopped.Selected != "" {
		t.Fatalf("pin not cleared: state=%+v err=%v", stopped, err)
	}
}

func TestManagedTransportRejectsHostProtectionBeforeListener(t *testing.T) {
	gatewayCertPEM, _ := managedGatewayCertificate(t)
	for _, tc := range []struct {
		name, network, settings, tag string
	}{
		{"xhttp", "xhttp", `{"host":"gateway.invalid","path":"/edge","mode":"auto"}`, "out-a-xhttp"},
		{"grpc", "grpc", `{"serviceName":"/edge/pipe|batch","authority":"gateway.invalid"}`, "out-a-grpc"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()

			profile, err := Prepare("xray", managedSingleProfile(listener.Addr().(*net.TCPAddr).Port, tc.network, tc.settings, tc.tag, gatewayCertPEM), "")
			if err != nil {
				t.Fatal(err)
			}
			pipe, err := NewPacketPipe(1500)
			if err != nil {
				t.Fatal(err)
			}
			defer pipe.Close()
			link := &managedAutoLink{}
			session, err := Start(profile, pipe, link)
			if err != nil {
				t.Fatal(err)
			}
			defer session.Stop(1000)
			waitState(t, session, "running")
			probe, err := session.NewProbe(tc.tag, "https://127.0.0.1:443/probe", http.StatusNoContent, 1000)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := probe.AwaitResult(); err == nil {
				t.Fatal("probe succeeded after host protection rejection")
			}
			if link.calls.Load() == 0 {
				t.Fatal("managed transport did not ask the host to protect its socket")
			}
			if err := listener.(*net.TCPListener).SetDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			connection, err := listener.Accept()
			if err == nil {
				_ = connection.Close()
				t.Fatal("managed transport reached the listener after host protection rejection")
			}
			if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
				t.Fatalf("checking rejected path: %v", err)
			}
		})
	}
}

func managedAutoCertificate(t *testing.T) (string, tls.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "gateway.invalid"},
		DNSNames:              []string{"gateway.invalid"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	certificate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return caFile, certificate
}

func managedGatewayCertificate(t *testing.T) ([]byte, []byte) {
	t.Helper()
	leaf, _ := cert.MustGenerate(nil, cert.CommonName("gateway.invalid"), cert.DNSNames("gateway.invalid"))
	return leaf.ToPEM()
}

type managedAutoGate struct {
	block   atomic.Bool
	release chan struct{}
}

func managedAutoHTTPS(t *testing.T, certificate tls.Certificate, status *atomic.Int32, gate *managedAutoGate) (net.Addr, *atomic.Int32) {
	t.Helper()
	listener, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certificate}})
	if err != nil {
		t.Fatal(err)
	}
	requests := &atomic.Int32{}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/probe" {
			requests.Add(1)
			if gate != nil && gate.block.Load() {
				<-gate.release
			}
			code := http.StatusNoContent
			if status != nil {
				code = int(status.Load())
			}
			w.WriteHeader(code)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() {
		_ = server.Close()
		_ = listener.Close()
	})
	return listener.Addr(), requests
}

func managedAutoPeer(t *testing.T, network, settings, redirect string, certPEM, keyPEM []byte) (int, func()) {
	t.Helper()
	certificate, err := json.Marshal(strings.Split(strings.TrimSpace(string(certPEM)), "\n"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := json.Marshal(strings.Split(strings.TrimSpace(string(keyPEM)), "\n"))
	if err != nil {
		t.Fatal(err)
	}
	port := tcp.PickPort()
	freedom := `{"finalRules":[{"action":"allow","ip":["127.0.0.1/32"]},{"action":"block"}]}`
	if redirect != "" {
		freedom = fmt.Sprintf(`{"redirect":%q,"finalRules":[{"action":"allow","ip":["127.0.0.1/32"]},{"action":"block"}]}`, redirect)
	}
	server := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"port":%d,"listen":"127.0.0.1","protocol":"vless","settings":{"clients":[{"id":%q}],"decryption":"none"},"streamSettings":{"network":%q,"security":"tls",%q:%s,"tlsSettings":{"alpn":["h2"],"rejectUnknownSni":true,"certificates":[{"certificate":%s,"key":%s,"oneTimeLoading":true}]}}}],"outbounds":[{"protocol":"freedom","settings":%s}]}`, port, managedAutoID, network, network+"Settings", settings, certificate, key, freedom)
	instance, err := core.StartInstance("json", []byte(server))
	if err != nil {
		t.Fatal(err)
	}
	stop := func() { _ = instance.Close() }
	t.Cleanup(stop)
	return int(port), stop
}

func managedAutoProfile(xhttpPort, grpcPort int, certPEM []byte) string {
	return managedProfile([]managedAutoOutbound{
		{tag: "out-a-xhttp", port: xhttpPort, network: "xhttp", settings: `{"host":"gateway.invalid","path":"/edge","mode":"auto"}`},
		{tag: "out-b-grpc", port: grpcPort, network: "grpc", settings: `{"serviceName":"/edge/pipe|batch","authority":"gateway.invalid"}`},
	}, certPEM, true)
}

func managedSingleProfile(port int, network, settings, tag string, certPEM []byte) string {
	return managedProfile([]managedAutoOutbound{{tag: tag, port: port, network: network, settings: settings}}, certPEM, false)
}

type managedAutoOutbound struct {
	tag, network, settings string
	port                   int
}

func managedProfile(outbounds []managedAutoOutbound, certPEM []byte, balance bool) string {
	certificate, _ := json.Marshal(strings.Split(strings.TrimSpace(string(certPEM)), "\n"))
	entries := make([]string, 0, len(outbounds)+1)
	entries = append(entries, `{"protocol":"blackhole","tag":"fail-closed"}`)
	for _, outbound := range outbounds {
		entries = append(entries, fmt.Sprintf(`{"tag":%q,"protocol":"vless","settings":{"address":"gateway.invalid","port":%d,"id":%q,"encryption":"none"},"streamSettings":{"network":%q,"security":"tls",%q:%s,"tlsSettings":{"serverName":"gateway.invalid","alpn":["h2"],"certificates":[{"usage":"verify","certificate":%s}]}}}`, outbound.tag, outbound.port, managedAutoID, outbound.network, outbound.network+"Settings", outbound.settings, certificate))
	}
	routing := `{"rules":[{"type":"field","inboundTag":["tun"],"outboundTag":"fail-closed"}]}`
	if balance {
		routing = `{"balancers":[{"tag":"balance","selector":["out-"]}],"rules":[{"type":"field","inboundTag":["tun"],"balancerTag":"balance"}]}`
	}
	return fmt.Sprintf(`{"dns":{"servers":["192.0.2.53"]},"inbounds":[{"protocol":"tun","tag":"tun","settings":{"gateway":["10.0.0.1"]}}],"outbounds":[%s],"routing":%s}`, strings.Join(entries, ","), routing)
}

func waitManagedAutoSelected(t *testing.T, session *Session, want string, timeout time.Duration, protected, requests *atomic.Int32) sessionState {
	t.Helper()
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		var state sessionState
		if err := json.Unmarshal([]byte(session.State()), &state); err != nil {
			t.Fatal(err)
		}
		if state.Selected == want {
			return state
		}
		select {
		case <-deadline.C:
			t.Fatalf("wanted selected %q, have %s (protected=%d requests=%d)", want, session.State(), protected.Load(), requests.Load())
		case <-time.After(20 * time.Millisecond):
		}
	}
}
