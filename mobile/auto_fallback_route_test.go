// SPDX-License-Identifier: Apache-2.0
package mobile

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/krolbot/tunnly-tun/internal/engine"
)

func TestAutoLoopbackCDNRoute(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local Linux trust store fixture")
	}
	const child = "TUNNLY_TEST_AUTO_FALLBACK_CHILD"
	if os.Getenv(child) != "1" {
		ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestAutoLoopbackCDNRoute$", "-test.timeout=42s")
		cmd.Env = append(os.Environ(), child+"=1")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("isolated Xray fixture: %v\n%s", err, output)
		}
		return
	}
	ca, certificate := managedAutoCertificate(t)
	t.Setenv("SSL_CERT_FILE", ca)
	var aStatus, bStatus, cdnStatus atomic.Int32
	aStatus.Store(204)
	bStatus.Store(503)
	cdnStatus.Store(204)
	gate := &managedAutoGate{release: make(chan struct{})}
	aBackend, aRequests := managedAutoHTTPS(t, certificate, &aStatus, gate)
	bBackend, bRequests := managedAutoHTTPS(t, certificate, &bStatus, nil)
	cdnBackend, cdnRequests := managedAutoHTTPS(t, certificate, &cdnStatus, nil)
	cert, key := managedGatewayCertificate(t)
	aPort, _ := managedAutoPeer(t, "xhttp", `{"host":"gateway.invalid","path":"/edge","mode":"auto"}`, aBackend.String(), cert, key)
	bPort, _ := managedAutoPeer(t, "grpc", `{"serviceName":"/edge/pipe|batch","authority":"gateway.invalid"}`, bBackend.String(), cert, key)
	cdnPort, _ := managedAutoPeer(t, "grpc", `{"serviceName":"/edge/pipe|batch","authority":"gateway.invalid"}`, cdnBackend.String(), cert, key)
	raw := managedProfile([]managedAutoOutbound{{tag: "normal-a", port: aPort, network: "xhttp", settings: `{"host":"gateway.invalid","path":"/edge","mode":"auto"}`}, {tag: "normal-b", port: bPort, network: "grpc", settings: `{"serviceName":"/edge/pipe|batch","authority":"gateway.invalid"}`}, {tag: "cdn-proxy", port: cdnPort, network: "grpc", settings: `{"serviceName":"/edge/pipe|batch","authority":"gateway.invalid"}`}}, cert, true)
	raw = strings.Replace(raw, `],"routing":`, `,{"protocol":"loopback","tag":"redispatch","settings":{"inboundTag":"cdn-fallback"}}],"observatory":{"subjectSelector":["absent-"]},"routing":`, 1)
	raw = strings.Replace(raw, `"balancers":[{"tag":"balance","selector":["out-"]}],"rules":[{"type":"field","inboundTag":["tun"],"balancerTag":"balance"}]`,
		`"balancers":[{"tag":"balance","selector":["normal-"],"fallbackTag":"redispatch"},{"tag":"reserve","selector":["cdn-proxy"],"fallbackTag":"direct"}],"rules":[{"type":"field","inboundTag":["cdn-fallback"],"network":"tcp,udp","balancerTag":"reserve"},{"type":"field","ip":["127.0.0.0/8"],"outboundTag":"direct"},{"type":"field","network":"tcp,udp","balancerTag":"balance"}]`, 1)
	raw = strings.Replace(raw, `],"observatory":`, `,{"protocol":"freedom","tag":"direct"}],"observatory":`, 1)
	profile, err := Prepare("xray", raw, "")
	if err != nil {
		t.Fatal(err)
	}
	link := &managedAutoLink{allow: true}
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
	if err := session.StartAuto("balance", "https://127.0.0.1:1/probe", http.StatusNoContent); !errors.Is(err, engine.ErrUnsupported) {
		t.Fatalf("private direct route admitted: %v", err)
	}
	const target = "https://gateway.invalid/probe"
	if err := session.StartAuto("balance", target, http.StatusNoContent); err != nil {
		t.Fatal(err)
	}
	first := waitManagedAutoSelected(t, session, "normal-a", 5*time.Second, &link.calls, aRequests)
	// The allocated six seconds must reach B while A's native request is still silent.
	gate.block.Store(true)
	released := false
	defer func() {
		if !released {
			close(gate.release)
		}
	}()
	bStatus.Store(204)
	started := time.Now()
	result, err := session.SignalAuto(first.Epoch, 6000)
	if err != nil || result.Outcome != autoSelected || result.SelectedOutbound != "normal-b" || time.Since(started) >= 6*time.Second {
		t.Fatalf("A silent, B up in 6000ms: %+v %v elapsed=%s", result, err, time.Since(started))
	}
	gate.block.Store(false)
	close(gate.release)
	released = true
	time.Sleep(100 * time.Millisecond)
	if got := session.State(); !strings.Contains(got, `"selectedOutbound":"normal-b"`) {
		t.Fatalf("late A displaced B: %s", got)
	}
	aStatus.Store(503)
	if aRequests.Load() == 0 || bRequests.Load() == 0 || cdnRequests.Load() != 0 {
		t.Fatalf("wrong outgoing path A=%d B=%d CDN=%d", aRequests.Load(), bRequests.Load(), cdnRequests.Load())
	}
	bStatus.Store(503)
	result, err = session.SignalAuto(first.Epoch, 20000)
	if err != nil || result.Outcome != autoExhausted || !result.PinReleased || result.SelectedOutbound != "" {
		t.Fatalf("A/B down, pin not released: %+v %v", result, err)
	}
	if cdnRequests.Load() != 0 {
		t.Fatalf("SDK probed the CDN reserve as a selectable proxy: %d", cdnRequests.Load())
	}
	if err := session.StopAutoForSelection(first.Epoch, first.Engine, result.SelectionGeneration-1); !errors.Is(err, engine.ErrCancelled) {
		t.Fatalf("stale stop changed selection: %v", err)
	}
	if err := session.StopAuto(); err != nil {
		t.Fatal(err)
	}
}
