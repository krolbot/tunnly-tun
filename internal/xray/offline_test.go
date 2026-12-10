// SPDX-License-Identifier: Apache-2.0
package xray

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/krolbot/tunnly-tun/internal/diagnostics"
	"github.com/krolbot/tunnly-tun/internal/engine"
)

const measureTestChild = "TUNNLY_XRAY_MEASURE_TEST_CHILD"

func TestMeasureOfflineHTTPS(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("this fixture uses the Linux SSL_CERT_FILE trust store")
	}
	if os.Getenv(measureTestChild) == "1" {
		testMeasureOfflineHTTPS(t)
		return
	}
	// A child process isolates the process-wide system root cache.
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestMeasureOfflineHTTPS$", "-test.count=1")
	command.Env = append(os.Environ(), measureTestChild+"=1")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("isolated measurement test: %v\n%s", err, output)
	}
}

func testMeasureOfflineHTTPS(t *testing.T) {
	t.Helper()
	caFile, certificate := testCertificate(t)
	t.Setenv("SSL_CERT_FILE", caFile)
	var requests atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}}
	server.StartTLS()
	t.Cleanup(server.Close)

	profile, err := Prepare(testProfile(""), "")
	if err != nil {
		t.Fatal(err)
	}
	underlay := &testUnderlay{}
	var journal diagnostics.Journal
	journal.SetLevel("debug")
	ctx := diagnostics.WithEmitter(context.Background(), &journal, 3, 5, "xray")
	latency, err := Measure(ctx, profile, underlay, server.URL, http.StatusNoContent, "direct")
	if err != nil {
		t.Fatal(err)
	}
	if latency < 0 {
		t.Fatalf("negative latency: %v", latency)
	}
	underlay.mu.Lock()
	protected := underlay.protected
	underlay.mu.Unlock()
	if protected == 0 {
		t.Fatal("measurement socket was not protected")
	}
	if owner.Load() != nil {
		t.Fatal("measurement did not tear down its Xray runtime")
	}
	if !journalHas(journal.Read(0, 512).Events, "Logger started") {
		t.Fatal("offline Xray startup was not emitted to the journal")
	}

	if _, err := Measure(context.Background(), profile, underlay, server.URL, http.StatusNoContent, "absent"); !errors.Is(err, engine.ErrNoCandidate) {
		t.Fatalf("unknown outbound: %v", err)
	}
	if requests.Load() != 1 {
		t.Fatalf("unknown outbound fell back to the fixture: %d requests", requests.Load())
	}
	if owner.Load() != nil {
		t.Fatal("failed measurement did not tear down its Xray runtime")
	}
}
