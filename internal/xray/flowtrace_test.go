// SPDX-License-Identifier: Apache-2.0
package xray

import (
	"context"
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/krolbot/tunnly-tun/internal/diagnostics"
	"github.com/krolbot/tunnly-tun/internal/engine"
	"github.com/krolbot/tunnly-tun/internal/flowtrace"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/pipe"
)

func TestTracedWriterPreservesXrayShutdown(t *testing.T) {
	for _, shutdown := range []func(any) error{common.Close, common.Interrupt} {
		reader, writer := pipe.New()
		if err := shutdown(tracedWriter{Writer: writer}); err != nil {
			t.Fatal(err)
		}
		data, err := reader.ReadMultiBufferTimeout(25 * time.Millisecond)
		buf.ReleaseMulti(data)
		if err == nil || errors.Is(err, buf.ErrReadTimeout) {
			t.Fatalf("shutdown did not reach underlying writer: %v", err)
		}
	}
}

func TestFlowTraceLifecycle(t *testing.T) {
	profile, err := Prepare(packetProfile("127.0.0.1:53"), "")
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := profile.Start(context.Background(), newPacketTestPort(), &testUnderlay{}, 1500)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.StartFlowTrace(0, nil); !errors.Is(err, engine.ErrConfig) {
		t.Fatalf("zero capacity error = %v", err)
	}
	first, err := runtime.StartFlowTrace(1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.StartFlowTrace(1, nil); !errors.Is(err, engine.ErrBusy) {
		t.Fatalf("second capture error = %v", err)
	}
	first.Close()
	if _, err := runtime.StartFlowTrace(1, nil); err != nil {
		t.Fatalf("replacement capture: %v", err)
	}
	if err := runtime.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.StartFlowTrace(1, nil); !errors.Is(err, engine.ErrStopped) {
		t.Fatalf("stopped runtime error = %v", err)
	}
}

func TestFlowTraceObservesRoutedPacketFlow(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			accepted <- err
			return
		}
		defer connection.Close()
		var request [4]byte
		if _, err := io.ReadFull(connection, request[:]); err == nil && string(request[:]) == "ping" {
			_, err = io.WriteString(connection, "pong")
		}
		accepted <- err
	}()

	profile, err := Prepare(`{"dns":{"servers":["192.0.2.53"]},"inbounds":[{"protocol":"tun","tag":"tun","settings":{"gateway":["10.0.0.1"]}}],"outbounds":[{"protocol":"blackhole","tag":"blocked"},{"protocol":"freedom","tag":"trace"}],"routing":{"rules":[{"type":"field","ruleTag":"tun-rule","inboundTag":["tun"],"outboundTag":"trace"}]}}`, "")
	if err != nil {
		t.Fatal(err)
	}
	var journal diagnostics.Journal
	ctx := diagnostics.WithEmitter(context.Background(), &journal, 7, 11, "xray")
	runtime, err := profile.Start(ctx, newPacketTestPort(), &testUnderlay{}, 1500)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	capture, err := runtime.StartFlowTrace(2, func(network string, local []byte, localPort int, remote []byte, remotePort int) int {
		if network != "tcp" || !net.IP(local).IsLoopback() || localPort == 0 || !net.IP(remote).IsLoopback() || remotePort != listener.Addr().(*net.TCPAddr).Port {
			return -1
		}
		return 12345
	})
	if err != nil {
		t.Fatal(err)
	}
	packetContext, err := core.CreateObject(runtime.instance, packetContextConfig{})
	if err != nil {
		t.Fatal(err)
	}
	ingress, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ingress.Close()
	destination := xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(listener.Addr().(*net.TCPAddr).Port))
	done := make(chan struct{})
	go func() {
		connection, err := ingress.Accept()
		if err == nil {
			(&packetHandler{runtime: runtime, ctx: packetContext.(context.Context)}).HandleConnection(connection, destination)
		}
		close(done)
	}()
	client, err := net.Dial("tcp", ingress.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	source := client.LocalAddr().String()
	if _, err := io.WriteString(client, "ping"); err != nil {
		t.Fatal(err)
	}
	var response [4]byte
	if _, err := io.ReadFull(client, response[:]); err != nil || string(response[:]) != "pong" {
		t.Fatalf("response = %q, err = %v", response, err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-accepted:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("outbound peer did not finish")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("packet handler did not finish")
	}

	flows := capture.Snapshot()
	if len(flows) != 1 {
		t.Fatalf("flow count = %d", len(flows))
	}
	flow := flows[0]
	if flow.State != flowtrace.StateClosed || flow.Network != "tcp" || flow.OwnerUID == nil || *flow.OwnerUID != 12345 || flow.Source != source || flow.OriginalDestination != destination.String() || flow.Target != destination.String() || flow.Outbound != "trace" || flow.Uplink < 4 || flow.Downlink < 4 || flow.StartedAt.IsZero() || flow.FirstUplinkAt.IsZero() || flow.FirstDownlinkAt.IsZero() || flow.RoutedAt.IsZero() || flow.ClosedAt.IsZero() || flow.RouteRuleStatus != flowtrace.RuleObserved || flow.RouteRuleTag != "tun-rule" {
		t.Fatalf("flow = %#v", flow)
	}
	for _, event := range journal.Read(0, 512).Events {
		if event.Kind == "route" && event.FlowID == int64(flow.ID) && event.Generation == 7 && event.Message == "tun-rule" {
			return
		}
	}
	t.Fatal("matched rule missing from the journal for the observed flow")
}

func TestFlowTraceObservesPublishedOutboundFailure(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	destination := xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(listener.Addr().(*net.TCPAddr).Port))
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}

	profile, err := Prepare(`{"dns":{"servers":["192.0.2.53"]},"inbounds":[{"protocol":"tun","tag":"tun","settings":{"gateway":["10.0.0.1"]}}],"outbounds":[{"protocol":"freedom","tag":"trace"}],"routing":{"rules":[{"type":"field","inboundTag":["tun"],"outboundTag":"trace"}]}}`, "")
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := profile.Start(context.Background(), newPacketTestPort(), &testUnderlay{}, 1500)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	capture, err := runtime.StartFlowTrace(1, nil)
	if err != nil {
		t.Fatal(err)
	}
	packetContext, err := core.CreateObject(runtime.instance, packetContextConfig{})
	if err != nil {
		t.Fatal(err)
	}
	ingress, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ingress.Close()
	done := make(chan struct{})
	go func() {
		connection, err := ingress.Accept()
		if err == nil {
			(&packetHandler{runtime: runtime, ctx: packetContext.(context.Context)}).HandleConnection(connection, destination)
		}
		close(done)
	}()
	client, err := net.Dial("tcp", ingress.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(client, "ping"); err != nil {
		t.Fatal(err)
	}
	// Keep the client open through the outbound retry budget.
	_ = client.SetReadDeadline(time.Now().Add(8 * time.Second))
	var response [1]byte
	_, _ = client.Read(response[:])
	_ = client.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("packet handler did not finish")
	}
	flows := capture.Snapshot()
	if len(flows) != 1 {
		t.Fatalf("flow count = %d", len(flows))
	}
	flow := flows[0]
	if flow.ErrorStage != flowtrace.FailureOutboundProcess || flow.ErrorClass != flowtrace.FailureOther {
		t.Fatalf("published failure = %#v", flow)
	}
}

func TestTraceFailureClassifiesNetworkErrors(t *testing.T) {
	if got := traceFailureClass(&net.OpError{Err: syscall.ECONNREFUSED}); got != flowtrace.FailureRefused {
		t.Fatalf("refused error class = %q", got)
	}
}
