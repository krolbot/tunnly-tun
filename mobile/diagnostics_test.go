// SPDX-License-Identifier: Apache-2.0
package mobile

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/krolbot/tunnly-tun/internal/engine"
)

func TestOfflineProbeHoldsOwnerUntilCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var stops atomic.Int32
		closing, cleaned := make(chan struct{}), make(chan struct{})
		p := &Profile{
			start: func(context.Context, engine.Port, engine.Underlay, int) (engine.Runtime, error) {
				return testRuntime{&stops}, nil
			},
			measure: func(ctx context.Context, _ engine.Underlay, _, _ string, _ netip.Addr, _ int, _ time.Duration) (time.Duration, error) {
				<-ctx.Done()
				close(closing)
				<-cleaned
				return time.Millisecond, nil // A stale successful response must not win cancellation.
			},
		}
		pipe, _ := NewPacketPipe(1500)
		defer pipe.Close()
		awgProfile := *p
		awgProfile.awg = true
		if _, err := NewOfflineRouteProbe(&awgProfile, testLink{}, "https://probe.test/", 204, 1000); !errors.Is(err, engine.ErrUnsupported) {
			t.Fatalf("routed AWG probe: %v", err)
		}
		probe, err := NewOfflineRouteProbe(p, testLink{}, "https://probe.test/", 204, 1000)
		if err != nil {
			t.Fatal(err)
		}
		defer closeIfOpen(cleaned)
		probe.Cancel()
		<-closing
		if _, err := Start(p, pipe, testLink{}); !errors.Is(err, engine.ErrBusy) {
			t.Fatalf("start during probe cleanup: %v", err)
		}
		close(cleaned)
		if _, err := probe.AwaitResult(); !errors.Is(err, engine.ErrCancelled) {
			t.Fatalf("probe result: %v", err)
		}
		session, err := Start(p, pipe, testLink{})
		if err != nil {
			t.Fatal(err)
		}
		defer session.Stop(1000)
		if _, err := NewOfflineProbe(p, testLink{}, "proxy", "https://probe.test/", "", 204, 1000); !errors.Is(err, engine.ErrBusy) {
			t.Fatalf("probe during active session: %v", err)
		}
	})
}

func TestDiagnosticsCaptureRetainsBytesAndFencesGenerations(t *testing.T) {
	var runtimePort engine.Port
	var stops atomic.Int32
	p := &Profile{start: func(_ context.Context, port engine.Port, _ engine.Underlay, _ int) (engine.Runtime, error) {
		runtimePort = port
		return testRuntime{&stops}, nil
	}}
	pipe, _ := NewPacketPipe(1500)
	defer pipe.Close()
	session, err := Start(p, pipe, testLink{})
	if err != nil {
		t.Fatal(err)
	}
	waitState(t, session, "running")
	diagnostics := session.Diagnostics()
	if diagnostics != session.Diagnostics() {
		t.Fatal("diagnostics handle changed")
	}
	if err := diagnostics.SetLogLevel("debug"); err != nil {
		t.Fatal(err)
	}
	if err := diagnostics.ConfigureCapture(0, 2, 24); err != nil {
		t.Fatal(err)
	}
	var snapshot diagnosticsSnapshot
	if err := json.Unmarshal([]byte(diagnostics.SnapshotJSON()), &snapshot); err != nil || snapshot.EngineGeneration < 1 || snapshot.LogLevel != "debug" {
		t.Fatalf("snapshot: %#v, %v", snapshot, err)
	}
	generation := snapshot.EngineGeneration
	packet := []byte{0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 198, 51, 100, 2, 1, 2, 3, 4, 0, 8, 0, 0}
	for i := byte(0); i < 3; i++ {
		packet[15] = i + 1
		if !pipe.Submit(packet) {
			t.Fatal("submit")
		}
		if n, err := runtimePort.ReadPacket(make([]byte, 1500)); err != nil || n != len(packet) {
			t.Fatalf("read %d: %v", n, err)
		}
	}
	if err := session.UpdateNetwork(1, nil); err != nil {
		t.Fatal(err)
	}
	waitState(t, session, "offline")
	if err := json.Unmarshal([]byte(diagnostics.SnapshotJSON()), &snapshot); err != nil || snapshot.Packets.Active || snapshot.Packets.Seen != 3 || snapshot.Packets.Lost != 1 || snapshot.Packets.Truncated != 3 || snapshot.Packets.Pending != 2 {
		t.Fatalf("packet snapshot: %#v, %v", snapshot.Packets, err)
	}
	if chunk, err := diagnostics.DrainPCAPNG(generation, 0); chunk != nil || !errors.Is(err, engine.ErrConfig) {
		t.Fatalf("invalid drain: %v, %v", chunk, err)
	}
	chunk, err := diagnostics.DrainPCAPNG(generation, 2)
	if err != nil || chunk == nil {
		t.Fatalf("drain: %v, %v", chunk, err)
	}
	data := chunk.Data
	var packets [][]byte
	for len(data) > 0 {
		if len(data) < 12 {
			t.Fatal("short block")
		}
		kind, n := binary.LittleEndian.Uint32(data), int(binary.LittleEndian.Uint32(data[4:]))
		if n < 12 || n > len(data) || n%4 != 0 || int(binary.LittleEndian.Uint32(data[n-4:])) != n {
			t.Fatalf("invalid block %d length %d", kind, n)
		}
		if kind == 6 {
			if binary.LittleEndian.Uint32(data[8:]) != 0 || binary.LittleEndian.Uint32(data[20:]) != 24 || binary.LittleEndian.Uint32(data[24:]) != 28 {
				t.Fatal("bad enhanced packet header")
			}
			packets = append(packets, data[28:n-4])
		}
		data = data[n:]
	}
	if len(packets) != 2 || packets[0][15] != 2 || !bytes.Equal(packets[1], packet[:24]) {
		t.Fatal("packet order or original bytes changed")
	}
	if err := session.UpdateNetwork(2, testLink{}); err != nil {
		t.Fatal(err)
	}
	waitState(t, session, "running")
	if err := diagnostics.ConfigureCapture(0, 1, 20); err != nil {
		t.Fatal(err)
	}
	if err := diagnostics.ConfigureCapture(1, 0, 0); !errors.Is(err, engine.ErrUnsupported) {
		t.Fatalf("unsupported flow capture: %v", err)
	}
	if _, err := diagnostics.DrainPCAPNG(generation, 1); !errors.Is(err, engine.ErrNoNetwork) {
		t.Fatalf("stale capture drain: %v", err)
	}
	if events, err := diagnostics.ReadEventsJSON(0, 512); err != nil || !bytes.Contains([]byte(events), []byte("recovering")) {
		t.Fatalf("events: %q, %v", events, err)
	}
	if err := session.Stop(1000); err != nil {
		t.Fatal(err)
	}
	if _, err := diagnostics.ReadEventsJSON(0, 1); err != nil {
		t.Fatalf("events after stop: %v", err)
	}
}
