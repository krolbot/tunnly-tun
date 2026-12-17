// SPDX-License-Identifier: Apache-2.0
//go:build !android && !ios && (linux || darwin || windows)

package desktop

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/krolbot/tunnly-tun/mobile"
)

const testXray = `{"dns":{"servers":["192.0.2.53"]},"inbounds":[{"protocol":"tun","tag":"tun","settings":{"gateway":["10.0.0.1"]}}],"outbounds":[{"protocol":"blackhole"}]}`

type testDevice struct {
	tun.Device
	reads  chan chan error
	closed chan struct{}
	calls  atomic.Int32
}

func (t *testDevice) Name() (string, error)    { return "fixture0", nil }
func (t *testDevice) BatchSize() int           { return 2 }
func (t *testDevice) Events() <-chan tun.Event { return nil }
func (t *testDevice) Close() error {
	if t.calls.Add(1) == 1 {
		close(t.closed)
	}
	return nil
}
func (t *testDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	reply := make(chan error, 1)
	select {
	case t.reads <- reply:
	case <-t.closed:
		return 0, os.ErrClosed
	}
	select {
	case err := <-reply:
		if err != nil {
			return 0, err
		}
	case <-t.closed:
		return 0, os.ErrClosed
	}
	for i := range 2 {
		sizes[i] = 20
		bufs[i][offset] = 0x45
		bufs[i][offset+1] = byte(i)
	}
	return 2, nil
}
func (t *testDevice) Write(_ [][]byte, _ int) (int, error) { return 0, io.ErrShortWrite }
func fixture(t *testing.T) (*Device, *testDevice) {
	t.Helper()
	dev := &testDevice{reads: make(chan chan error), closed: make(chan struct{})}
	d, err := open("xray", testXray, "", func(string, int) (tun.Device, error) { return dev, nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d, dev
}
func nextRead(t *testing.T, dev *testDevice) chan error {
	t.Helper()
	select {
	case r := <-dev.reads:
		return r
	case <-time.After(3 * time.Second):
		t.Fatal("no TUN read")
		return nil
	}
}
func TestDeviceStopAndIOFailures(t *testing.T) {
	for _, mode := range []string{"read", "write", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			d, dev := fixture(t)
			if _, err := d.Start(nil); err != nil {
				t.Fatal(err)
			}
			iface, err := loopback()
			if err != nil {
				t.Fatal(err)
			}
			if err = d.session.UpdateNetwork(1, iface); err != nil {
				t.Fatal(err)
			}
			pending := nextRead(t, dev)
			var want error
			switch mode {
			case "read":
				want = io.ErrUnexpectedEOF
				pending <- want
			case "write":
				want = io.ErrShortWrite
				_ = d.write(make([]byte, 20))
			case "cancel":
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				defer cancel()
				if err := d.Stop(ctx); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case <-d.Done():
			case <-time.After(3 * time.Second):
				t.Fatal("shutdown blocked")
			}
			if err := d.Close(); !errors.Is(err, want) || dev.calls.Load() != 1 {
				t.Fatalf("close: %v, count %d", err, dev.calls.Load())
			}
			if _, err := d.Start(nil); !errors.Is(err, os.ErrClosed) {
				t.Fatal("reopened closed device")
			}
		})
	}
}
func TestDeviceRejectsLateBatch(t *testing.T) {
	d, dev := fixture(t)
	link, err := loopback()
	if err != nil {
		t.Fatal(err)
	}
	s, err := d.Start(link)
	if err != nil {
		t.Fatal(err)
	}
	pending := nextRead(t, dev)
	gen := d.pipe.Generation()
	if err = s.UpdateNetwork(1, link); err != nil {
		t.Fatal(err)
	}
	if d.pipe.WaitGeneration(gen) <= gen {
		t.Fatal("no replacement generation")
	}
	pending <- nil
	current := nextRead(t, dev)
	waitForPackets(t, s, 0)
	current <- nil
	nextRead(t, dev)
	waitForPackets(t, s, 2)
}
func waitForPackets(t *testing.T, s *mobile.Session, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		var state struct{ Traffic struct{ FromTunPackets int } }
		if err := json.Unmarshal([]byte(s.State()), &state); err != nil {
			t.Fatal(err)
		}
		if state.Traffic.FromTunPackets == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("packets: %d want %d", state.Traffic.FromTunPackets, want)
		}
		time.Sleep(time.Millisecond)
	}
}
func loopback() (*Link, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 {
			return NewLink(iface.Index, []netip.Addr{netip.MustParseAddr("127.0.0.1")})
		}
	}
	return nil, errors.New("no loopback")
}
