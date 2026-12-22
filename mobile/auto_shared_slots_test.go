// SPDX-License-Identifier: Apache-2.0
package mobile

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/krolbot/tunnly-tun/internal/engine"
)

func TestAutoSharedManualWaiterDoesNotOverbookNextWave(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var aCalls, active, peak atomic.Int32
		secondA := make(chan struct{})
		r := &selectorRuntime{tags: []string{"out-a", "out-b", "out-c"}, probe: func(_ context.Context, tag string) error {
			n := active.Add(1)
			defer active.Add(-1)
			for current := peak.Load(); n > current && !peak.CompareAndSwap(current, n); current = peak.Load() {
			}
			switch tag {
			case "out-a":
				if aCalls.Add(1) == 1 {
					return nil
				}
				close(secondA)
				<-time.After(8 * time.Second) // Manual waiter retains this native AUTO request.
				return nil
			case "out-b":
				<-time.After(100 * time.Millisecond)
				return engine.ErrProbe
			default:
				return nil
			}
		}}
		s := startTestSelector(t, r)
		waitSelected(t, s, "out-a")
		result := make(chan struct {
			selection *AutoResult
			err       error
		}, 1)
		go func() {
			res, err := s.SignalAuto(0, 20000)
			result <- struct {
				selection *AutoResult
				err       error
			}{res, err}
		}()
		<-secondA
		manual, err := s.NewProbe("out-a", "https://probe.test/", 204, 10000)
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		s.mu.Lock()
		joined := false
		for k, probe := range s.probes {
			if k.tag == "out-a" && probe.waiters == 2 {
				joined = true
			}
		}
		s.mu.Unlock()
		if !joined {
			t.Fatal("manual waiter did not share the running AUTO request")
		}
		got := <-result
		if got.err != nil || got.selection == nil || got.selection.SelectedOutbound != "out-c" || peak.Load() > 2 || aCalls.Load() != 2 {
			t.Fatalf("res=%+v err=%v peak=%d A=%d", got.selection, got.err, peak.Load(), aCalls.Load())
		}
		if _, err := manual.AwaitResult(); err != nil {
			t.Fatalf("manual waiter did not finish: %v", err)
		}
	})
}
