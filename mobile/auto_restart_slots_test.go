// SPDX-License-Identifier: Apache-2.0
package mobile

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/krolbot/tunnly-tun/internal/engine"
)

func TestAutoRestartRetainsPhysicalSlotsUntilReturn(t *testing.T) {
	for _, manual := range []bool{false, true} {
		t.Run(map[bool]string{false: "auto", true: "with_manual"}[manual], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				release := make(chan struct{})
				var blocked atomic.Bool
				defer func() {
					if blocked.Load() {
						close(release)
					}
				}()
				blocked.Store(true)
				var auto, manualActive atomic.Int32
				var expectedManual int32
				if manual {
					expectedManual = 1
				}
				r := &selectorRuntime{probe: func(_ context.Context, tag string) error {
					counter := &auto
					if tag == "manual" {
						counter = &manualActive
					}
					counter.Add(1)
					defer counter.Add(-1)
					if blocked.Load() {
						<-release // Native request does not stop on context cancellation.
					}
					return nil
				}}
				s := startTestSelector(t, r)
				var p *Probe
				if manual {
					var err error
					p, err = s.NewProbe("manual", "https://probe.test/", 204, 10000)
					if err != nil {
						t.Fatal(err)
					}
				}
				synctest.Wait()
				if auto.Load() != 2 || manualActive.Load() != expectedManual {
					t.Fatalf("initial slots: auto=%d manual=%d", auto.Load(), manualActive.Load())
				}
				if err := s.StopAuto(); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				if err := s.StartAuto("balance", "https://probe.test/", 204); !errors.Is(err, engine.ErrBusy) {
					t.Fatalf("restart while native probes are occupied: %v", err)
				}
				if auto.Load() != 2 || manualActive.Load() != expectedManual {
					t.Fatalf("physical slots overbooked: auto=%d manual=%d", auto.Load(), manualActive.Load())
				}
				blocked.Store(false)
				close(release)
				synctest.Wait()
				if auto.Load() != 0 || manualActive.Load() != 0 {
					t.Fatalf("native probes did not return: auto=%d manual=%d", auto.Load(), manualActive.Load())
				}
				if manual {
					if _, err := p.AwaitResult(); err != nil {
						t.Fatalf("manual probe did not finish independently: %v", err)
					}
				}
				if err := s.StartAuto("balance", "https://probe.test/", 204); err != nil {
					t.Fatalf("restart after native release: %v", err)
				}
			})
		})
	}
}
