// SPDX-License-Identifier: Apache-2.0
package mobile

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestSharedManualTimeoutContinuesToB(t *testing.T) {
	for _, manual := range []bool{false, true} {
		t.Run(map[bool]string{false: "alone", true: "manual"}[manual], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var a, b atomic.Int32
				r := &selectorRuntime{probe: func(ctx context.Context, tag string) error {
					if tag == "out-b" {
						b.Add(1)
						return nil
					}
					if a.Add(1) == 1 {
						return nil
					}
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-time.After(8 * time.Second):
						return nil
					}
				}}
				s := startTestSelector(t, r)
				waitSelected(t, s, "out-a")
				synctest.Wait()
				b.Store(0)
				var p *Probe
				if manual {
					var err error
					p, err = s.NewProbe("out-a", "https://probe.test/", 204, 10000)
					if err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
				}
				began := time.Now()
				res, err := s.SignalAuto(0, 6000)
				elapsed := time.Since(began)
				if err != nil || res.SelectedOutbound != "out-b" || b.Load() != 1 || a.Load() != 2 || elapsed >= 6*time.Second {
					t.Errorf("AUTO did not reach B within window: elapsed=%v A=%d B=%d res=%+v err=%v", elapsed, a.Load(), b.Load(), res, err)
				}
				if manual {
					if _, err := p.AwaitResult(); err != nil {
						t.Fatal("manual must finish independently", err)
					}
					waitSelected(t, s, "out-b")
					if pins := r.overrideTargets(); len(pins) == 0 || pins[len(pins)-1] != "out-b" {
						t.Fatalf("late A displaced B: %v", pins)
					}
				}
			})
		})
	}
}
