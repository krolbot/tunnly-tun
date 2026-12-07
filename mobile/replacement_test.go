// SPDX-License-Identifier: Apache-2.0
package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/krolbot/tunnly-tun/internal/engine"
)

const replacementPlan = `{"addresses":["10.0.0.2/32"],"routes":["0.0.0.0/0"],"mtu":1500}`

type closeFunc func() error

func (f closeFunc) Close() error { return f() }

func TestReplaceProfileCommitRollbackAndTraffic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var live atomic.Int32
		var port engine.Port
		open := func(_ context.Context, p engine.Port, _ engine.Underlay, _ int) (engine.Runtime, error) {
			if live.Add(1) != 1 {
				t.Error("two engines opened")
			}
			port = p
			return closeFunc(func() error { live.Add(-1); return nil }), nil
		}
		old := &Profile{start: open}
		var awgPlan engine.NetworkPlan
		if err := json.Unmarshal([]byte(replacementPlan), &awgPlan); err != nil {
			t.Fatal(err)
		}
		awgPlan.MTU = 0
		awg := &Profile{start: open, plan: awgPlan, awg: true}
		pp, _ := NewPacketPipe(1500)
		defer pp.Close()
		session, err := Start(old, pp, testLink{})
		if err != nil {
			t.Fatal(err)
		}
		defer session.Stop(1000)
		waitState(t, session, "running")
		v4 := make([]byte, 20)
		v4[0] = 0x45
		for i := 0; i <= queuePackets; i++ {
			if pp.Submit(v4) != (i < queuePackets) {
				t.Fatalf("submit %d", i)
			}
			if err := port.WritePacket(v4); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := port.ReadPacket(make([]byte, 1500)); err != nil {
			t.Fatal(err)
		}
		check := func(want trafficSnapshot) {
			t.Helper()
			var state sessionState
			if err := json.Unmarshal([]byte(session.State()), &state); err != nil {
				t.Fatal(err)
			}
			if state.Traffic != want {
				t.Fatalf("traffic = %+v, want %+v", state.Traffic, want)
			}
		}
		check(trafficSnapshot{FromTunPackets: 1, FromTunBytes: 20, ToTunPackets: queuePackets, ToTunBytes: queuePackets * 20, QueueDrops: 2})
		oldGeneration := pp.Generation()
		different := strings.Replace(replacementPlan, "1500", "1280", 1)
		for _, plans := range [][2]string{{replacementPlan, different}, {`{"mtu":1500}`, `{"mtu":1500}`}} {
			if _, err := session.ReplaceProfile(awg, plans[0], plans[1]); err != engine.ErrPlanChange {
				t.Fatal(err)
			}
		}
		if live.Load() != 1 || pp.Generation() != oldGeneration {
			t.Fatal("invalid plan disrupted current attempt")
		}
		replace := func(profile *Profile, want string) *ReplacementResult {
			t.Helper()
			ticket, err := session.ReplaceProfile(profile, replacementPlan, replacementPlan)
			if err != nil {
				t.Fatal(err)
			}
			result, err := ticket.AwaitResult(1000)
			if err != nil || result.Outcome != want {
				t.Fatalf("result = %+v, %v", result, err)
			}
			return result
		}
		if result := replace(awg, "committed"); result.EngineGeneration != 2 || result.CandidateError != "" {
			t.Fatal(result)
		}
		if pp.SubmitFor(oldGeneration, v4) || pp.ReceiveFor(oldGeneration) != nil {
			t.Fatal("stale packet accepted")
		}
		check(trafficSnapshot{})
		bad := &Profile{start: func(context.Context, engine.Port, engine.Underlay, int) (engine.Runtime, error) {
			if live.Load() != 0 {
				t.Error("candidate started before retirement")
			}
			return closeFunc(func() error { return nil }), errors.Join(engine.ErrConfig, errors.New("non-public detail"))
		}}
		if result := replace(bad, "rolledBack"); result.EngineGeneration != 4 || result.CandidateError != "CONFIG_INVALID" || result.ErrorCode != "" {
			t.Fatal(result)
		}
		if live.Load() != 1 || pp.Generation() != 4 {
			t.Fatal("replacement did not keep the pipe and restore the old profile")
		}
		replace(old, "committed")
	})
}

func TestReplaceProfileNetworkAndStopOrdering(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var stops atomic.Int32
		old := &Profile{start: func(context.Context, engine.Port, engine.Underlay, int) (engine.Runtime, error) {
			return testRuntime{&stops}, nil
		}}
		pp, _ := NewPacketPipe(1500)
		defer pp.Close()
		session, err := Start(old, pp, testLink{})
		if err != nil {
			t.Fatal(err)
		}
		defer session.Stop(1000)
		waitState(t, session, "running")
		attempt := 0
		candidate := &Profile{start: func(ctx context.Context, _ engine.Port, _ engine.Underlay, _ int) (engine.Runtime, error) {
			attempt++
			if attempt == 1 {
				<-ctx.Done()
				return testRuntime{&stops}, nil // Late success after cancellation must not commit.
			}
			return testRuntime{&stops}, nil
		}}
		ticket, err := session.ReplaceProfile(candidate, replacementPlan, replacementPlan)
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if _, err = session.ReplaceProfile(old, replacementPlan, replacementPlan); err != engine.ErrBusy {
			t.Fatal(err)
		}
		if err := session.UpdateNetwork(1, nil); err != nil {
			t.Fatal(err)
		}
		waitState(t, session, "offline")
		if _, err := ticket.AwaitResult(1); err != engine.ErrTimeout {
			t.Fatal(err)
		}
		if err := session.UpdateNetwork(2, testLink{}); err != nil {
			t.Fatal(err)
		}
		result, err := ticket.AwaitResult(1000)
		if err != nil || result.Outcome != "committed" || result.EngineGeneration != 3 || result.NetworkEpoch != 2 || stops.Load() != 2 {
			t.Fatalf("%+v %v, stops=%d", result, err, stops.Load())
		}
		waiting := &Profile{start: func(ctx context.Context, _ engine.Port, _ engine.Underlay, _ int) (engine.Runtime, error) {
			<-ctx.Done()
			return nil, engine.ErrStart
		}}
		ticket, err = session.ReplaceProfile(waiting, replacementPlan, replacementPlan)
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if err := session.Stop(1000); err != nil {
			t.Fatal(err)
		}
		result, err = ticket.AwaitResult(1000)
		if err != nil || result.Outcome != "cancelled" || result.ErrorCode != "CANCELLED" || stops.Load() != 3 {
			t.Fatalf("%+v %v, stops=%d", result, err, stops.Load())
		}
	})
}

func TestReplaceProfileRollbackFailureAndUnconfirmedCleanup(t *testing.T) {
	for _, uncertain := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			if uncertain {
				// The test owns the singleton. The production process must stay fenced.
				defer func() { owner.Lock(); owner.active = false; owner.Unlock() }()
			}
			starts := 0
			old := &Profile{start: func(context.Context, engine.Port, engine.Underlay, int) (engine.Runtime, error) {
				starts++
				if starts > 1 {
					return nil, engine.ErrConfig
				}
				return closeFunc(func() error { return nil }), nil
			}}
			bad := &Profile{start: func(context.Context, engine.Port, engine.Underlay, int) (engine.Runtime, error) {
				return closeFunc(func() error {
					if uncertain {
						return engine.ErrUnconfirmed
					}
					return nil
				}), engine.ErrUnderlay
			}}
			pp, _ := NewPacketPipe(1500)
			defer pp.Close()
			session, err := Start(old, pp, testLink{})
			if err != nil {
				t.Fatal(err)
			}
			defer session.Stop(1000)
			waitState(t, session, "running")
			ticket, err := session.ReplaceProfile(bad, replacementPlan, replacementPlan)
			if err != nil {
				t.Fatal(err)
			}
			result, err := ticket.AwaitResult(1000)
			if err != nil || result.CandidateError != "UNDERLAY_FAILED" {
				t.Fatalf("%+v %v", result, err)
			}
			if uncertain {
				if result.Outcome != "stopUnconfirmed" || result.ErrorCode != "STOP_UNCONFIRMED" || starts != 1 {
					t.Fatal(result, starts)
				}
				other, _ := NewPacketPipe(1500)
				defer other.Close()
				if _, err := Start(old, other, testLink{}); err != engine.ErrBusy {
					t.Fatal(err)
				}
			} else if result.Outcome != "rollbackFailed" || result.ErrorCode != "CONFIG_INVALID" || starts != 2 {
				t.Fatal(result, starts)
			}
		})
	}
}
