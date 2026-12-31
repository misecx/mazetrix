// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package aidirector

import (
	"reflect"
	"sync"
	"testing"
	"unsafe"
)

func assertNoPointers(t *testing.T, typ reflect.Type, path string) {
	t.Helper()
	switch typ.Kind() {
	case reflect.Ptr, reflect.UnsafePointer, reflect.Slice, reflect.Map, reflect.String, reflect.Interface, reflect.Chan, reflect.Func:
		t.Fatalf("pointer-bearing kind %s found in %s", typ.Kind(), path)
	case reflect.Array:
		assertNoPointers(t, typ.Elem(), path+"[]")
	case reflect.Struct:
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			assertNoPointers(t, f.Type, path+"."+f.Name)
		}
	}
}

func TestDirectorMemoryLayoutAndContextPacking(t *testing.T) {
	assertNoPointers(t, reflect.TypeOf(Director{}), "Director")
	if got := unsafe.Sizeof(Director{}); got != 1536 {
		t.Fatalf("sizeof(Director) = %d, want exact 1536 bytes", got)
	}

	for p := uint8(0); p < 4; p++ {
		for s := uint8(0); s < 4; s++ {
			for _, aw := range []bool{false, true} {
				cid := BuildContextID(p, s, aw)
				if cid >= NumContexts {
					t.Fatalf("context ID out of range: %d", cid)
				}
				gp, gs, gaw := DecodeContextID(cid)
				if gp != p || gs != s || gaw != aw {
					t.Fatalf("DecodeContextID(%d) = (%d,%d,%v), want (%d,%d,%v)", cid, gp, gs, gaw, p, s, aw)
				}
			}
		}
	}
}

func TestComputeRewardQ8FormulaAndConvergence(t *testing.T) {
	// Full reward: +0.40 token replay + 0.30 (3 hops) + 0.30 (15s hold) = 1.00 -> 256.
	full := ComputeRewardQ8(Outcome{TokenReplayed: true, VirtualHops: 4, HoldMs: 18000})
	if full != 256 {
		t.Fatalf("full reward = %d, want 256", full)
	}
	// Bounce penalty clamps to 0.
	bounce := ComputeRewardQ8(Outcome{VirtualHops: 1, ImmediateBounce: true})
	if bounce != 0 {
		t.Fatalf("bounce reward = %d, want 0", bounce)
	}
	// Token replay alone: 0.40 * 256 = 102.
	tokOnly := ComputeRewardQ8(Outcome{TokenReplayed: true})
	if tokOnly < 101 || tokOnly > 103 {
		t.Fatalf("token-only reward = %d, want ~102", tokOnly)
	}

	d := NewDirector()
	ctx := BuildContextID(PersonaDiffInjector, SurfaceRESTBOLA, false)

	// Train ArmHeartbeatMicroDrip with high rewards and all other arms with immediate bounce (0 reward),
	// crossing multiple 256-pull exponential decay boundaries.
	for i := 0; i < 600; i++ {
		d.RecordOutcome(ctx, ArmHeartbeatMicroDrip, Outcome{TokenReplayed: true, VirtualHops: 3, HoldMs: 15000})
		for other := ArmID(0); other < NumArms; other++ {
			if other != ArmHeartbeatMicroDrip {
				d.RecordOutcome(ctx, other, Outcome{ImmediateBounce: true})
			}
		}
	}

	wins := 0
	for i := 0; i < 200; i++ {
		if d.SelectArm(ctx, uint64(i+1)*0x9e3779b9, int64(i)*1_000_000) == ArmHeartbeatMicroDrip {
			wins++
		}
	}
	if wins < 185 {
		t.Fatalf("trained arm won only %d/200 selections, expected strong posterior convergence (>=185)", wins)
	}

	snap := d.Snapshot()
	if snap.TotalPulls == 0 || snap.ActiveContexts != 1 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	stats := d.ContextArmStats(ctx)
	if stats[ArmHeartbeatMicroDrip].PosteriorMean <= 0.85 || stats[ArmCausalMirage].PosteriorMean >= 0.20 {
		t.Fatalf("unexpected posterior means after 600 updates + decay: %+v", stats)
	}
}

func TestDirectorConcurrentRaceAndZeroAllocs(t *testing.T) {
	d := NewDirector()
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ctx := uint8(id % NumContexts)
			for i := 0; i < 500; i++ {
				arm := d.SelectArm(ctx, uint64(id*1000+i), int64(i)*777)
				d.UpdateReward(ctx, arm, uint16((i*37)&0xFF))
			}
		}(g)
	}
	wg.Wait()

	allocs := testing.AllocsPerRun(1000, func() {
		arm := d.SelectArm(7, 0xdeadbeefcafebabe, 1735200000000000000)
		d.UpdateReward(7, arm, 192)
	})
	if allocs != 0 {
		t.Fatalf("SelectArm + UpdateReward allocated %.2f allocs/op, want 0", allocs)
	}
}

func BenchmarkAidirectorSelectArm(b *testing.B) {
	d := NewDirector()
	ctx := BuildContextID(PersonaDiffInjector, SurfaceRESTBOLA, false)
	b.ReportAllocs()
	b.ResetTimer()
	var sink ArmID
	for i := 0; i < b.N; i++ {
		sink = d.SelectArm(ctx, uint64(i), int64(i))
	}
	_ = sink
}

func TestAB41SubnetRateLimitAntiPoisoning(t *testing.T) {
	d := NewDirector()
	if got := unsafe.Sizeof(*d); got != 1536 {
		t.Fatalf("sizeof(*Director) = %d, want exact 1536 bytes", got)
	}
	ctx := BuildContextID(PersonaDiffInjector, SurfaceRESTBOLA, false)
	const attackerSubnet uint32 = 0xcb007100 // 203.0.113.0/24

	// 1. One attacker replaying 2,000 tokens in a single minute must be capped at exact 8 updates!
	accepted := 0
	for i := 0; i < 2000; i++ {
		if d.RecordBanditOutcomeWithSubnet(ctx, ArmHoneyGraphSinkhole, 16, attackerSubnet) {
			accepted++
		}
	}
	if accepted != int(MaxBanditUpdatesPerSubnetMin) {
		t.Fatalf("RecordBanditOutcomeWithSubnet accepted %d/2000 updates, want exact %d", accepted, MaxBanditUpdatesPerSubnetMin)
	}
	st := d.ContextArmStats(ctx)[ArmHoneyGraphSinkhole]
	if st.Pulls != uint64(MaxBanditUpdatesPerSubnetMin) {
		t.Fatalf("expected %d pulls recorded, got %d", MaxBanditUpdatesPerSubnetMin, st.Pulls)
	}
	// Prior alpha <= 2.0, +8 updates -> alpha <= 10.0 (nowhere near 0xFFE0/16 = 4094 saturation!).
	if st.Alpha > 12.0 {
		t.Fatalf("expected alpha bounded <= 12.0 against 2,000-replay poisoning, got %.2f", st.Alpha)
	}

	// 2. Distinct non-colliding subnet in the same minute still gets its own 8-update quota.
	const otherSubnet uint32 = 0xc6336400 // 198.51.100.0/24
	otherAcc := 0
	for i := 0; i < 25; i++ {
		if _, ok := d.RecordBanditOutcomeAt(ctx, ArmCausalMirage, Outcome{TokenReplayed: true, VirtualHops: 2}, otherSubnet, 1_700_000_040); ok {
			otherAcc++
		}
	}
	if otherAcc != int(MaxBanditUpdatesPerSubnetMin) {
		t.Fatalf("distinct subnet accepted %d updates, want %d", otherAcc, MaxBanditUpdatesPerSubnetMin)
	}

	// 3. Advancing to the next 1-minute bucket (+60s) replenishes the subnet's 8-update quota.
	nextMinAcc := 0
	for i := 0; i < 20; i++ {
		if _, ok := d.RecordBanditOutcomeAt(ctx, ArmCausalMirage, Outcome{TokenReplayed: true}, otherSubnet, 1_700_000_105); ok {
			nextMinAcc++
		}
	}
	if nextMinAcc != int(MaxBanditUpdatesPerSubnetMin) {
		t.Fatalf("next minute bucket accepted %d updates, want %d", nextMinAcc, MaxBanditUpdatesPerSubnetMin)
	}

	// 4. RecordOutcome fallback also prevents 2,000-call saturation on a single (ctx, arm) cell, with 0 allocs/op.
	d2 := NewDirector()
	for i := 0; i < 2000; i++ {
		d2.RecordOutcome(ctx, ArmQuorumLabyrinth, Outcome{TokenReplayed: true, VirtualHops: 3, HoldMs: 15000})
	}
	if pulls := d2.ContextArmStats(ctx)[ArmQuorumLabyrinth].Pulls; pulls != uint64(MaxBanditUpdatesPerSubnetMin) {
		t.Fatalf("RecordOutcome fallback pulls = %d after 2,000 flood, want %d", pulls, MaxBanditUpdatesPerSubnetMin)
	}

	allocs := testing.AllocsPerRun(1000, func() {
		_ = d.RecordBanditOutcomeWithSubnet(ctx, ArmHoneyGraphSinkhole, 16, attackerSubnet)
	})
	if allocs != 0 {
		t.Fatalf("RecordBanditOutcomeWithSubnet allocated %.2f allocs/op, want 0", allocs)
	}
}

func BenchmarkRecordBanditOutcomeWithSubnet(b *testing.B) {
	d := NewDirector()
	ctx := BuildContextID(PersonaDiffInjector, SurfaceRESTBOLA, false)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = d.RecordBanditOutcomeWithSubnet(ctx, ArmHoneyGraphSinkhole, 16, 0xcb007100)
	}
}
