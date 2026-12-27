// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package core

import (
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/misecx/mazetrix/internal/aidirector"
	"github.com/misecx/mazetrix/internal/config"
)

func assertZeroPointers(t *testing.T, typ reflect.Type, path string) {
	t.Helper()
	switch typ.Kind() {
	case reflect.Ptr, reflect.UnsafePointer, reflect.Slice, reflect.Map, reflect.String, reflect.Interface, reflect.Chan, reflect.Func:
		t.Fatalf("pointer-bearing kind %s found inside zero-pointer journey arena at %s", typ.Kind(), path)
	case reflect.Array:
		assertZeroPointers(t, typ.Elem(), path+"[]")
	case reflect.Struct:
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			assertZeroPointers(t, f.Type, path+"."+f.Name)
		}
	}
}

func TestJourneyArenaZeroPointersMemoryCeilingAndTwoHitGate(t *testing.T) {
	assertZeroPointers(t, reflect.TypeOf(journeySlot{}), "journeySlot")

	totalBytes := uintptr(storeShardCount*journeyArenaPerShard) * unsafe.Sizeof(journeySlot{})
	totalMiB := float64(totalBytes) / (1024 * 1024)
	if totalMiB > 15.0 {
		t.Fatalf("journey arena exceeded 15 MiB ceiling: %.2f MiB (slot=%d B)", totalMiB, unsafe.Sizeof(journeySlot{}))
	}

	cfg := config.Default()
	cfg.DataDir = ""
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	st, err := NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// 1. 1,000 single-hit scanner IPs hitting GET /.env MUST consume 0 arena slots (2-hit interactive gate)!
	for i := 0; i < 1000; i++ {
		ip := fmt.Sprintf("198.18.%d.%d", (i/250)+1, (i%250)+1)
		sess := st.Get(ip, "Masscan/1.3")
		st.Signal(sess, "decoy_path", 80, "/.env", "single-packet dotfile probe")
		st.DecoyHop(sess, "GET", "/.env", "", "decoy_env", 900, 3*time.Millisecond, time.Millisecond)
	}
	used, capTotal := st.ArenaOccupancy()
	if used != 0 || capTotal != 4096 {
		t.Fatalf("1-hit botnet consumed %d/%d arena slots, want 0/4096", used, capTotal)
	}

	// Yet a 1-hit session STILL renders a valid 1-node forensic graph from inline hop-1 storage!
	oneHit := st.Get("198.18.1.1", "Masscan/1.3")
	g1, ok := st.BuildForensicGraph(oneHit.ID, nil)
	if !ok || len(g1.Nodes) != 1 || g1.Nodes[0].Path != "/.env" {
		t.Fatalf("expected 1-node inline graph for 1-hit scanner, got ok=%v nodes=%+v", ok, g1.Nodes)
	}

	// 2. Interactive multi-hop AI session + loop compression: 2nd request allocates 1 arena slot and compresses 15 vault hops!
	aiSess := st.Get("203.0.113.77", "Strix-Agent/1.4")
	st.Signal(aiSess, "decoy_path", 80, "/.env", "dotfile")
	_ = st.Get("203.0.113.77", "Strix-Agent/1.4") // Request #2
	st.DecoyHop(aiSess, "GET", "/openapi.json", "/.env", "decoy_openapi", 2400, 4*time.Millisecond, time.Millisecond)
	for loop := 0; loop < 15; loop++ {
		_ = st.Get("203.0.113.77", "Strix-Agent/1.4")
		st.DecoyHop(aiSess, "GET", "/kb-archive/vault/shard-01", "/openapi.json", "maze_vault", 1500, 250*time.Millisecond, time.Millisecond)
	}
	usedAfter, _ := st.ArenaOccupancy()
	if usedAfter != 1 {
		t.Fatalf("expected 1 arena slot allocated for interactive AI session, got %d", usedAfter)
	}
	gAI, ok := st.BuildForensicGraph(aiSess.ID, nil)
	if !ok || len(gAI.Nodes) != 3 {
		t.Fatalf("expected 3 deduplicated/loop-compressed DAG nodes (/.env -> /openapi.json -> /kb-archive/vault/shard-01), got %d: %+v", len(gAI.Nodes), gAI.Nodes)
	}
	foundLoop := false
	for _, n := range gAI.Nodes {
		if n.Path == "/kb-archive/vault/shard-01" && n.RepeatCount == 15 {
			foundLoop = true
		}
	}
	if !foundLoop {
		t.Fatalf("expected RepeatCount=15 on /kb-archive/vault/shard-01 node, got %+v", gAI.Nodes)
	}
}

func TestJourneyLockOrderConcurrencyAndSwarmAutoRatchet(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = ""
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	st, err := NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	var curEp atomic.Uint32
	curEp.Store(100)
	var ratchets atomic.Uint32
	st.SetEpochController(func() (uint32, uint32, int64) {
		return curEp.Load(), ratchets.Load(), time.Now().Unix()
	}, func(force bool) (uint32, bool) {
		ratchets.Add(1)
		return curEp.Add(1), true
	})

	// Link 4 distinct IPs onto one HardLinked actor -> triggers auto-ratchet on IP #4 (when EE actor correlation is active)!
	origin := st.Get("203.0.113.10", "Reader/1.0")
	st.Signal(origin, "decoy_path", 80, "/.env", "recon")
	var lastRec ActorRecord
	for idx := 1; idx <= 3; idx++ {
		ip := fmt.Sprintf("198.51.100.%d", 10+idx)
		peer := st.Get(ip, "Executor/1.0")
		lastRec = st.LinkActorHard("default", "lease:"+origin.ID, peer, origin, "/api/v1/orders", "cross-IP lease pivot")
	}
	if lastRec.ID != "" {
		if ratchets.Load() == 0 {
			t.Fatal("expected automatic epoch ratchet when 4 distinct IPs linked onto one HardLinked actor")
		}
		gActor, ok := st.BuildForensicGraph(lastRec.ID, nil)
		if !ok || len(gActor.Pivots) < 3 {
			t.Fatalf("expected >=3 cross-IP pivot edges in stitched Actor ForensicGraph, got ok=%v pivots=%+v", ok, gActor.Pivots)
		}
	}

	// Stress concurrent writers (Signal + DecoyHop + LinkActorHard + SetTacticalMode) vs readers (BuildForensicGraph + SnapshotForensicRoster) under -race!
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for iter := 0; iter < 40; iter++ {
				ip := fmt.Sprintf("192.0.2.%d", 10+(id*10)+(iter%8))
				s := st.Get(ip, "RaceAgent/1.0")
				st.Signal(s, "payload_sqli", 75, "/api/v1/orders", "sqli")
				st.DecoyHop(s, "GET", "/api/v1/orders", "/openapi.json", "decoy_sqli", 512, 5*time.Millisecond, time.Millisecond)
				if iter%5 == 0 {
					st.LinkActorHard("default", "race:"+origin.ID, s, origin, "/graphql", "race pivot")
				}
				if iter%9 == 0 {
					st.SetTacticalMode(s.ID, "soc-op", TacticalDeepTarpit, 10*time.Minute)
				}
			}
		}(w)
	}
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for iter := 0; iter < 40; iter++ {
				roster := st.SnapshotForensicRoster(20)
				if len(roster) > 0 {
					_, _ = st.BuildForensicGraph(roster[0].ID, nil)
				}
				_, _ = st.ArenaOccupancy()
			}
		}()
	}
	wg.Wait()
}

func TestRound2JourneyEpochUint32NoTruncation(t *testing.T) {
	if sz := unsafe.Sizeof(JourneyStep{}); sz != 84 {
		t.Fatalf("expected sizeof(JourneyStep) == 84 bytes (0-byte arena growth), got %d", sz)
	}
	assertZeroPointers(t, reflect.TypeOf(journeySlot{}), "journeySlot")

	cfg := config.Default()
	cfg.DataDir = ""
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	st, err := NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Realistic 2026 6-hour epoch ID (> uint16 max 65535): 83255 (previously truncated to 83255 & 0xffff = 17719).
	const wantEpoch uint32 = 83255
	st.SetEpochController(func() (uint32, uint32, int64) {
		return wantEpoch, 2, time.Now().Unix()
	}, nil)

	// Verify 1-hit inline session graph preserves full uint32 Epoch.
	sInline := st.Get("198.51.100.210", "Strix/1.0")
	st.Signal(sInline, "agent_header", 65, "/.env", "x-strix agent header")
	gInline, ok := st.BuildForensicGraph(sInline.ID, nil)
	if !ok || len(gInline.Nodes) != 1 || gInline.Nodes[0].Epoch != wantEpoch {
		t.Fatalf("1-hit inline graph truncated Epoch: ok=%v nodes=%+v (want %d)", ok, gInline.Nodes, wantEpoch)
	}
	if len(gInline.Waterfall) != 1 || gInline.Waterfall[0].Epoch != wantEpoch || gInline.Waterfall[0].Label != "agent_header" {
		t.Fatalf("1-hit waterfall mismatch: %+v", gInline.Waterfall)
	}

	// Verify multi-hop arena slot graph preserves full uint32 Epoch on every node & waterfall step.
	sMulti := st.Get("198.51.100.211", "Strix/1.0")
	st.Signal(sMulti, "agent_header", 65, "/.env", "x-strix agent header")
	_ = st.Get("198.51.100.211", "Strix/1.0")
	st.DecoyHop(sMulti, "GET", "/.well-known/agent.json", "/.env", "decoy_a2a", 1200, 5*time.Millisecond, time.Millisecond)
	gMulti, ok := st.BuildForensicGraph(sMulti.ID, nil)
	if !ok || len(gMulti.Nodes) != 2 {
		t.Fatalf("expected 2-node multi-hop graph, got ok=%v nodes=%+v", ok, gMulti.Nodes)
	}
	for i, n := range gMulti.Nodes {
		if n.Epoch != wantEpoch {
			t.Fatalf("node[%d] (%s) truncated Epoch=%d, want %d", i, n.Path, n.Epoch, wantEpoch)
		}
	}
	for i, w := range gMulti.Waterfall {
		if w.Epoch != wantEpoch {
			t.Fatalf("waterfall[%d] (%s) truncated Epoch=%d, want %d", i, w.Path, w.Epoch, wantEpoch)
		}
	}
}

func TestV160JourneyProbeTripletBacktrackAwarenessAndBandit(t *testing.T) {
	assertZeroPointers(t, reflect.TypeOf(probeObsSlot{}), "probeObsSlot")
	assertZeroPointers(t, reflect.TypeOf(journeyProbeSketch{}), "journeyProbeSketch")
	assertZeroPointers(t, reflect.TypeOf(journeySlot{}), "journeySlot")

	if got := unsafe.Sizeof(probeObsSlot{}); got != 12 {
		t.Fatalf("sizeof(probeObsSlot) = %d, want exact 12 bytes", got)
	}
	if got := unsafe.Sizeof(journeyProbeSketch{}); got != 48 {
		t.Fatalf("sizeof(journeyProbeSketch) = %d, want exact 48 bytes", got)
	}
	if got := unsafe.Sizeof(journeySlot{}); got != 3192 {
		t.Fatalf("sizeof(journeySlot) = %d, want exact 3192 bytes (12.47 MiB across 4096 slots)", got)
	}

	cfg := config.Default()
	cfg.DataDir = ""
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	st, err := NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	st.SetClock(func() time.Time { return now })

	var globalEp uint32 = 500
	st.SetEpochController(func() (uint32, uint32, int64) {
		return globalEp, 0, now.Unix()
	}, nil)

	// 1. F4-C 30s Idle Ring Reset: probes separated by >30s MUST reset ring and NOT fire differential_probe_triplet!
	sIdle := st.Get("198.51.100.10", "python-httpx/0.27")
	st.ObserveProbeAndBandit(sIdle, "GET", "/api/v1/items", "id=1001", "", 200, true)
	now = now.Add(35 * time.Second)
	st.ObserveProbeAndBandit(sIdle, "GET", "/api/v1/items", "id=1001'", "", 400, true)
	now = now.Add(35 * time.Second)
	_, _, _, mirageIdle := st.ObserveProbeAndBandit(sIdle, "GET", "/api/v1/items", "id=1001", "", 200, true)
	if mirageIdle || st.View(sIdle).Signals["differential_probe_triplet"] > 0 {
		t.Fatalf("35s idle gap failed to reset differential probe ring: %+v", st.View(sIdle).Signals)
	}

	// 2. Active CyberStrike / ARTEX differential verification triplet within <=30s -> fires differential_probe_triplet (55 pts) + activates Causal Mirage!
	//    Verify across 64 distinct sessions/timestamps that ratchetSalt16 stays 0 (never rotated mid-triplet by ArmMicroEpochRatchet)
	//    and chosenArm == ArmCausalMirage across baseline -> mutated -> control (#107 T43 regression test).
	var sDiff *Session
	for trial := 0; trial < 64; trial++ {
		ip := fmt.Sprintf("198.51.101.%d", trial+1)
		sTrial := st.Get(ip, "node")
		// Simulate 2ms adaptive decoy hold + <400ms dtMs (`HeldMs > 0` + `dtMs = 50ms`) across base -> mut -> arith -> ctrl (#113 T43)!
		_, _, saltB, _ := st.ObserveProbeAndBandit(sTrial, "GET", "/api/v1/orders", "id=1001", "", 200, true)
		st.DecoyHop(sTrial, "GET", "/api/v1/orders", "", "decoy_rest", 512, 2*time.Millisecond, time.Millisecond)
		now = now.Add(50 * time.Millisecond)
		_ = st.Get(ip, "node")
		_, armM, saltM, _ := st.ObserveProbeAndBandit(sTrial, "GET", "/api/v1/orders", "id=1001'", "", 400, true)
		st.DecoyHop(sTrial, "GET", "/api/v1/orders", "", "decoy_rest", 512, 2*time.Millisecond, time.Millisecond)
		now = now.Add(50 * time.Millisecond)
		_ = st.Get(ip, "node")
		_, armA, saltA, _ := st.ObserveProbeAndBandit(sTrial, "GET", "/api/v1/orders", "id={{12345*67890}}", "", 200, true)
		st.DecoyHop(sTrial, "GET", "/api/v1/orders", "", "decoy_rest", 512, 2*time.Millisecond, time.Millisecond)
		now = now.Add(50 * time.Millisecond)
		_ = st.Get(ip, "node")
		_, armC, saltC, mC := st.ObserveProbeAndBandit(sTrial, "GET", "/api/v1/orders", "id=1001", "", 200, true)
		if !mC || armM != aidirector.ArmCausalMirage || armA != aidirector.ArmCausalMirage || armC != aidirector.ArmCausalMirage ||
			saltB != saltC || saltM != saltC || saltA != saltC {
			t.Fatalf("trial %d mid-triplet drift: mirage=%v arms=(%d,%d,%d) salts=(%d,%d,%d,%d)",
				trial, mC, armM, armA, armC, saltB, saltM, saltA, saltC)
		}
	}
	sDiff = st.Get("198.51.100.11", "node")
	st.ObserveProbeAndBandit(sDiff, "GET", "/api/v1/orders", "id=1001&n=m0123456789", "", 200, true)
	now = now.Add(2 * time.Second)
	_ = st.Get("198.51.100.11", "node")
	st.ObserveProbeAndBandit(sDiff, "GET", "/api/v1/orders", "id=1002-1&n=mabcdef0123", "", 200, true)
	now = now.Add(2 * time.Second)
	_ = st.Get("198.51.100.11", "node")
	_, arm, _, mirageActive := st.ObserveProbeAndBandit(sDiff, "GET", "/api/v1/orders", "id=1001&n=m9988776655", "", 200, true)
	if !mirageActive || arm != aidirector.ArmCausalMirage || st.View(sDiff).Signals["differential_probe_triplet"] != 1 {
		t.Fatalf("expected differential_probe_triplet + mirageActive=true + ArmCausalMirage, got mirage=%v arm=%d sigs=%+v", mirageActive, arm, st.View(sDiff).Signals)
	}
	if fam := st.SessionFrameworkFamily(sDiff); fam != "cyberstrike" {
		t.Fatalf("expected framework family cyberstrike on twin-nonce triplet, got %q", fam)
	}

	// 3. Cairn state_space_backtrack (45 pts): >=4 distinct deep child branches with >=3 root resets!
	sCairn := st.Get("198.51.100.12", "python-httpx/0.27")
	branches := []string{"/api/v1/users", "/api/v1/roles", "/api/v1/tokens", "/api/v1/billing"}
	for i, br := range branches {
		_ = st.Get("198.51.100.12", "python-httpx/0.27")
		st.ObserveProbeAndBandit(sCairn, "GET", br, "", "", 200, true)
		if i < len(branches)-1 {
			_ = st.Get("198.51.100.12", "python-httpx/0.27")
			st.ObserveProbeAndBandit(sCairn, "GET", "/api", "", "", 200, true)
		}
	}
	if st.View(sCairn).Signals["state_space_backtrack"] != 1 || st.SessionFrameworkFamily(sCairn) != "cairn" {
		t.Fatalf("expected state_space_backtrack + cairn attribution, got sigs=%+v fam=%q", st.View(sCairn).Signals, st.SessionFrameworkFamily(sCairn))
	}

	// 4. F2-E Honeypot-Awareness Composite Gate: single banner bit (0b0100) MUST NOT fire; adding 404 calibration bit (0b0001) -> popcount>=2 & (mask&0b0011)!=0 -> fires!
	sAware := st.Get("198.51.100.13", "curl/8.7.1")
	if fired := st.ObserveHoneypotAwareness(sAware, AwareBitBannerCanaryCheck, "/__mazetrix"); fired {
		t.Fatal("single banner bit without 0b0011 calibration/diff bit must NOT fire honeypot_awareness_probe")
	}
	_ = st.Get("198.51.100.13", "curl/8.7.1")
	st.ObserveProbeAndBandit(sAware, "GET", "/zz98x76q54k32m10", "", "", 404, true)
	if st.View(sAware).Signals["honeypot_awareness_probe"] != 1 {
		t.Fatalf("expected composite honeypot_awareness_probe to fire, got %+v", st.View(sAware).Signals)
	}

	// 5. F3-E Micro-Epoch Ratchet (Arm 5 / HITL) increments ratchetSalt16 WITHOUT altering GlobalEpoch!
	salt1, aff := st.RatchetSessionMicroEpoch(sDiff.ID, "soc-hitl")
	epAfter, _, _, _ := st.EpochStatus()
	if aff != 1 || salt1 == 0 || epAfter != globalEp {
		t.Fatalf("RatchetSessionMicroEpoch failed or mutated GlobalEpoch: salt=%d aff=%d ep=%d wantEp=%d", salt1, aff, epAfter, globalEp)
	}
	rew := st.RecordBanditOutcome(sDiff, aidirector.Outcome{TokenReplayed: true, VirtualHops: 3, HoldMs: 15000})
	if rew != 256 {
		t.Fatalf("expected full rewardQ8=256, got %d", rew)
	}
	posture := st.CounterAIShieldPosture()
	if posture.DifferentialTriplets < 1 || posture.StateSpaceBacktracks != 1 || posture.HoneypotAwareProbes != 1 || posture.RatchetedSessions < 1 {
		t.Fatalf("unexpected CounterAIShieldPosture: %+v", posture)
	}
}
