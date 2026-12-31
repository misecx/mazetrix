package core

import (
	"fmt"
	"reflect"
	"testing"
	"time"
	"unsafe"

	"github.com/misecx/mazetrix/internal/config"
)

func TestV17JourneyStepExact84BytesAndHop1Preservation(t *testing.T) {
	if got := unsafe.Sizeof(JourneyStep{}); got != 84 {
		t.Fatalf("JourneyStep sizeof = %d, want exact 84 bytes", got)
	}
	assertZeroPointers(t, reflect.TypeOf(JourneyStep{}), "JourneyStep")

	cfg := config.Default()
	cfg.DataDir = ""
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })

	// 1. Hop-1 signal + decoy preservation without violating 0-slot 1-hit arena gate.
	s1 := store.Get("203.0.113.11", "curl/8.5.0")
	b1 := CollectBatchParams{
		Method:      "POST",
		Path:        "/.env",
		UA:          "curl/8.5.0",
		IsTrap:      true,
		ChallengeAt: 30,
		DeceiveAt:   60,
	}
	b1.AddSignal(CollectSignal{
		Name:   "decoy_path",
		Points: 75,
		Path:   "/.env",
		Detail: "probed /.env",
	})
	store.CollectBatch(s1, b1)
	store.DecoyHop(s1, "POST", "/.env", "", "decoy_env", 512, 12*time.Millisecond, time.Millisecond)
	store.AnnotateLastHop(s1, 200, DispositionDecoyMaze, 2)

	if occ, _ := store.ArenaOccupancy(); occ != 0 {
		t.Fatalf("1-hit session allocated %d arena slots, want 0", occ)
	}
	g1, ok := store.BuildForensicGraph(s1.ID, nil)
	if !ok {
		t.Fatal("BuildForensicGraph failed on 1-hit session")
	}
	if len(g1.Ledger) != 2 {
		t.Fatalf("1-hit signal+decoy ledger len = %d, want 2: %+v", len(g1.Ledger), g1.Ledger)
	}
	if g1.Ledger[0].Method != "POST" || g1.Ledger[0].Signal != "decoy_path" || g1.Ledger[0].PointsDelta != 75 {
		t.Fatalf("unexpected ledger[0]: %+v", g1.Ledger[0])
	}
	if g1.Ledger[1].Kind != "decoy" || g1.Ledger[1].Signal != "decoy_env" || g1.Ledger[1].StatusCode != 200 ||
		g1.Ledger[1].Disposition != "decoy_maze" || g1.Ledger[1].BanditArmID != 2 {
		t.Fatalf("unexpected ledger[1]: %+v", g1.Ledger[1])
	}

	// Request #2 promotes BOTH Hop-1 entries plus Hop-2 into the arena cleanly.
	now = now.Add(250 * time.Millisecond)
	store.CollectBatch(s1, CollectBatchParams{
		Method:      "DELETE",
		Path:        "/api/internal/keys",
		UA:          "curl/8.5.0",
		IsTrap:      true,
		ChallengeAt: 30,
		DeceiveAt:   60,
	})
	store.DecoyHop(s1, "DELETE", "/api/internal/keys", "/.env", "decoy_rest_api", 256, 8*time.Millisecond, time.Millisecond)
	store.AnnotateLastHop(s1, 403, DispositionCausalMirage, 1)

	if occ, _ := store.ArenaOccupancy(); occ != 1 {
		t.Fatalf("2-hit session arena occupancy = %d, want 1", occ)
	}
	g2, ok := store.BuildForensicGraph(s1.ID, nil)
	if !ok || len(g2.Ledger) != 3 {
		t.Fatalf("2-hit ledger len = %d, want 3: %+v", len(g2.Ledger), g2.Ledger)
	}
	if g2.Ledger[2].Method != "DELETE" || g2.Ledger[2].StatusCode != 403 || g2.Ledger[2].Disposition != "causal_mirage" {
		t.Fatalf("unexpected ledger[2]: %+v", g2.Ledger[2])
	}

	// 2. 4-leg differential probes on the same path must NOT coalesce into 1 step.
	sDiff := store.Get("203.0.113.12", "Vortex-Agent/1.0")
	queries := []string{"id=10", "id=10'", "id=10''", "id=999999"}
	for idx, q := range queries {
		now = now.Add(80 * time.Millisecond)
		store.CollectBatch(sDiff, CollectBatchParams{
			Method:      "GET",
			Path:        "/api/v1/orders",
			UA:          "Vortex-Agent/1.0",
			ChallengeAt: 30,
			DeceiveAt:   60,
		})
		store.ObserveProbeAndBandit(sDiff, "GET", "/api/v1/orders", q, "", 200, true)
		store.DecoyHop(sDiff, "GET", "/api/v1/orders", "", "decoy_differential_mirage", int64(300+idx), 5*time.Millisecond, time.Millisecond)
		store.AnnotateLastHop(sDiff, 200, DispositionCausalMirage, 1)
	}
	gDiff, ok := store.BuildForensicGraph(sDiff.ID, nil)
	if !ok {
		t.Fatal("BuildForensicGraph failed for differential probe session")
	}
	decoyLegs := 0
	for _, row := range gDiff.Ledger {
		if row.Kind == "decoy" && row.Path == "/api/v1/orders" {
			if row.RepeatCount != 1 {
				t.Fatalf("differential probe leg coalesced unexpectedly (repeat=%d): %+v", row.RepeatCount, row)
			}
			decoyLegs++
		}
	}
	if decoyLegs < 4 {
		t.Fatalf("expected 4 distinct decoy legs on /api/v1/orders, got %d (ledger=%+v)", decoyLegs, gDiff.Ledger)
	}
}

func TestV17DynamicSharedIPCGNAT500UserOfficeShieldAndAgentUA(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = ""
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 11, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })

	officeIP := "203.0.113.200"
	var healthy []*Session
	// Spawn 100 distinct healthy browser sessions on one office NAT IP (verifies 128 per-IP cap + FP-3 promotion at >=5).
	for i := 0; i < 100; i++ {
		ua := fmt.Sprintf("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.%d Safari/537.36", i)
		s := store.Get(officeIP, ua)
		store.SetFingerprint(s, "t13d1516h2_8daaf6152771_b186095e22b6", "grease-browser")
		store.Behavior(s, true, false)
		store.Behavior(s, false, true)
		store.Behavior(s, false, true)
		healthy = append(healthy, s)
	}

	if !store.IsDynamicSharedIP(officeIP) {
		t.Fatal("expected officeIP with >= 5 verified browsers to be promoted to DynamicSharedIP")
	}
	for i, s := range healthy {
		if store.ByID(s.ID) == nil {
			t.Fatalf("healthy office session #%d was prematurely evicted under 128 per-IP cap", i)
		}
		if lv := store.Level(s); lv != Observe {
			t.Fatalf("healthy office session #%d escalated to %s (ua_flood / ua_rotation leak)", i, lv)
		}
	}

	// Now 1 rogue coworker on the SAME office IP runs sqlmap -> must ONLY trap that rogue session!
	rogue := store.Get(officeIP, "sqlmap/1.8.4#stable")
	store.Signal(rogue, "decoy_path", 80, "/.env", "rogue coworker hit /.env")
	store.Signal(rogue, "payload_sqli", 45, "/orders?id=1'", "union select")
	if lv := store.Level(rogue); lv != Deceive {
		t.Fatalf("rogue session level = %s, want deceive", lv)
	}
	rv := store.View(rogue)
	if !rv.DynamicSharedIP || !rv.IsSharedIP || rv.HardIPLocked || rv.RawPointsSum < 125 || rv.DeceiveRemainSec <= 0 {
		t.Fatalf("unexpected rogue SessionView on DynamicSharedIP: %+v", rv)
	}

	// Brand-new innocent coworker #101 on the same office IP must remain at Observe (0 IP inheritance / 0 hard lock)!
	newEmployee := store.Get(officeIP, "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 Version/18.0 Safari/605.1.15")
	if lv := store.Level(newEmployee); lv != Observe {
		t.Fatalf("new innocent coworker on DynamicSharedIP inherited level %s, want observe", lv)
	}

	// FP-5: Enterprise mobile app with "Agent" in UA must NEVER trigger ai_agent_high_conf, while offensive/LLM agents do.
	bankApp := store.Get("198.51.100.44", "BankSales-Agent-iOS/4.2 (iPhone; iOS 18.1)")
	resBank := store.CollectBatch(bankApp, CollectBatchParams{
		Method:             "GET",
		Path:               "/api/v1/catalog",
		UA:                 bankApp.UA,
		AICrawlerPolicy:    "observe",
		AIAgentHighConfPts: 25,
		ChallengeAt:        30,
		DeceiveAt:          60,
	})
	if resBank.Level != Observe || store.View(bankApp).Signals["ai_agent_high_conf"] > 0 {
		t.Fatalf("FP-5 regression: BankSales-Agent-iOS/4.2 triggered ai_agent_high_conf: %+v", store.View(bankApp))
	}

	sum := store.Summary()
	if sum.ZeroFPSafety.DynamicCGNATIPs < 1 || sum.ZeroFPSafety.CGNATProtectedSessions < 1 {
		t.Fatalf("expected ZeroFPSafety CGNAT counters populated, got %+v", sum.ZeroFPSafety)
	}
	if len(sum.KillChainScore.Phases) != 6 {
		t.Fatalf("expected 6 KillChainScore phases, got %d", len(sum.KillChainScore.Phases))
	}
}
