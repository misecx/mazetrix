// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package dashboard

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/tarpit"
)

func TestCockpitForensicGraphBundleAndTacticalActions(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.Secret = "dash-forensics-secret-0123456789abcdef"
	cfg.Admin.Token = "dash-forensics-admin-token-0123456789"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	st, err := core.NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	var ep atomic.Uint32
	ep.Store(77)
	var bumps atomic.Uint32
	st.SetEpochController(func() (uint32, uint32, int64) {
		return ep.Load(), bumps.Load(), time.Now().Unix()
	}, func(force bool) (uint32, bool) {
		bumps.Add(1)
		return ep.Add(1), true
	})

	// Seed an interactive multi-hop session including v1.5.0 anti-AI & red-team signals.
	s1 := st.Get("203.0.113.91", "Strix-Agent/1.4")
	st.Signal(s1, "tls_impersonator", 40, "/api/v1/auth", "browser JA4 without Sec-Fetch")
	st.Signal(s1, "schema_fuzz_cadence", 45, "/api/v1/orders", "422 validation burst across 4 routes")
	st.Signal(s1, "graphql_depth_abuse", 45, "/graphql", "depth=12 directives=16")
	st.Signal(s1, "decoy_path", 80, "/.env", "recon")
	_ = st.Get("203.0.113.91", "Strix-Agent/1.4")
	st.DecoyHop(s1, "GET", "/.well-known/agent.json", "/.env", "decoy_mcp", 1800, 12*time.Millisecond, time.Millisecond)
	st.Signal(s1, "jwks_kid_pivot", 80, "/api/v1/token", "replayed RS256 jwks kid token")
	st.Signal(s1, "honeytoken_used", 100, "/api/v1/orders", "replayed sk_live_51 token")
	st.InspectLatency.Observe(180 * time.Microsecond)

	dash := New(cfg, st, tarpit.New(cfg.Tarpit))
	doReq := func(method, path, body string) *httptest.ResponseRecorder {
		var rd *bytes.Reader
		if body != "" {
			rd = bytes.NewReader([]byte(body))
		} else {
			rd = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rd)
		req.Header.Set("Authorization", "Bearer "+cfg.Admin.Token)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		dash.ServeHTTP(rec, req)
		return rec
	}

	// 1. GET /api/v1/system/cockpit returns 60-bucket time_series, arena, polymorphic epoch, and sankey totals.
	cpRec := doReq(http.MethodGet, "/api/v1/system/cockpit", "")
	if cpRec.Code != http.StatusOK {
		t.Fatalf("cockpit status=%d body=%s", cpRec.Code, cpRec.Body.String())
	}
	var cpDoc struct {
		TimeSeries       []core.TrafficBucket `json:"time_series"`
		Arena            map[string]any       `json:"arena"`
		Polymorphic      map[string]any       `json:"polymorphic"`
		AIDefensePosture AIDefensePosture     `json:"ai_defense_posture"`
	}
	if err := json.Unmarshal(cpRec.Body.Bytes(), &cpDoc); err != nil || len(cpDoc.TimeSeries) != 60 {
		t.Fatalf("expected 60-bucket cockpit time_series, err=%v len=%d", err, len(cpDoc.TimeSeries))
	}
	if int(cpDoc.Polymorphic["global_epoch"].(float64)) != 77 {
		t.Fatalf("expected global_epoch=77, got %+v", cpDoc.Polymorphic)
	}
	if cpDoc.AIDefensePosture.OverallState != "alert" || len(cpDoc.AIDefensePosture.Shields) != 4 || cpDoc.AIDefensePosture.TotalCounterAIHits < 5 {
		t.Fatalf("unexpected ai_defense_posture: %+v", cpDoc.AIDefensePosture)
	}
	if cpDoc.AIDefensePosture.Shields[0].ID != "transport_impersonation" || cpDoc.AIDefensePosture.Shields[0].Hits < 1 ||
		cpDoc.AIDefensePosture.Shields[1].ID != "api_fuzzer_graphql_ssrf" || cpDoc.AIDefensePosture.Shields[1].Hits < 2 ||
		cpDoc.AIDefensePosture.Shields[2].ID != "deception_lineage_traps" || cpDoc.AIDefensePosture.Shields[2].Hits < 2 ||
		cpDoc.AIDefensePosture.Shields[3].ID != "hotpath_mtd_asymmetry" || cpDoc.AIDefensePosture.Shields[3].SampleCount == 0 {
		t.Fatalf("expected all 4 AI defense shields populated with live telemetry, got %+v", cpDoc.AIDefensePosture.Shields)
	}

	// 2. GET /api/v1/forensics/actors & /api/v1/forensics/graph return our multi-hop Attack Story + MITRE enrichment.
	actRec := doReq(http.MethodGet, "/api/v1/forensics/actors", "")
	if actRec.Code != http.StatusOK || !strings.Contains(actRec.Body.String(), "203.0.113.91") {
		t.Fatalf("forensics/actors missing seeded threat: code=%d body=%s", actRec.Code, actRec.Body.String())
	}
	grRec := doReq(http.MethodGet, "/api/v1/forensics/graph?session="+s1.ID, "")
	if grRec.Code != http.StatusOK || !strings.Contains(grRec.Body.String(), `"waterfall"`) || !strings.Contains(grRec.Body.String(), "T1078") {
		t.Fatalf("forensics/graph missing waterfall or MITRE T1078 on honeytoken_used: code=%d body=%s", grRec.Code, grRec.Body.String())
	}

	// 3. POST /api/v1/actions/tactical: deep_tarpit, rotate_trap, whitelist_route.
	tpRec := doReq(http.MethodPost, "/api/v1/actions/tactical", `{"action":"deep_tarpit","target":"`+s1.ID+`","ttl_min":30}`)
	if tpRec.Code != http.StatusOK || st.TacticalMode(s1) != core.TacticalDeepTarpit {
		t.Fatalf("deep_tarpit failed: code=%d body=%s mode=%d", tpRec.Code, tpRec.Body.String(), st.TacticalMode(s1))
	}
	rotRec := doReq(http.MethodPost, "/api/v1/actions/tactical", `{"action":"rotate_trap"}`)
	if rotRec.Code != http.StatusOK || ep.Load() != 78 {
		t.Fatalf("rotate_trap failed: code=%d body=%s ep=%d", rotRec.Code, rotRec.Body.String(), ep.Load())
	}
	wlRec := doReq(http.MethodPost, "/api/v1/actions/tactical", `{"action":"whitelist_route","route_prefix":"/api/webhook/partner"}`)
	if wlRec.Code != http.StatusOK || !strings.Contains(wlRec.Body.String(), "route_monitored") {
		t.Fatalf("whitelist_route failed: code=%d body=%s", wlRec.Code, wlRec.Body.String())
	}

	// 4. GET /api/v1/forensics/bundle exports SHA-256 signed JSON incident package.
	bdRec := doReq(http.MethodGet, "/api/v1/forensics/bundle?session="+s1.ID, "")
	if bdRec.Code != http.StatusOK || !strings.Contains(bdRec.Body.String(), `"integrity_sha256"`) {
		t.Fatalf("forensics/bundle failed: code=%d body=%s", bdRec.Code, bdRec.Body.String())
	}
}
