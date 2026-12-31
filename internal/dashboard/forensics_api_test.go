// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package dashboard

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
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

	// 4. GET /api/v1/forensics/bundle exports SHA-256 signed JSON incident package with canonical payload_sha256.
	bdRec := doReq(http.MethodGet, "/api/v1/forensics/bundle?session="+s1.ID, "")
	if bdRec.Code != http.StatusOK || !strings.Contains(bdRec.Body.String(), `"integrity_sha256"`) || !strings.Contains(bdRec.Body.String(), `"payload_sha256"`) {
		t.Fatalf("forensics/bundle failed: code=%d body=%s", bdRec.Code, bdRec.Body.String())
	}
}

type mockHubReleaseBridge struct {
	mu       sync.Mutex
	released []string
}

func (m *mockHubReleaseBridge) ReleaseGlobalIP(ip, _ string) {
	m.mu.Lock()
	m.released = append(m.released, ip)
	m.mu.Unlock()
}

func (m *mockHubReleaseBridge) ForceDeceiveGlobalIP(_ string, _ string, _ time.Duration) {}
func (m *mockHubReleaseBridge) RecordAudit(_, _, _, _, _ string)                         {}

func TestV170ScientificCockpitLedgerSearchTriageExportAndScorecard(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.Secret = "dash-v170-scientific-secret-0123456789"
	cfg.Admin.Token = "dash-v170-admin-token-0123456789abcdef"
	cfg.SharedIPCIDRs = []string{"100.64.0.0/10"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	st, err := core.NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	var ep atomic.Uint32
	ep.Store(101)
	var bumps atomic.Uint32
	st.SetEpochController(func() (uint32, uint32, int64) {
		return ep.Load(), bumps.Load(), time.Now().Unix()
	}, func(force bool) (uint32, bool) {
		bumps.Add(1)
		return ep.Add(1), true
	})

	// Seed a 2-IP correlated actor campaign with v1.7.0 signals + forensic fields.
	s1 := st.Get("203.0.113.10", "CyberStrikeAI/2.0")
	st.SetFingerprint(s1, "t13d1516h2_8daaf6152771_b0da82dd1658", "undici")
	st.SeedActorToken("", "tok-lineage-v17", s1, true)
	st.Signal(s1, "spec_canary_hit", 45, "/openapi.json", "harvested spec canary")
	var batch core.CollectBatchParams
	batch.Method = "POST"
	batch.Path = "/api/v1/fetch?url=http://c2.oast.cyberstrike.example&k=1"
	batch.StatusCode = 200
	batch.ChallengeAt = cfg.Scoring.ChallengeAt
	batch.DeceiveAt = cfg.Scoring.DeceiveAt
	batch.SignalCount = 1
	batch.Signals[0] = core.CollectSignal{
		Name:         "oob_callback_probe",
		Points:       75,
		Path:         "/api/v1/fetch?url=http://c2.oast.cyberstrike.example&k=1",
		Detail:       "passive oast",
		ExploitClass: "ssrf_oast",
		OASTDomain:   "c2.oast.cyberstrike.example",
		PoCSHA256:    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
	}
	st.CollectBatch(s1, batch)

	s2 := st.Get("203.0.113.11", "CyberStrikeAI/2.0")
	actorRec := st.LinkActorHard("", "tok-lineage-v17", s2, s1, "/api/v1/mirage/orders", "replayed slot_vortex token across IP")
	st.Signal(s2, "wordlist_relay_handoff", 50, "/api/v1/mirage/orders", "relay handoff")
	st.Signal(s2, "write_readback", 65, "/api/v1/mirage/orders/1001", "PUT+GET readback")

	hubMock := &mockHubReleaseBridge{}
	dash := New(cfg, st, tarpit.New(cfg.Tarpit))
	dash.SetHubBridge(hubMock)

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

	// 1. Verify v1.7.0 MITRE fallback mappings.
	for sig, wantMITRE := range map[string]string{
		"wordlist_relay_handoff":  "T1595.003",
		"spec_then_api":           "T1594",
		"spec_canary_hit":         "T1594",
		"write_readback":          "T1505.003",
		"tls_many_uas":            "T1036",
		"shibboleth_harness":      "T1595",
		"distributed_proxy_swarm": "T1090.003",
	} {
		_, ids, ok := lookupMITREForForensics(sig)
		if !ok || len(ids) == 0 || ids[0] != wantMITRE {
			t.Fatalf("MITRE mapping for %s: got ok=%v ids=%v, want %s", sig, ok, ids, wantMITRE)
		}
	}

	// 2. Verify /api/v1/system/cockpit exposes real bandit_posture, kill_chain_scorecard, zero_fp_safety, escapes, defender_usd.
	cpRec := doReq(http.MethodGet, "/api/v1/system/cockpit", "")
	if cpRec.Code != http.StatusOK {
		t.Fatalf("cockpit status=%d body=%s", cpRec.Code, cpRec.Body.String())
	}
	var cpMap map[string]any
	if err := json.Unmarshal(cpRec.Body.Bytes(), &cpMap); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"bandit_posture", "kill_chain_scorecard", "zero_fp_safety", "escapes", "defender_usd"} {
		if _, exists := cpMap[key]; !exists {
			t.Fatalf("cockpit missing %q key: %v", key, cpRec.Body.String())
		}
	}

	// 3. Verify ratchet_actor rotates per-actor/per-session micro-epoch salt WITHOUT bumping global_epoch.
	targetID := firstNonEmpty(actorRec.ID, s1.ID)
	ratRec := doReq(http.MethodPost, "/api/v1/actions/tactical", `{"action":"ratchet_actor","target":"`+targetID+`"}`)
	if ratRec.Code != http.StatusOK || ep.Load() != 101 {
		t.Fatalf("ratchet_actor failed or mutated global epoch: code=%d ep=%d body=%s", ratRec.Code, ep.Load(), ratRec.Body.String())
	}
	if st.View(s1).RatchetSalt16 == 0 || (actorRec.ID != "" && st.View(s2).RatchetSalt16 == 0) {
		t.Fatalf("expected RatchetSalt16 > 0 on ratcheted target sessions, got s1=%d s2=%d", st.View(s1).RatchetSalt16, st.View(s2).RatchetSalt16)
	}

	// 4. Verify POST /api/v1/forensics/triage & GET /api/v1/sessions/{id} actor-wide timeline + verdict_explainer.
	trRec := doReq(http.MethodPost, "/api/v1/forensics/triage", `{"target_id":"`+targetID+`","status":"confirmed_ai_swarm","note":"CyberStrike 2-IP relay confirmed"}`)
	if trRec.Code != http.StatusOK {
		t.Fatalf("triage POST failed: %d %s", trRec.Code, trRec.Body.String())
	}
	detRec := doReq(http.MethodGet, "/api/v1/sessions/"+s1.ID, "")
	if detRec.Code != http.StatusOK {
		t.Fatalf("session detail failed: %d %s", detRec.Code, detRec.Body.String())
	}
	detBody := detRec.Body.String()
	// Drawer for s1 (203.0.113.10) MUST include graph_ledger, triage, and verdict_explainer (and sibling s2 203.0.113.11 in EE)!
	if (actorRec.ID != "" && !strings.Contains(detBody, "203.0.113.11")) || !strings.Contains(detBody, `"verdict_explainer"`) ||
		!strings.Contains(detBody, `"graph_ledger"`) || !strings.Contains(detBody, `"confirmed_ai_swarm"`) {
		t.Fatalf("session detail missing sibling IP timeline, ledger, triage, or verdict_explainer: %s", detBody)
	}

	// 5. Verify Global Threat Hunt Search across CIDR, JA4, MITRE, oast_domain, exploit_class, and poc_sha256.
	for _, q := range []string{
		"203.0.113.0/24",
		"t13d1516h2_8daaf6152771",
		targetID,
		"T1505.003",
		"ssrf_oast",
		"c2.oast.cyberstrike.example",
		"e3b0c44298fc1c14",
	} {
		sRec := doReq(http.MethodGet, "/api/v1/forensics/search?q="+q, "")
		if sRec.Code != http.StatusOK {
			t.Fatalf("search q=%q status=%d", q, sRec.Code)
		}
		var sDoc struct {
			TotalMatches int `json:"total_matches"`
		}
		if err := json.Unmarshal(sRec.Body.Bytes(), &sDoc); err != nil || sDoc.TotalMatches < 1 {
			t.Fatalf("search q=%q expected >=1 match, got %d body=%s", q, sDoc.TotalMatches, sRec.Body.String())
		}
	}

	// 6. Verify 4-Format DFIR Export (JSON canonical payload_sha256, Markdown, OCSF v1.3, STIX 2.1).
	expJSON := doReq(http.MethodGet, "/api/v1/forensics/export?target="+targetID+"&format=json", "")
	if expJSON.Code != http.StatusOK {
		t.Fatalf("export json failed: %d %s", expJSON.Code, expJSON.Body.String())
	}
	var bundleEnv struct {
		PayloadSHA256 string          `json:"payload_sha256"`
		Payload       json.RawMessage `json:"payload"`
	}
	if err := json.Unmarshal(expJSON.Body.Bytes(), &bundleEnv); err != nil {
		t.Fatal(err)
	}
	var compactBuf bytes.Buffer
	if err := json.Compact(&compactBuf, bundleEnv.Payload); err != nil {
		t.Fatal(err)
	}
	gotSum := sha256.Sum256(compactBuf.Bytes())
	gotHex := hex.EncodeToString(gotSum[:])
	if gotHex != bundleEnv.PayloadSHA256 || expJSON.Header().Get("X-Payload-SHA256") != gotHex {
		t.Fatalf("canonical payload_sha256 mismatch: computed=%s json=%s hdr=%s",
			gotHex, bundleEnv.PayloadSHA256, expJSON.Header().Get("X-Payload-SHA256"))
	}

	expMD := doReq(http.MethodGet, "/api/v1/forensics/export?target="+targetID+"&format=markdown", "")
	if expMD.Code != http.StatusOK || (actorRec.ID != "" && !strings.Contains(expMD.Body.String(), "CROSS-IP RELAY HANDOFF")) ||
		!strings.Contains(expMD.Body.String(), "Zero-Origin-Leak") {
		t.Fatalf("export markdown missing causal relay ledger or zero-origin-leak proof: code=%d body=%s", expMD.Code, expMD.Body.String())
	}

	expOCSF := doReq(http.MethodGet, "/api/v1/forensics/export?target="+targetID+"&format=ocsf", "")
	if expOCSF.Code != http.StatusOK || !strings.Contains(expOCSF.Body.String(), `"class_uid":2004`) {
		t.Fatalf("export ocsf failed: code=%d body=%s", expOCSF.Code, expOCSF.Body.String())
	}

	expSTIX := doReq(http.MethodGet, "/api/v1/forensics/export?target="+targetID+"&format=stix", "")
	if expSTIX.Code != http.StatusOK || !strings.Contains(expSTIX.Header().Get("Content-Type"), "application/stix+json") ||
		!strings.Contains(expSTIX.Body.String(), `"intrusion-set--`) || !strings.Contains(expSTIX.Body.String(), `"attack-pattern--`) {
		t.Fatalf("export stix failed: code=%d ct=%s body=%s", expSTIX.Code, expSTIX.Header().Get("Content-Type"), expSTIX.Body.String())
	}

	// 7. Verify Sandboxed 6-Phase Self-Scorecard API (0 live store writes + 3s rate limit).
	reqsBefore := st.Summary().Requests
	eventsBefore := len(st.Events(500))
	scRec := doReq(http.MethodPost, "/api/v1/selftest/run", "{}")
	if scRec.Code != http.StatusOK {
		t.Fatalf("selftest/run failed: code=%d body=%s", scRec.Code, scRec.Body.String())
	}
	var scRep SelfScorecardReport
	if err := json.Unmarshal(scRec.Body.Bytes(), &scRep); err != nil {
		t.Fatal(err)
	}
	if !scRep.Passed || len(scRep.Phases) != 6 || !scRep.ZeroFPRControl.Passed || scRep.ZeroFPRControl.FalsePositives != 0 {
		t.Fatalf("self-scorecard did not pass cleanly: %+v", scRep)
	}
	if st.Summary().Requests != reqsBefore || len(st.Events(500)) != eventsBefore {
		t.Fatalf("sandbox isolation violated: live store requests %d->%d events %d->%d",
			reqsBefore, st.Summary().Requests, eventsBefore, len(st.Events(500)))
	}
	scRateRec := doReq(http.MethodPost, "/api/v1/selftest/run", "{}")
	if scRateRec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 rate limit on immediate repeat selftest/run, got %d", scRateRec.Code)
	}

	// 8. Verify Atomic Safe Unblock via POST /api/v1/allowlist releases quarantined session & notifies Hub.
	_, _ = st.SetTacticalMode(s1.ID, "soc", core.TacticalQuarantine, time.Hour)
	alRec := doReq(http.MethodPost, "/api/v1/allowlist",
		`{"cidr":"203.0.113.10","ttl_min":60,"reason":"FP safe unblock","session_id":"`+s1.ID+`","atomic_release":true}`)
	if alRec.Code != http.StatusOK {
		t.Fatalf("atomic allowlist failed: %d %s", alRec.Code, alRec.Body.String())
	}
	afterS1 := st.View(s1)
	if afterS1.Level != "observe" || afterS1.Score != 0 || afterS1.TacticalMode != "" {
		t.Fatalf("expected s1 atomically released to observe/0/normal, got level=%s score=%d tactical=%q",
			afterS1.Level, afterS1.Score, afterS1.TacticalMode)
	}
	hubMock.mu.Lock()
	relCount := len(hubMock.released)
	hubMock.mu.Unlock()
	if relCount == 0 {
		t.Fatalf("expected HubBridge.ReleaseGlobalIP to be invoked during atomic allowlist unblock")
	}
}
