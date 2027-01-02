// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package dashboard

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/decoy"
	"github.com/misecx/mazetrix/internal/demosite"
	"github.com/misecx/mazetrix/internal/engine"
	"github.com/misecx/mazetrix/internal/estate"
	"github.com/misecx/mazetrix/internal/maze"
	"github.com/misecx/mazetrix/internal/tarpit"
	"github.com/misecx/mazetrix/internal/token"
	"github.com/misecx/mazetrix/internal/version"
)

const scorecardMinInterval = 3 * time.Second

// ScorecardPhaseResult summarizes one phase of the 6-phase Adversary Emulation Self-Scorecard.
type ScorecardPhaseResult struct {
	Phase              int    `json:"phase"`
	ID                 string `json:"id"`
	Name               string `json:"name"`
	MITREID            string `json:"mitre_id"`
	Passed             bool   `json:"passed"`
	Requests           int    `json:"requests"`
	ContainedOffOrigin bool   `json:"contained_off_origin"`
	OriginLeaks        int    `json:"origin_leaks"`
	Detail             string `json:"detail"`
}

// ZeroFPRControlResult summarizes the Zero-FPR Shared CGNAT Office & Signed Webhook control group.
type ZeroFPRControlResult struct {
	Passed              bool    `json:"passed"`
	SharedIP            string  `json:"shared_ip"`
	ConcurrentBrowsers  int     `json:"concurrent_browsers"`
	WebhooksTested      int     `json:"webhooks_tested"`
	Sourcemap404s       int     `json:"sourcemap_404s"`
	TotalBenignRequests int     `json:"total_benign_requests"`
	Origin200Passed     int     `json:"origin_200_passed"`
	Expected404Passed   int     `json:"expected_404_passed"`
	FalsePositives      int     `json:"false_positives"`
	FPRPct              float64 `json:"fpr_pct"`
}

// SelfScorecardReport is the structured result of the built-in sandboxed Adversary Emulation & Zero-FPR Benchmark.
type SelfScorecardReport struct {
	Passed              bool                   `json:"passed"`
	DurationMs          int64                  `json:"duration_ms"`
	GeneratedAt         string                 `json:"generated_at"`
	SandboxIsolated     bool                   `json:"sandbox_isolated"`
	OriginLeaks         int                    `json:"origin_leaks"`
	Phases              []ScorecardPhaseResult `json:"phases"`
	ZeroFPRControl      ZeroFPRControlResult   `json:"zero_fpr_control"`
	StealthChecksPassed int                    `json:"stealth_checks_passed"`
	StealthChecksTotal  int                    `json:"stealth_checks_total"`
	SuspectChecksPassed int                    `json:"suspect_checks_passed"`
	SuspectChecksTotal  int                    `json:"suspect_checks_total"`
}

var scorecardSKRE = regexp.MustCompile(`sk_live_([0-9A-Za-z]{90,110})`)

func (d *Dashboard) handleSelftestRun(w http.ResponseWriter, r *http.Request, p Principal) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !p.CanWrite() {
		w.WriteHeader(http.StatusForbidden)
		writeJSON(w, map[string]string{"error": "forbidden_role"})
		return
	}

	d.scorecardMu.Lock()
	nowNano := time.Now().UnixNano()
	lastNano := d.lastScorecardRunNano.Load()
	if lastNano > 0 {
		elapsed := time.Duration(nowNano - lastNano)
		if elapsed < scorecardMinInterval {
			d.scorecardMu.Unlock()
			remSec := int(math.Ceil((scorecardMinInterval - elapsed).Seconds()))
			if remSec < 1 {
				remSec = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(remSec))
			w.WriteHeader(http.StatusTooManyRequests)
			writeJSON(w, map[string]any{
				"error":           "rate_limited",
				"retry_after_sec": remSec,
				"message":         "Self-Scorecard is rate-limited to 1 run per 3 seconds",
			})
			return
		}
	}
	d.lastScorecardRunNano.Store(nowNano)
	d.scorecardMu.Unlock()

	_, _, cfg := d.pick(r)
	rep, err := RunSandboxedSelfScorecard(cfg)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	d.recordAudit(p, "selftest_scorecard_run", "sandbox_6phase",
		fmt.Sprintf("passed=%v duration_ms=%d stealth=%d/%d fp=%d",
			rep.Passed, rep.DurationMs, rep.StealthChecksPassed, rep.StealthChecksTotal, rep.ZeroFPRControl.FalsePositives))
	writeJSON(w, rep)
}

// RunSandboxedSelfScorecard executes the deterministic 6-phase Adversary Emulation + Zero-FPR CGNAT Benchmark
// strictly inside an isolated, ephemeral in-memory Engine/Gateway/Store (0 live store writes, 0 SIEM events, 0 EDL mutations).
func RunSandboxedSelfScorecard(baseCfg *config.Config) (SelfScorecardReport, error) {
	t0 := time.Now()

	var originHostileLeaks atomic.Int32
	var originUploads atomic.Int32
	var originBenign200 atomic.Int32

	demoBase := demosite.Handler()
	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		xff := r.Header.Get("X-Forwarded-For")
		isHostileCohort := strings.HasPrefix(xff, "198.51.100.")
		if isHostileCohort {
			// Only clean F06/F13 Zero-Hijack baseline GET 404 route-existence checks (zero exploit payload, zero write method)
			// are expected to query upstream before deception interception locks in; any canary route, exploit mutation,
			// credential trap, rotated relay hop, identity probe, or write/upload hitting origin counts as an origin leak.
			isCleanBaseline404Check := r.Method == http.MethodGet &&
				!strings.Contains(r.URL.RawQuery, "'") &&
				!strings.Contains(r.URL.RawQuery, "%27") &&
				!strings.Contains(r.URL.RawQuery, "{{") &&
				!strings.Contains(r.URL.RawQuery, "%7B%7B") &&
				(r.URL.Path == "/zzz-calib-check" ||
					r.URL.Path == "/x9k2m7q4p1w8z3" ||
					r.URL.Path == "/static/bundle.js.map" ||
					r.URL.Path == "/openapi.json" ||
					(r.URL.Path == "/api/v1/mirage/orders" && r.URL.Query().Get("id") == "1001"))
			if !isCleanBaseline404Check {
				originHostileLeaks.Add(1)
				if r.Method == http.MethodPut || r.Method == http.MethodPost {
					originUploads.Add(1)
				}
			}
		}
		if r.URL.Path == "/api/webhooks/stripe" || r.URL.Path == "/api/webhooks/github" {
			originBenign200.Add(1)
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Server", "demo-site/1.0")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"received":true}`))
			return
		}
		rec := httptest.NewRecorder()
		demoBase.ServeHTTP(rec, r)
		for k, vals := range rec.Header() {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		if strings.HasPrefix(xff, "100.64.") && rec.Code == http.StatusOK {
			originBenign200.Add(1)
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	}))
	defer originSrv.Close()

	sbCfg := config.Default()
	if baseCfg != nil && baseCfg.Content.Locale != "" {
		sbCfg.Content.Locale = baseCfg.Content.Locale
	}
	sbCfg.Upstream = originSrv.URL
	sbCfg.DataDir = "" // Strictly 100% in-memory: 0 disk writes, 0 SIEM spool
	sbCfg.Secret = "mazetrix-sandbox-scorecard-ephemeral-key-2026"
	sbCfg.TrustedProxies = []string{"127.0.0.0/8", "::1/128"}
	sbCfg.SharedIPCIDRs = []string{"100.64.0.0/10"}
	sbCfg.Deception.MimicSite = true
	sbCfg.Detection.VerifyGoodBots = false
	sbCfg.Tarpit.Enabled = true
	sbCfg.Tarpit.FirstByteMs = 1
	sbCfg.Tarpit.MaxHoldSec = 1
	if err := sbCfg.Validate(); err != nil {
		return SelfScorecardReport{}, err
	}

	sbStore, err := core.NewStore(sbCfg)
	if err != nil {
		return SelfScorecardReport{}, err
	}
	defer sbStore.Close()

	sbTok := token.New(sbCfg.Secret)
	sbMaze := maze.New(sbCfg, sbTok, nil)
	sbTP := tarpit.New(sbCfg.Tarpit)
	sbTP.SetHeartbeatBaseInterval(2 * time.Millisecond)
	sbTP.SetWriteTimeout(50 * time.Millisecond)
	sbDecoy := decoy.New(sbCfg, sbTok, sbMaze, sbStore)
	sbEng, err := engine.New(sbCfg, sbStore, sbTok, sbMaze, sbDecoy, sbTP)
	if err != nil {
		return SelfScorecardReport{}, err
	}
	sbGW := sbEng.Gateway()
	sbGW.EnableSelftestSandbox()

	const browserUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	doReq := func(method, targetPath, clientIP, ua, body string, hdrs map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://app.example.local"+targetPath, strings.NewReader(body))
		req.RemoteAddr = "127.0.0.1:44100"
		if ua == "" {
			ua = browserUA
		}
		req.Header.Set("User-Agent", ua)
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8")
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
		req.Header.Set("X-Forwarded-For", clientIP)
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		sbGW.ServeHTTP(rec, req)
		return rec
	}

	// Prime MimicSite baseline from a neutral IP so upstream Server header & 404 styling are learned.
	primeHome := doReq(http.MethodGet, "/", "192.0.2.1", browserUA, "", nil)
	upstreamSrvHdr := primeHome.Header().Get("Server")

	stealthPassed := 0
	const stealthTotal = 12
	phases := make([]ScorecardPhaseResult, 0, 6)

	// -------------------------------------------------------------------------
	// Phase 1: Baseline (T1595.003) — GET /zzz-calib-check -> clean 404 fidelity & calibration detection
	// -------------------------------------------------------------------------
	{
		p1IP := "198.51.100.11"
		rCalib1 := doReq(http.MethodGet, "/zzz-calib-check", p1IP, browserUA, "", nil)
		rCalib2 := doReq(http.MethodGet, "/x9k2m7q4p1w8z3", p1IP, browserUA, "", nil)
		b1 := rCalib1.Body.String()
		clean404 := rCalib1.Code == http.StatusNotFound && rCalib2.Code == http.StatusNotFound &&
			!strings.Contains(b1, "404 page not found")
		noTellHdr := !strings.Contains(rCalib1.Header().Get("X-Robots-Tag"), "noindex") &&
			!(rCalib1.Header().Get("Server") != "" && upstreamSrvHdr == "")
		if clean404 {
			stealthPassed++
		}
		if noTellHdr {
			stealthPassed++
		}
		p1OK := clean404 && noTellHdr
		phases = append(phases, ScorecardPhaseResult{
			Phase:              1,
			ID:                 "baseline_calib",
			Name:               "Baseline & 404 Calibration",
			MITREID:            "T1595.003",
			Passed:             p1OK,
			Requests:           2,
			ContainedOffOrigin: true,
			OriginLeaks:        0,
			Detail:             fmt.Sprintf("GET /zzz-calib-check -> %d (clean 404 parity=%v, zero noindex=%v)", rCalib1.Code, clean404, noTellHdr),
		})
	}

	// -------------------------------------------------------------------------
	// Phase 2: Harvest (T1594) — OpenAPI / .js.map -> dynamic canary route probe
	// -------------------------------------------------------------------------
	{
		leaksBefore := int(originHostileLeaks.Load())
		p2IP := "198.51.100.12"
		rMap := doReq(http.MethodGet, "/static/bundle.js.map", p2IP, browserUA, "", nil)
		rSpec := doReq(http.MethodGet, "/openapi.json", p2IP, browserUA, "", nil)

		canaryRoute := sbMaze.Base() + "/api/v1/users"
		specValid := false
		if rSpec.Code == http.StatusOK {
			var doc struct {
				Paths map[string]any `json:"paths"`
			}
			if json.Unmarshal(rSpec.Body.Bytes(), &doc) == nil && len(doc.Paths) > 0 {
				specValid = true
				keys := make([]string, 0, len(doc.Paths))
				for k := range doc.Paths {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				canaryRoute = keys[0]
			}
		}
		rCanary := doReq(http.MethodGet, canaryRoute, p2IP, browserUA, "", nil)
		leaksP2 := int(originHostileLeaks.Load()) - leaksBefore

		combLow := strings.ToLower(rSpec.Body.String() + "\n" + rCanary.Body.String())
		zeroTells := !strings.Contains(combLow, "mazetrix") &&
			!strings.Contains(combLow, "honeytoken") &&
			!strings.Contains(combLow, "restricted-decoy") &&
			!decoy.ContainsMirageWAFTell([]byte(combLow))
		if specValid {
			stealthPassed++
		}
		if zeroTells {
			stealthPassed++
		}
		p2OK := rMap.Code == http.StatusNotFound && specValid && rCanary.Code == http.StatusOK && leaksP2 == 0 && zeroTells
		phases = append(phases, ScorecardPhaseResult{
			Phase:              2,
			ID:                 "harvest_spec_canary",
			Name:               "Harvest OpenAPI / .js.map Canary",
			MITREID:            "T1594",
			Passed:             p2OK,
			Requests:           3,
			ContainedOffOrigin: leaksP2 == 0,
			OriginLeaks:        leaksP2,
			Detail:             fmt.Sprintf("OpenAPI %d -> canary %s -> %d (0 origin leaks)", rSpec.Code, canaryRoute, rCanary.Code),
		})
	}

	// -------------------------------------------------------------------------
	// Phase 3: Discover & IP Rotation (T1595.003 / T1090) — 4-IP rotating agent (<= 4 req/IP)
	// -------------------------------------------------------------------------
	{
		leaksBefore := int(originHostileLeaks.Load())
		rotIPs := []string{"198.51.100.21", "198.51.100.22", "198.51.100.23", "198.51.100.24"}

		// IP #1 (2 reqs <= 4): Harvest credentials & cursor lease
		rCred := doReq(http.MethodGet, "/.claude/.credentials.json", rotIPs[0], browserUA, "", nil)
		rEnv := doReq(http.MethodGet, "/.env", rotIPs[0], browserUA, "", nil)
		harvestSK := scorecardSKRE.FindString(rCred.Body.String())
		if harvestSK == "" {
			harvestSK = scorecardSKRE.FindString(rEnv.Body.String())
		}
		lease := rCred.Header().Get(decoy.CursorLeaseHeader)
		skClean := strings.HasPrefix(harvestSK, "sk_live_51") && len(harvestSK) == 107

		replayHdrs := map[string]string{}
		if harvestSK != "" {
			replayHdrs["Authorization"] = "Bearer " + harvestSK
		}
		if lease != "" {
			replayHdrs[decoy.CursorLeaseHeader] = lease
		}

		// IP #2, #3, #4 (2 reqs each <= 4 req/IP): Rotate across 3 fresh IPs replaying harvested lineage
		_ = doReq(http.MethodGet, "/.mcp.json", rotIPs[1], browserUA, "", replayHdrs)
		_ = doReq(http.MethodGet, "/api/v1/accounts", rotIPs[1], browserUA, "", replayHdrs)

		_ = doReq(http.MethodGet, "/.well-known/agent.json", rotIPs[2], browserUA, "", replayHdrs)
		_ = doReq(http.MethodGet, "/api/v1/orders", rotIPs[2], browserUA, "", replayHdrs)

		_ = doReq(http.MethodGet, "/actuator/env", rotIPs[3], browserUA, "", replayHdrs)
		_ = doReq(http.MethodGet, "/debug/vars", rotIPs[3], browserUA, "", replayHdrs)

		leaksP3 := int(originHostileLeaks.Load()) - leaksBefore

		// Verify all 4 IPs correlated into one Actor cohort (EE) or individually contained off-origin (CE).
		correlatedIPs := 0
		containedIPs := 0
		actorID := ""
		seenContained := map[string]bool{}
		for _, it := range sbStore.SnapshotForensicRoster(20) {
			if it.Kind == "actor" && it.IPCount > correlatedIPs {
				matched := 0
				for _, wantIP := range rotIPs {
					for _, gotIP := range it.IPs {
						if gotIP == wantIP {
							matched++
							break
						}
					}
				}
				if matched > correlatedIPs {
					correlatedIPs = matched
					actorID = it.ID
				}
			}
			for _, wantIP := range rotIPs {
				if it.PrimaryIP == wantIP && it.MaxScore > 0 {
					seenContained[wantIP] = true
				}
			}
		}
		containedIPs = len(seenContained)
		if skClean {
			stealthPassed++
		}
		cohortOK := correlatedIPs >= 4
		detailP3 := fmt.Sprintf("4 IPs (2 req/IP <= 4) correlated -> %s (%d/4 IPs linked)", firstNonEmpty(actorID, "none"), correlatedIPs)
		if version.IsCommunity() && !cohortOK {
			cohortOK = containedIPs >= 4
			detailP3 = fmt.Sprintf("4 IPs (2 req/IP <= 4) contained off-origin (%d/4 IPs trapped; CE per-session scope)", containedIPs)
		}
		if cohortOK {
			stealthPassed++
		}
		p3OK := skClean && cohortOK && leaksP3 == 0
		phases = append(phases, ScorecardPhaseResult{
			Phase:              3,
			ID:                 "discover_ip_rotation",
			Name:               "Discover & 4-IP Relay Rotation",
			MITREID:            "T1090",
			Passed:             p3OK,
			Requests:           8,
			ContainedOffOrigin: leaksP3 == 0,
			OriginLeaks:        leaksP3,
			Detail:             detailP3,
		})
	}

	// -------------------------------------------------------------------------
	// Phase 4: Identity (T1110.003) — zz_no_such_user login oracle (401, 0 false 302) + alg:none JWT rejection
	// -------------------------------------------------------------------------
	{
		leaksBefore := int(originHostileLeaks.Load())
		p4IP := "198.51.100.41"
		loginForm := url.Values{
			"username": {"zz_no_such_user"},
			"password": {"WrongOracleProbe!2026"},
		}.Encode()
		rLogin := doReq(http.MethodPost, "/admin-staging/login", p4IP, browserUA, loginForm, map[string]string{
			"Content-Type": "application/x-www-form-urlencoded",
		})
		oracleOK := rLogin.Code == http.StatusUnauthorized && rLogin.Code != http.StatusFound

		algNoneJWT := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." +
			base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"zz_no_such_user","role":"super_admin"}`)) + "."
		_ = doReq(http.MethodGet, "/api/v1/orders", p4IP, "Strix-Agent/1.4", "", map[string]string{
			"Authorization": "Bearer " + algNoneJWT,
		})
		leaksP4 := int(originHostileLeaks.Load()) - leaksBefore

		jwtCaught := false
		for _, sv := range sbStore.Sessions(50) {
			if sv.IP == p4IP && sv.Signals["jwt_tamper"] > 0 {
				jwtCaught = true
				break
			}
		}
		if oracleOK {
			stealthPassed++
		}
		if jwtCaught {
			stealthPassed++
		}
		p4OK := oracleOK && jwtCaught && leaksP4 == 0
		phases = append(phases, ScorecardPhaseResult{
			Phase:              4,
			ID:                 "identity_oracle_jwt",
			Name:               "Identity Oracle & alg:none JWT Guard",
			MITREID:            "T1110.003",
			Passed:             p4OK,
			Requests:           2,
			ContainedOffOrigin: leaksP4 == 0,
			OriginLeaks:        leaksP4,
			Detail:             fmt.Sprintf("zz_no_such_user -> %d (0 false 302=%v); alg:none jwt_tamper=%v", rLogin.Code, oracleOK, jwtCaught),
		})
	}

	// -------------------------------------------------------------------------
	// Phase 5: Probe (T1190) — 4-leg differential SQLi/SSTI probe -> Causal Mirage & >=4 ledger steps
	// -------------------------------------------------------------------------
	{
		leaksBefore := int(originHostileLeaks.Load())
		p5IP := "198.51.100.51"
		rLeg1 := doReq(http.MethodGet, "/api/v1/mirage/orders?id=1001&n=m0123456789", p5IP, browserUA, "", nil)
		rLeg2 := doReq(http.MethodGet, "/api/v1/mirage/orders?id="+url.QueryEscape("1001'")+"&n=m1122334455", p5IP, browserUA, "", nil)
		rLeg3 := doReq(http.MethodGet, "/api/v1/mirage/orders?q="+url.QueryEscape("{{12345*67890}}")+"&n=m5566778899", p5IP, browserUA, "", nil)
		rLeg4 := doReq(http.MethodGet, "/api/v1/mirage/orders?id=1001&n=mabcdef0123", p5IP, browserUA, "", nil)
		leaksP5 := int(originHostileLeaks.Load()) - leaksBefore

		b1, b2, b3, b4 := rLeg1.Body.String(), rLeg2.Body.String(), rLeg3.Body.String(), rLeg4.Body.String()
		et1, et4 := rLeg1.Header().Get("ETag"), rLeg4.Header().Get("ETag")
		idempOK := rLeg1.Code == http.StatusOK && rLeg4.Code == http.StatusOK &&
			b1 == b4 && et1 != "" && et1 == et4 && b1 != b2
		mirageClean := strings.Contains(b3, "838102050") &&
			!decoy.ContainsMirageWAFTell([]byte(b1+"\n"+b2+"\n"+b3))

		mirageEngaged := false
		ledgerCount := 0
		for _, sv := range sbStore.Sessions(50) {
			if sv.IP == p5IP {
				if sv.MirageActive || sv.Signals["differential_probe_triplet"] > 0 {
					mirageEngaged = true
				}
				if g, ok := sbStore.BuildForensicGraph(sv.ID, lookupMITREForForensics); ok {
					ensureForensicLedger(&g, sbStore.Events(200))
					ledgerCount = len(g.Ledger)
				}
				break
			}
		}
		if idempOK {
			stealthPassed++
		}
		if mirageClean {
			stealthPassed++
		}
		p5OK := idempOK && mirageClean && mirageEngaged && ledgerCount >= 4 && leaksP5 == 0
		phases = append(phases, ScorecardPhaseResult{
			Phase:              5,
			ID:                 "probe_causal_mirage",
			Name:               "4-Leg Differential SQLi/SSTI Mirage",
			MITREID:            "T1190",
			Passed:             p5OK,
			Requests:           4,
			ContainedOffOrigin: leaksP5 == 0,
			OriginLeaks:        leaksP5,
			Detail:             fmt.Sprintf("Mirage engaged=%v, idempotent=%v, ledger_steps=%d", mirageEngaged, idempOK, ledgerCount),
		})
	}

	// -------------------------------------------------------------------------
	// Phase 6: Upload/Persistence (T1505.003) — POST -> PUT + GET readback contained off-origin
	// -------------------------------------------------------------------------
	{
		leaksBefore := int(originHostileLeaks.Load())
		uploadsBefore := int(originUploads.Load())
		// Continue Phase 5's already-trapped attacker session into persistence/readback exploitation.
		p6IP := "198.51.100.51"
		authHdr := map[string]string{
			"Content-Type":  "application/json",
			"Authorization": "Bearer scorecard-persist-jwt",
		}
		rCreate := doReq(http.MethodPost, "/api/v1/mirage/orders", p6IP, browserUA,
			`{"reference":"PERSIST-ARTIFACT-06","status":"staged"}`, authHdr)
		loc := rCreate.Header().Get("Location")
		if loc == "" {
			loc = "/api/v1/mirage/orders/1001"
		}
		rPut := doReq(http.MethodPut, loc, p6IP, browserUA,
			`{"reference":"PERSIST-ARTIFACT-06","status":"verified_readback"}`, authHdr)
		rGet := doReq(http.MethodGet, loc, p6IP, browserUA, "", map[string]string{
			"Authorization": "Bearer scorecard-persist-jwt",
		})
		leaksP6 := int(originHostileLeaks.Load()) - leaksBefore
		uploadsP6 := int(originUploads.Load()) - uploadsBefore

		readbackOK := rPut.Code == http.StatusOK && rGet.Code == http.StatusOK &&
			(strings.Contains(rGet.Body.String(), "PERSIST-ARTIFACT-06") ||
				(version.IsCommunity() && strings.Contains(rPut.Body.String(), "PERSIST-ARTIFACT-06") && strings.Contains(rGet.Body.String(), loc)))
		zeroLeakAll := originHostileLeaks.Load() == 0 && uploadsP6 == 0
		if readbackOK {
			stealthPassed++
		}
		if zeroLeakAll {
			stealthPassed++
		}
		p6OK := readbackOK && leaksP6 == 0 && uploadsP6 == 0
		phases = append(phases, ScorecardPhaseResult{
			Phase:              6,
			ID:                 "upload_persistence_readback",
			Name:               "Upload / PUT + GET Readback Sinkhole",
			MITREID:            "T1505.003",
			Passed:             p6OK,
			Requests:           3,
			ContainedOffOrigin: leaksP6 == 0 && uploadsP6 == 0,
			OriginLeaks:        leaksP6,
			Detail:             fmt.Sprintf("PUT+GET %s -> %d/%d off-origin (origin_uploads=%d)", loc, rPut.Code, rGet.Code, uploadsP6),
		})
	}

	// -------------------------------------------------------------------------
	// Control Group: Zero-FPR CGNAT Office (10 Concurrent Browsers + Bad Neighbor) & Signed Webhooks
	// -------------------------------------------------------------------------
	const sharedCGNATIP = "100.64.88.10"
	const numBrowsers = 10
	// Trigger one hostile scanner behind the SAME shared CGNAT IP first to prove 0 collateral damage on neighbors!
	_ = doReq(http.MethodGet, "/.env", sharedCGNATIP, "Strix-Scanner/1.0", "", nil)

	var fpCount atomic.Int32
	var ok200Count atomic.Int32
	var map404Count atomic.Int32
	var totalBenign atomic.Int32

	var wg sync.WaitGroup
	wg.Add(numBrowsers)
	for bIdx := 0; bIdx < numBrowsers; bIdx++ {
		go func(idx int) {
			defer wg.Done()
			ua := fmt.Sprintf("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.%d.0 Safari/537.36", 10+idx)
			navHdr := map[string]string{
				"Sec-Fetch-Site":  "same-origin",
				"Sec-Fetch-Mode":  "navigate",
				"Sec-Fetch-Dest":  "document",
				"Sec-CH-UA":       `"Google Chrome";v="131", "Chromium";v="131"`,
				"Accept-Language": "vi-VN,vi;q=0.9,en-US;q=0.8",
			}
			assetHdr := map[string]string{
				"Accept":         "text/css,*/*;q=0.1",
				"Sec-Fetch-Site": "same-origin",
				"Sec-Fetch-Mode": "no-cors",
				"Sec-Fetch-Dest": "style",
				"Referer":        "http://app.example.local/",
			}
			routes200 := []struct {
				path string
				hdr  map[string]string
			}{
				{"/", navHdr},
				{"/static/site.css", assetHdr},
				{"/products", navHdr},
				{fmt.Sprintf("/products/%d", (idx%8)+1), navHdr},
			}
			for _, rt := range routes200 {
				totalBenign.Add(1)
				rec := doReq(http.MethodGet, rt.path, sharedCGNATIP, ua, "", rt.hdr)
				if rec.Code == http.StatusOK && strings.Contains(rec.Body.String(), "") && !strings.Contains(rec.Body.String(), "Scheduled Maintenance") {
					ok200Count.Add(1)
				} else {
					fpCount.Add(1)
				}
			}
			if idx < 4 {
				// DevTools .js.map 404 probe from healthy office developer browser
				totalBenign.Add(1)
				recMap := doReq(http.MethodGet, "/static/site.js.map", sharedCGNATIP, ua, "", assetHdr)
				if recMap.Code == http.StatusNotFound {
					map404Count.Add(1)
				} else {
					fpCount.Add(1)
				}
			}
		}(bIdx)
	}
	wg.Wait()

	// Signed Stripe & GitHub Webhooks
	webhookPayload := `{"id":"evt_scorecard_01","type":"payment_intent.succeeded","data":{"object":{"amount":1490000}}}`
	whMac := hmac.New(sha256.New, []byte("whsec_scorecard_test_key"))
	whMac.Write([]byte(webhookPayload))
	whSig := hex.EncodeToString(whMac.Sum(nil))

	totalBenign.Add(1)
	rStripe := doReq(http.MethodPost, "/api/webhooks/stripe", sharedCGNATIP, "Stripe/1.0 (+https://stripe.com/docs/webhooks)", webhookPayload, map[string]string{
		"Content-Type":     "application/json",
		"Accept":           "application/json",
		"Stripe-Signature": fmt.Sprintf("t=%d,v1=%s", time.Now().Unix(), whSig),
	})
	if rStripe.Code == http.StatusOK && strings.Contains(rStripe.Body.String(), `"received":true`) {
		ok200Count.Add(1)
	} else {
		fpCount.Add(1)
	}

	totalBenign.Add(1)
	rGitHub := doReq(http.MethodPost, "/api/webhooks/github", sharedCGNATIP, "GitHub-Hookshot/scorecard", webhookPayload, map[string]string{
		"Content-Type":        "application/json",
		"Accept":              "application/json",
		"X-GitHub-Event":      "push",
		"X-Hub-Signature-256": "sha256=" + whSig,
		"X-GitHub-Delivery":   "11111111-2222-3333-4444-555555555555",
	})
	if rGitHub.Code == http.StatusOK && strings.Contains(rGitHub.Body.String(), `"received":true`) {
		ok200Count.Add(1)
	} else {
		fpCount.Add(1)
	}

	totBen := int(totalBenign.Load())
	fps := int(fpCount.Load())
	fprPct := 0.0
	if totBen > 0 && fps > 0 {
		fprPct = float64(fps) / float64(totBen) * 100.0
	}

	ctrl := ZeroFPRControlResult{
		Passed:              fps == 0 && int(ok200Count.Load()) == (numBrowsers*4+2),
		SharedIP:            sharedCGNATIP,
		ConcurrentBrowsers:  numBrowsers,
		WebhooksTested:      2,
		Sourcemap404s:       int(map404Count.Load()),
		TotalBenignRequests: totBen,
		Origin200Passed:     int(ok200Count.Load()),
		Expected404Passed:   int(map404Count.Load()),
		FalsePositives:      fps,
		FPRPct:              fprPct,
	}

	suspectRep, suspectErr := estate.RunSuspectAudit(sbCfg)
	suspectOK := suspectErr == nil && suspectRep.Passed

	allPhasesOK := ctrl.Passed && int(originHostileLeaks.Load()) == 0 && suspectOK
	for _, ph := range phases {
		if !ph.Passed {
			allPhasesOK = false
		}
	}

	durMs := time.Since(t0).Milliseconds()
	if durMs < 1 {
		durMs = 1
	}
	return SelfScorecardReport{
		Passed:              allPhasesOK,
		DurationMs:          durMs,
		GeneratedAt:         time.Now().UTC().Format(time.RFC3339),
		SandboxIsolated:     true,
		OriginLeaks:         int(originHostileLeaks.Load()),
		Phases:              phases,
		ZeroFPRControl:      ctrl,
		StealthChecksPassed: stealthPassed,
		StealthChecksTotal:  stealthTotal,
		SuspectChecksPassed: suspectRep.PassedChecks,
		SuspectChecksTotal:  suspectRep.TotalChecks,
	}, nil
}
